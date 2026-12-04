use super::*;
use crate::audit::kubernetes_session::native_gates_tests::{Native, TENANT};

#[test]
fn native_audit_distinguishes_admission_and_integrity_failures() -> anyhow::Result<()> {
    let native = Native::create_store16(&[TENANT])?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let store = &bundle.stores[&source];
    let Err(refusal) = store.guard_v1_get_audit_reference(None, "req:fixture") else {
        anyhow::bail!("native Store16 requires owned source access");
    };
    assert!(review_access::admission_refusal(&refusal, false));
    assert!(store.healthy());

    let token = bundle.owner.source_token(source)?;
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    store.latch_integrity_failure_for_test();
    assert!(matches!(
        store.guard_v1_get_audit_reference(Some(&access), "req:fixture")?,
        GuardAuditLookup::IntegrityError
    ));
    Ok(())
}

#[test]
fn historical_evaluation_lookup_uses_the_committed_primary_reason() -> anyhow::Result<()> {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../schemas/guard-v1-jcs-hmac-vectors.json"
    ))?;
    let response = &vectors["vectors"]
        .as_array()
        .context("missing vectors")?
        .iter()
        .find(|vector| vector["id"] == "evaluate_v1_1_allow")
        .context("missing historical v1.1 fixture")?["payload_without_signature"];
    let body = serde_json::to_string(response)?;
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let db = Connection::open_in_memory()?;
    let lookup = format!(
        "WITH events(seq,payload) AS (VALUES(1,?1)),
         guard_v1_evaluations(request_id,evaluation_id,action_id,request_hash,decision,
             reason_code,reason_message,policy_version,expires_at_ms,response_json,
             intent_digest,target_scope,audit_seq,audit_hash,observed_at_ms) AS
         (SELECT json_extract(?2,'$.request_id'),json_extract(?2,'$.evaluation_id'),'action',
                 json_extract(?2,'$.request_hash'),json_extract(?2,'$.decision'),
                 json_extract(?2,'$.reason_code'),json_extract(?2,'$.reason_message'),
                 json_extract(?2,'$.policy_version'),json_extract(?2,'$.expires_at_ms'),
                 ?2,'intent','scope',1,'receipt',1)
         {EVAL_SELECT}"
    );
    for (event, expected_details) in [
        (json!({"data": {}}), ""),
        (json!({"data": {"response_sha256": digest}}), body.as_str()),
    ] {
        let row = db.query_row(&lookup, params![event.to_string(), &body], read_eval_row)?;
        assert_eq!(json!(row.reason_code), response["reason_code"]);
        assert_eq!(json!(row.reason_message), response["reason_message"]);
        assert_eq!(row.response_json, expected_details);
    }
    Ok(())
}

#[test]
fn native_store16_replay_checks_revocation_contents() -> anyhow::Result<()> {
    let native = Native::create_store16(&[TENANT])?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let store = &bundle.stores[&source];
    let token = bundle.owner.source_token(source)?;
    let request = GuardRevocationRequestV1 {
        schema_version: crate::guard_v1::CONTRACT_V1.to_owned(),
        request_id: uuid::Uuid::new_v4().to_string(),
        revocation_id: uuid::Uuid::new_v4().to_string(),
        subject_kind: "agent".to_owned(),
        subject_key: format!("agent:{}", uuid::Uuid::new_v4()),
        scope: "global".to_owned(),
        project_id: None,
        reason: "Maintenance".to_owned(),
        revision: 1,
        actor_id: "control:operator".to_owned(),
    };
    let receipt = {
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        let GuardIdempotencyCheck::Replay(receipt) =
            store.guard_v1_record_revocation(Some(&access), &request, &"ab".repeat(32), 1)?
        else {
            anyhow::bail!("missing committed revocation");
        };
        receipt
    };
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    store.with_modern_read(&access, |tx| {
        let mut event = tx.query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
            [receipt.audit_seq],
            row_event,
        )?;
        validate_replay_event(tx, &event)?;
        // Compare an independent in-memory description with the same receipt.
        // The persisted Store and its audit chain stay intact.
        event.event.data["reason"] = json!("Another maintenance record");
        assert!(validate_replay_event(tx, &event).is_err());
        Ok(())
    })
}
