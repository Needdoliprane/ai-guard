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

#[test]
fn phase2_commit_rechecks_human_deny_and_requires_local_approve() -> anyhow::Result<()> {
    let native = Native::create_store16(&[TENANT])?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let store = &bundle.stores[&source];
    let token = bundle.owner.source_token(source)?;
    let now_ms = chrono::Utc::now().timestamp_millis();

    let record_phase1 = |eval_id: &str| -> anyhow::Result<()> {
        let req_id = uuid::Uuid::new_v4().to_string();
        let req_hash = format!("sha256:{}", hex::encode(Sha256::digest(eval_id.as_bytes())));
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        let snap = store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &req_id,
                evaluation_id: eval_id,
                action_id: "action-race",
                request_hash: &req_hash,
                decision: WireGuardDecision::RequireApproval,
                reason_code: "APPROVAL_REQUIRED",
                reason_message: "Validation humaine requise.",
                policy_version: "1",
                expires_at_ms: Some(now_ms + 300_000),
                reasons: vec![],
                subject_keys: &["agent:race".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: None,
                require_local_human_approval: true,
                intent_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:race",
                project_id: Some("race"),
                agent_id: Some("race"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms: now_ms,
                duration_us: Some(5),
            },
            |eff| Ok(json!({"decision": eff.decision.as_str(), "reason_code": eff.reason_code}).to_string()),
            || Ok(()),
        )?;
        assert!(
            matches!(snap.idempotency, GuardIdempotencyCheck::Replay(r) if r.decision == WireGuardDecision::RequireApproval)
        );
        Ok(())
    };

    let append_human_decision = |eval_id: &str, decision: &str| -> anyhow::Result<()> {
        let record = HumanApprovalDecisionRecord {
            operation_id: uuid::Uuid::new_v4().to_string(),
            approval_id: eval_id.to_owned(),
            evaluation_id: eval_id.to_owned(),
            decision: decision.to_owned(),
            reason: Some(format!("test-{decision}")),
            actor_principal: crate::identity::PrincipalRefV1::HumanLocal {
                installation_id: uuid::Uuid::new_v4().to_string(),
                account_id: uuid::Uuid::new_v4().to_string(),
            },
            actor_display_name: "Operator Test".to_owned(),
            decided_at: chrono::Utc::now().to_rfc3339(),
            data_workspace_id: None,
            data_workspace_slug: None,
        };
        let mut ev = Event::new(APPROVAL_DECISION_KIND);
        ev.source = "ai-guard-gateway".into();
        ev.provenance = "observed".into();
        ev.coverage = "native".into();
        ev.correlation_id = Some(event_correlation(eval_id));
        ev.data = serde_json::to_value(&record)?;
        let (ev, payload) = prepare_guard_event(&store.redactor, ev)?;
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        let mut db = store.db.lock().unwrap();
        let tx = store.begin_guard_tx(&mut db, Some(&access))?;
        store.append_in_transaction(&tx, ev, payload)?;
        store.commit_checked(tx)?;
        Ok(())
    };

    // 1. AUD-GUARD-001: Phase 2 commit without local human approve -> forced Deny APPROVAL_PENDING_LOCAL_HUMAN
    record_phase1("unleash:eval:p1-pending")?;
    let r_pending = {
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &uuid::Uuid::new_v4().to_string(),
                evaluation_id: "unleash:eval:p2-pending",
                action_id: "action-race",
                request_hash: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                decision: WireGuardDecision::Allow,
                reason_code: "APPROVAL_GRANTED",
                reason_message: "stale allow",
                policy_version: "1",
                expires_at_ms: Some(now_ms + 60_000),
                reasons: vec![],
                subject_keys: &["agent:race".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: Some("unleash:eval:p1-pending"),
                require_local_human_approval: true,
                intent_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:race",
                project_id: Some("race"),
                agent_id: Some("race"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms: now_ms,
                duration_us: Some(5),
            },
            |eff| Ok(json!({"decision": eff.decision.as_str(), "reason_code": eff.reason_code}).to_string()),
            || Ok(()),
        )?
    };
    match r_pending.idempotency {
        GuardIdempotencyCheck::Replay(row) => {
            assert_eq!(row.decision, WireGuardDecision::Deny);
            assert_eq!(row.reason_code, "APPROVAL_PENDING_LOCAL_HUMAN");
        }
        other => anyhow::bail!("unexpected: {other:?}"),
    }

    // 2. AUD-GUARD-006: Concurrent human `deny` committed before Phase 2 IMMEDIATE tx -> forced Deny APPROVAL_DENIED
    record_phase1("unleash:eval:p1-raced-deny")?;
    append_human_decision("unleash:eval:p1-raced-deny", "deny")?;
    let r_raced = {
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &uuid::Uuid::new_v4().to_string(),
                evaluation_id: "unleash:eval:p2-raced-deny",
                action_id: "action-race",
                request_hash: "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                decision: WireGuardDecision::Allow,
                reason_code: "APPROVAL_GRANTED",
                reason_message: "stale allow after race",
                policy_version: "1",
                expires_at_ms: Some(now_ms + 60_000),
                reasons: vec![],
                subject_keys: &["agent:race".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: Some("unleash:eval:p1-raced-deny"),
                require_local_human_approval: false,
                intent_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:race",
                project_id: Some("race"),
                agent_id: Some("race"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms: now_ms,
                duration_us: Some(5),
            },
            |eff| Ok(json!({"decision": eff.decision.as_str(), "reason_code": eff.reason_code}).to_string()),
            || Ok(()),
        )?
    };
    match r_raced.idempotency {
        GuardIdempotencyCheck::Replay(row) => {
            assert_eq!(row.decision, WireGuardDecision::Deny);
            assert_eq!(row.reason_code, "APPROVAL_DENIED");
        }
        other => anyhow::bail!("unexpected: {other:?}"),
    }

    // 3. Human `approve` present -> Phase 2 commits Allow once, second replay forced Deny APPROVAL_ALREADY_CONSUMED
    append_human_decision("unleash:eval:p1-pending", "approve")?;
    let r_allow = {
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &uuid::Uuid::new_v4().to_string(),
                evaluation_id: "unleash:eval:p2-approved-once",
                action_id: "action-race",
                request_hash: "sha256:4444444444444444444444444444444444444444444444444444444444444444",
                decision: WireGuardDecision::Allow,
                reason_code: "APPROVAL_GRANTED",
                reason_message: "approved",
                policy_version: "1",
                expires_at_ms: Some(now_ms + 60_000),
                reasons: vec![],
                subject_keys: &["agent:race".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: Some("unleash:eval:p1-pending"),
                require_local_human_approval: true,
                intent_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:race",
                project_id: Some("race"),
                agent_id: Some("race"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms: now_ms,
                duration_us: Some(5),
            },
            |eff| Ok(json!({"decision": eff.decision.as_str(), "reason_code": eff.reason_code}).to_string()),
            || Ok(()),
        )?
    };
    assert!(
        matches!(r_allow.idempotency, GuardIdempotencyCheck::Replay(r) if r.decision == WireGuardDecision::Allow)
    );

    let r_replay = {
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &uuid::Uuid::new_v4().to_string(),
                evaluation_id: "unleash:eval:p2-approved-twice",
                action_id: "action-race",
                request_hash: "sha256:5555555555555555555555555555555555555555555555555555555555555555",
                decision: WireGuardDecision::Allow,
                reason_code: "APPROVAL_GRANTED",
                reason_message: "replay",
                policy_version: "1",
                expires_at_ms: Some(now_ms + 60_000),
                reasons: vec![],
                subject_keys: &["agent:race".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: Some("unleash:eval:p1-pending"),
                require_local_human_approval: true,
                intent_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:race",
                project_id: Some("race"),
                agent_id: Some("race"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms: now_ms,
                duration_us: Some(5),
            },
            |eff| Ok(json!({"decision": eff.decision.as_str(), "reason_code": eff.reason_code}).to_string()),
            || Ok(()),
        )?
    };
    match r_replay.idempotency {
        GuardIdempotencyCheck::Replay(row) => {
            assert_eq!(row.decision, WireGuardDecision::Deny);
            assert_eq!(row.reason_code, "APPROVAL_ALREADY_CONSUMED");
        }
        other => anyhow::bail!("unexpected: {other:?}"),
    }
    Ok(())
}
