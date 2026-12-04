use super::*;
use crate::audit::kubernetes_session::native_gates_tests::{Native, TENANT};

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
