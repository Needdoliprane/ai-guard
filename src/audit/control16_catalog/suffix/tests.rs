use super::*;
use crate::audit::{
    AuditCapacityPolicyV1, AuditCapacityV1, audit_head, event_codec,
    fresh_tenant::FreshTenantProfile, workload,
};
use crate::{model::Event, redaction::Redactor};
use rusqlite::OpenFlags;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
use uuid::Uuid;

pub(in crate::audit) struct Ledger {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pub(in crate::audit) first: AuthorityReceiptV1,
    pub(in crate::audit) limits: Source16EgressLimitsV1,
}

impl Ledger {
    pub(in crate::audit) fn create() -> anyhow::Result<Self> {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let path = directory.path().join("tenant.sqlite");
        let limits = Source16EgressLimitsV1 {
            max_open_flows: 1,
            max_retained_flows: 2,
        };
        Store::create_fresh_owned_tenant_with_profile(
            &path,
            "A",
            Uuid::new_v4(),
            Redactor::new(vec![]),
            10_000,
            AuditCapacityPolicyV1::resolved(10_000),
            FreshTenantProfile::Store16(limits),
        )?;
        let reader = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let first = reader.query_row("SELECT seq,hash FROM events WHERE seq=1", [], |row| {
            Ok(AuthorityReceiptV1 {
                seq: row.get(0)?,
                hash: row.get(1)?,
            })
        })?;
        Ok(Self {
            _directory: directory,
            path,
            first,
            limits,
        })
    }

    pub(in crate::audit) fn open(&self, mode: OpenFlags) -> anyhow::Result<Connection> {
        Ok(Connection::open_with_flags(
            &self.path,
            mode | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?)
    }
}

// The native gateway has no E2 writer in this checkout. Install a synthetic
// journal row only in this private fixture using the real hash and floor.
pub(in crate::audit) fn append_fixture(tx: &Transaction<'_>, event: Event) -> anyhow::Result<i64> {
    let (event, payload) = event_codec::prepare_event(&Redactor::new(vec![]), event)?;
    let (previous_seq, previous_hash) = audit_head(tx)?;
    let seq = previous_seq + 1;
    let received = &event.timestamp;
    let hash = event_codec::digest(seq, received, &previous_hash, &payload);
    tx.execute("INSERT INTO events(seq,id,received_at,prev_hash,hash,payload,kind,agent_id,sandbox_id,project_id,decision)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![seq,event.id,received,previous_hash,hash,payload,event.kind,event.agent_id,
                event.sandbox_id,event.project_id,event.decision.as_ref().map(|d| d.outcome.as_str())])?;
    tx.execute(
        "UPDATE quota SET bytes=bytes+?1 WHERE id=1",
        [i64::try_from(payload.len())?],
    )?;
    workload::advance_time_floor(tx, seq, received)?;
    Ok(seq)
}

#[test]
fn native16_audit_capacity_protects_policy_flow_and_channel_slots() -> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut writer = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = writer.transaction()?;
    let reserved = AuditCapacityV1 {
        events: 8,
        bytes: 212_992,
    };
    let unreserved = AuditCapacityV1 {
        events: 1,
        bytes: 1,
    };
    let physical = reserved.add(unreserved)?;
    assert_eq!(egress::protected_capacity(&tx, physical)?, physical);

    // Isolate capacity accounting against the real catalog, independently of
    // the authority checks that admit transitions into these three ledgers.
    let policy_seq = append_fixture(&tx, Event::new("fixture.policy"))?;
    let flow_seq = append_fixture(&tx, Event::new("fixture.flow"))?;
    let channel_seq = append_fixture(&tx, Event::new("fixture.channel"))?;
    tx.execute(
        "INSERT INTO egress_policy_revisions VALUES ('tenant','',1,'{}','fixture',?1)",
        [policy_seq],
    )?;
    tx.execute(
        "INSERT INTO egress_policy_heads VALUES ('tenant','',1,1,'active',?1)",
        [policy_seq],
    )?;
    tx.execute(
        "INSERT INTO egress_policy_reservations VALUES ('tenant','',1,98304)",
        [],
    )?;
    tx.execute(
        "INSERT INTO egress_flow_heads VALUES ('flow','broker','incarnation','session',1,1,'{}',?1)",
        [flow_seq],
    )?;
    tx.execute(
        "INSERT INTO egress_channel_heads VALUES
         ('claim','worker','attempt',1,'broker','incarnation',1,1,'claimed','{}',?1)",
        [channel_seq],
    )?;
    for slot in 1..=5 {
        tx.execute(
            "INSERT INTO egress_flow_reservations VALUES ('flow',?1,'broker',1,16384)",
            [slot],
        )?;
    }
    for slot in 1..=2 {
        tx.execute(
            "INSERT INTO egress_channel_reservations VALUES ('claim',?1,'broker',1,16384)",
            [slot],
        )?;
    }

    assert_eq!(egress::protected_capacity(&tx, physical)?, unreserved);
    for insufficient in [
        AuditCapacityV1 {
            events: reserved.events - 1,
            ..physical
        },
        AuditCapacityV1 {
            bytes: reserved.bytes - 1,
            ..physical
        },
    ] {
        assert!(matches!(
            egress::protected_capacity(&tx, insufficient)
                .unwrap_err()
                .downcast_ref::<egress::EgressStoreFailure>(),
            Some(egress::EgressStoreFailure::Capacity)
        ));
    }
    tx.rollback()?;
    assert_eq!(egress::protected_capacity(&writer, physical)?, physical);
    Ok(())
}

#[test]
fn native_prefix_and_inactive_suffix_survive_a_later_audit_event() -> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut writer = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = writer.transaction()?;
    let genesis = fresh_tenant::flow_genesis::verify_prefix(&tx, &ledger.first, ledger.limits)?;
    assert_eq!(
        append_fixture(&tx, Event::new("fixture.after_e2_genesis"))?,
        genesis.seq + 1
    );
    tx.commit()?;
    drop(writer);

    let mut reader = ledger.open(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = reader.transaction()?;
    assert_eq!(
        fresh_tenant::flow_genesis::verify_prefix(&tx, &ledger.first, ledger.limits)?,
        genesis
    );
    assert_eq!(audit_head(&tx)?.0, genesis.seq + 1);
    verify_inactive_suffix(&tx, &ledger.first, ledger.limits)?;
    assert_eq!(tx.total_changes(), 0);
    let changed_limits = Source16EgressLimitsV1 {
        max_open_flows: 2,
        ..ledger.limits
    };
    assert!(verify_inactive_suffix(&tx, &ledger.first, changed_limits).is_err());
    let other = Ledger::create()?;
    assert!(verify_inactive_suffix(&tx, &other.first, ledger.limits).is_err());
    Ok(())
}

#[test]
fn native_suffix_refuses_unattributed_activity_and_divergent_projections() -> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut writer = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = writer.transaction()?;
    let latest = append_fixture(&tx, Event::new("fixture.unrelated"))?;
    tx.execute("INSERT INTO egress_flow_heads(flow_operation_id,broker_id,incarnation_id,session_id,flow_id,phase_revision,state_json,event_seq)
                VALUES (?1,?2,?3,?4,1,1,'{}',?5)", params![Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),latest])?;
    fresh_tenant::flow_genesis::verify_prefix(&tx, &ledger.first, ledger.limits)?;
    assert_eq!(
        verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
            .unwrap_err()
            .downcast_ref(),
        Some(&SuffixFailure::ProjectionMismatch)
    );
    tx.rollback()?;

    for (kind, failure) in [
        (
            "control.egress_channel.claimed",
            SuffixFailure::ProjectionMismatch,
        ),
        ("control.egress_flow", SuffixFailure::UnknownEvent),
        ("control.egress_channel.CLOSED", SuffixFailure::UnknownEvent),
        (
            "control.egress_context.refused",
            SuffixFailure::AttributedReplayRequired,
        ),
    ] {
        let tx = writer.transaction()?;
        let mut event = Event::new(kind);
        event.coverage = "native".into();
        append_fixture(&tx, event)?;
        assert!(Store::check_integrity(&tx)?.valid);
        assert_eq!(
            verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
                .unwrap_err()
                .downcast_ref(),
            Some(&failure)
        );
        tx.rollback()?;
    }
    let tx = writer.transaction()?;
    let seq = append_fixture(&tx, Event::new("control.egress_context.refused"))?;
    tx.execute(
        "INSERT INTO egress_native_clock_floors(source_id,broker_id,incarnation_id,worker_id,attempt_id,
             arm_id,boot_id,method,continuous_ns,event_seq)
         VALUES (?1,?2,?3,?4,?5,?6,?7,'linux_boottime_v1','42',?8)",
        params![Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),
                Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),Uuid::new_v4().to_string(),
                Uuid::new_v4().to_string(),seq],
    )?;
    assert_eq!(
        verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
            .unwrap_err()
            .downcast_ref(),
        Some(&SuffixFailure::ProjectionMismatch)
    );
    tx.rollback()?;

    let tx = writer.transaction()?;
    let (head, _) = audit_head(&tx)?;
    tx.execute(
        "INSERT INTO events(seq,id,received_at,prev_hash,hash,payload,kind)
         SELECT seq+2,?2,received_at,prev_hash,hash,payload,kind FROM events WHERE seq=?1",
        params![head, Uuid::new_v4().to_string()],
    )?;
    assert_eq!(
        verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
            .unwrap_err()
            .downcast_ref(),
        Some(&SuffixFailure::IncompleteHistory)
    );
    tx.rollback()?;
    let tx = writer.transaction()?;
    verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
}

#[test]
fn native_flow_receipt_must_point_to_its_exact_suffix_event() -> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut writer = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = writer.transaction()?;
    // These rows agree on allocation only. No broker or attributed E2 writer
    // issued this synthetic record, so the reader must still refuse activity.
    let mut event = Event::new("control.egress_flow.admitted");
    let operation_id = event.id.clone();
    let input_hash = "a".repeat(64);
    event.coverage = "native".into();
    event.data = serde_json::json!({"input_hash":input_hash, "reporter":{
        "reporter":"broker", "credential_id":Uuid::new_v4().to_string(),"binding_revision":1,"grant_revision":1
    }});
    let seq = append_fixture(&tx, event)?;
    let (_, hash) = audit_head(&tx)?;
    let broker = Uuid::new_v4().to_string();
    let receipt = serde_json::json!({
        "version":1,"flow":{"flow_operation_id":operation_id,"flow_id":1},
        "phase_operation_id":operation_id,"input_hash":input_hash,
        "event":{"seq":seq,"event_id":operation_id,"hash":hash}
    });
    tx.execute(
        "INSERT INTO egress_flow_heads(flow_operation_id,broker_id,incarnation_id,session_id,
        flow_id,phase_revision,state_json,event_seq) VALUES (?1,?2,?3,?4,1,1,'{}',?5)",
        params![
            operation_id,
            broker,
            Uuid::new_v4().to_string(),
            Uuid::new_v4().to_string(),
            seq
        ],
    )?;
    tx.execute("INSERT INTO egress_flow_operations(operation_id,flow_operation_id,input_hash,receipt_json,event_seq)
         VALUES (?1,?1,?2,?3,?4)",params![operation_id,input_hash,serde_json::to_string(&receipt)?,seq])?;
    for slot in 1..=5 {
        tx.execute(
            "INSERT INTO egress_flow_reservations(flow_operation_id,slot,broker_id,events,bytes)
             VALUES (?1,?2,?3,1,16384)",
            params![operation_id, slot, broker],
        )?;
    }
    assert_eq!(
        verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
            .unwrap_err()
            .downcast_ref(),
        Some(&SuffixFailure::AttributedReplayRequired)
    );
    assert_eq!(tx.execute("UPDATE egress_flow_operations SET receipt_json=json_set(receipt_json,'$.event.hash',?1)
              WHERE operation_id=?2", params!["b".repeat(64),operation_id])?,1);
    assert!(Store::check_integrity(&tx)?.valid);
    assert_eq!(
        verify_inactive_suffix(&tx, &ledger.first, ledger.limits)
            .unwrap_err()
            .downcast_ref(),
        Some(&SuffixFailure::ProjectionMismatch)
    );
    Ok(())
}
