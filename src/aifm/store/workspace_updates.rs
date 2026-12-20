//! Ordering rules for the summary stored alongside the immutable workspace history.

pub(super) const CHECKPOINT: &str = "UPDATE persistent_workspaces
    SET (latest_checkpoint_sha256, latest_checkpoint_bytes) = (
        SELECT sha256, size_bytes FROM persistent_workspace_checkpoints
        WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5
        ORDER BY created_at DESC, audit_seq DESC LIMIT 1
    ), storage_bytes_used = COALESCE((
        SELECT SUM(size_bytes) FROM persistent_workspace_checkpoints
        WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5
    ), ?1), updated_at = MAX(updated_at, ?2)
    WHERE workspace_id = ?3 AND installation_id = ?4 AND tenant_id = ?5";

#[test]
fn latest_checkpoint_follows_capture_time_then_audit_order() {
    use rusqlite::{Connection, params};
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE persistent_workspaces (
            workspace_id, installation_id, tenant_id, latest_checkpoint_sha256,
            latest_checkpoint_bytes, storage_bytes_used, updated_at);
         INSERT INTO persistent_workspaces VALUES ('w','i','t',NULL,NULL,0,10);
         CREATE TABLE persistent_workspace_checkpoints (
            workspace_id, installation_id, tenant_id, sha256, size_bytes, created_at, audit_seq);",
    )
    .unwrap();
    for (seq, at, size, hash, latest, bytes, total) in [
        (1, 200, 9, "first", "first", 9, 9),
        (2, 100, 8, "late", "first", 9, 17),
        (3, 200, 6, "same-second", "same-second", 6, 23),
    ] {
        db.execute(
            "INSERT INTO persistent_workspace_checkpoints VALUES ('w','i','t',?1,?2,?3,?4)",
            params![hash, size, at, seq],
        )
        .unwrap();
        db.execute(CHECKPOINT, params![size, at, "w", "i", "t"])
            .unwrap();
        let summary: (String, i64, i64, i64) = db
            .query_row(
                "SELECT latest_checkpoint_sha256, latest_checkpoint_bytes,
                    storage_bytes_used, updated_at FROM persistent_workspaces",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(summary, (latest.to_owned(), bytes, total, 200));
    }
}

pub(super) const REQUEST_KILL: &str = "UPDATE persistent_workspaces
    SET generation = ?1, internal_ui_endpoint = NULL, updated_at = ?2, kill_reason = ?3
    WHERE workspace_id = ?4 AND state <> 'KILLED'";
pub(super) const CONFIRM_KILL: &str = "UPDATE persistent_workspaces
    SET state = ?1, generation = ?2, internal_ui_endpoint = NULL,
        updated_at = ?3, killed_at = ?3, kill_reason = ?4
    WHERE workspace_id = ?5 AND installation_id = ?6 AND tenant_id = ?7 AND state <> 'KILLED'";

#[test]
fn repeated_kill_preserves_the_first_confirmation() {
    use rusqlite::{Connection, params};
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE persistent_workspaces (
            workspace_id, installation_id, tenant_id, state, generation, internal_ui_endpoint,
            updated_at, killed_at, kill_reason);
         INSERT INTO persistent_workspaces VALUES ('w','i','t','RUNNING',1,'ui',10,NULL,NULL);",
    )
    .unwrap();
    for (generation, time, reason) in [(2, 300, "first"), (4, 400, "retry")] {
        db.execute(REQUEST_KILL, params![generation, time, reason, "w"])
            .unwrap();
        let pending: String = db
            .query_row("SELECT kill_reason FROM persistent_workspaces", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, "first");
        db.execute(
            CONFIRM_KILL,
            params!["KILLED", generation + 1, time, reason, "w", "i", "t"],
        )
        .unwrap();
        let row: (i64, i64, i64, String) = db
            .query_row(
                "SELECT generation, updated_at, killed_at, kill_reason FROM persistent_workspaces
             WHERE state = 'KILLED' AND internal_ui_endpoint IS NULL",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(row, (3, 300, 300, "first".into()));
    }
}

#[test]
fn workspace_list_is_one_read_for_every_filter() {
    use super::{AifmStore, PERSISTENT_WORKSPACES_SCHEMA, Redactor};
    use rusqlite::{
        Connection, params,
        trace::{TraceEvent, TraceEventCodes},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    };
    use uuid::Uuid;

    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(PERSISTENT_WORKSPACES_SCHEMA).unwrap();
    let installation = Uuid::from_u128(10);
    let tenant = Uuid::from_u128(11);
    let group = Uuid::from_u128(12);
    let tx = db.transaction().unwrap();
    {
        let mut insert = tx.prepare(
            "INSERT INTO persistent_workspaces (
                workspace_id, installation_id, tenant_id, owner_principal_id, owner_display_name,
                label, state, generation, runtime_kind, image_digest, image_ref, volume_name,
                workload_name, ui_base_path, resources_json, idle_sleep_secs, ttl_secs,
                c14_relay_config_json, proxy_hmac_key_hex, created_at, updated_at, last_active_at,
                expires_at, data_workspace_id
            ) VALUES (?1,?2,?3,?4,'Alice','Équipe','STOPPED',1,'docker','digest','fixture',
                ?1,?1,'/','{}',1800,604800,
                '{\"relay_url\":\"https://example.invalid\",\"model_profile_id\":\"a\",\"guardport_url\":\"https://example.invalid\"}',
                hex(zeroblob(32)),?5,?5,?5,?5+604800,?6)"
        ).unwrap();
        for i in 1..=10_001_u32 {
            insert
                .execute(params![
                    Uuid::from_u128(u128::from(i)).to_string(),
                    installation.to_string(),
                    tenant.to_string(),
                    if i % 2 == 0 { "alice" } else { "bob" },
                    i,
                    (i % 3 == 0).then(|| group.to_string()),
                ])
                .unwrap();
        }
    }
    tx.commit().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    db.trace_v2(
        TraceEventCodes::SQLITE_TRACE_STMT,
        Some(move |event: TraceEvent<'_>| {
            if let TraceEvent::Stmt(_, sql) = event
                && sql.trim_start().starts_with("SELECT")
            {
                observed.fetch_add(1, Ordering::SeqCst);
            }
        }),
    )
    .unwrap();
    let store = AifmStore {
        db: Mutex::new(db),
        db_path: Default::default(),
        installation_id: installation,
        tenant_id: tenant,
        redactor: Redactor::new(Vec::new()),
        last_audit_seq: AtomicI64::new(0),
    };
    let mut counts = Vec::new();
    for (owner, scope, expected) in [
        (Some("absent"), None, 0),
        (Some("alice"), Some(group), 1666),
        (Some("bob"), None, 5001),
        (None, Some(group), 3333),
        (None, None, 10001),
    ] {
        calls.store(0, Ordering::SeqCst);
        let rows = store
            .list_persistent_workspaces(installation, tenant, owner, scope)
            .unwrap();
        let selects = calls.load(Ordering::SeqCst);
        eprintln!("rows={} selects={selects}", rows.len());
        counts.push(selects);
        assert_eq!(rows.len(), expected);
        assert!(
            rows.windows(2)
                .all(|pair| pair[0].created_at > pair[1].created_at)
        );
        assert!(
            rows.iter()
                .all(|row| owner.is_none_or(|o| row.owner_principal_id == o)
                    && scope.is_none_or(|id| row.data_workspace_id == Some(id)))
        );
        if let Some(first) = rows.first() {
            let item = store
                .get_persistent_workspace(installation, tenant, first.workspace_id)
                .unwrap()
                .unwrap();
            assert_eq!(first, &item);
            assert_eq!(calls.load(Ordering::SeqCst), selects + 1);
        }
    }
    assert_eq!(counts, [1; 5]);
}
