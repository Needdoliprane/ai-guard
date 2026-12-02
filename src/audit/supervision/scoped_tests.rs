//! Owned supervision reads and access-epoch refusals on native Stores;
//! claim-backup checks remain on the legacy control fixture until slice 2.
use super::*;
use crate::human_authority::{HumanAuthorityFailure, native_fixture::NativeFixture};
use crate::test_support::relay_admission_fixture as seed;
use uuid::Uuid;

#[test]
fn owned_format15_post_claim_backup_preserves_durable_facts() {
    assert_owned_claim_backup(15, ClaimBackupCase::InspectConsumed);
}

#[test]
fn owned_format15_readopted_post_claim_replays_without_emission() {
    assert_owned_claim_backup(15, ClaimBackupCase::ReplayConsumed);
}

#[test]
fn owned_format15_readopted_pre_claim_refuses_start() {
    assert_owned_claim_backup(15, ClaimBackupCase::RefuseUnconsumed);
}

#[derive(Clone, Copy)]
enum ClaimBackupCase {
    InspectConsumed,
    ReplayConsumed,
    RefuseUnconsumed,
}

fn assert_owned_claim_backup(format: u32, case: ClaimBackupCase) {
    use crate::{
        audit::OwnedRetainedSourceFacts,
        control_fs::{MAX_PRIVATE_FILE_BYTES, PrivateFile},
    };
    use rusqlite::backup::{Backup, StepResult};
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    let mut seeded = None;
    let mut fixture = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        let admission = seed::decision_admission(legacy);
        let (claim, worker, claim_receipt) = match case {
            ClaimBackupCase::RefuseUnconsumed => {
                let (claim, worker, _) = seed::armed_from(legacy, admission);
                assert_eq!(worker.state, WorkerStateV1::Created);
                assert_eq!(worker.revision, claim.expected_revision);
                assert!(worker.attempt.start_operation_id.is_none());
                assert!(
                    legacy
                        .worker_operation(&claim.operation_id)
                        .unwrap()
                        .is_none()
                );
                (claim, worker, None)
            }
            ClaimBackupCase::InspectConsumed | ClaimBackupCase::ReplayConsumed => {
                let (claim, worker, _) = seed::claimed_from(legacy, admission);
                assert_eq!(worker.state, WorkerStateV1::StartIssued);
                assert_eq!(
                    worker.attempt.start_operation_id.as_deref(),
                    Some(claim.operation_id.as_str())
                );
                let receipt = legacy
                    .worker_operation(&claim.operation_id)
                    .unwrap()
                    .unwrap();
                (claim, worker, Some(receipt))
            }
        };
        assert!(worker.quota_held);
        let receipts = [
            worker.admission_operation_id.as_str(),
            claim.arm_receipt.arm_id.as_str(),
        ]
        .map(|id| legacy.worker_operation(id).unwrap().unwrap());
        seeded = Some((claim, worker, receipts, claim_receipt));
    });
    let (claim, worker, receipts, claim_receipt) = seeded.unwrap();
    let bundle = fixture.take_startup();
    let source_id = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap()
        .source_id;
    let store = &bundle.stores[&source_id];
    let token = bundle.owner.source_token(source_id).unwrap();
    let facts = OwnedRetainedSourceFacts::from_token(&token).unwrap();
    let source_state = {
        let epoch = bundle.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &token).unwrap();
        store.supervision_state_scoped(&access).unwrap()
    };
    assert_eq!(source_state.schema_version, format);
    assert!(!source_state.active);

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let path = directory.path().join("claim-backup.sqlite");
    let (backing, initialization) = storage::StoreStorage::create_new(&path).unwrap();
    let (source_head, source_integrity) = {
        let source = store.db.lock().unwrap();
        store.backing.verify(&source).unwrap();
        let head = audit_head(&source).unwrap();
        let integrity = Store::check_integrity(&source).unwrap();
        assert!(integrity.valid);
        let mut destination = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        backing.verify(&destination).unwrap();
        {
            // SQLite's backup includes committed WAL pages from the retained connection.
            let backup = Backup::new(&source, &mut destination).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while backup.step(256).unwrap() != StepResult::Done {
                assert!(Instant::now() < deadline, "SQLite backup timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let mode: String = destination
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        backing.verify(&destination).unwrap();
        destination.close().unwrap();
        backing.sync_closed(&initialization).unwrap();
        assert_eq!(audit_head(&source).unwrap(), head);
        (head, integrity)
    };

    let backup_file = PrivateFile::open(&path, MAX_PRIVATE_FILE_BYTES).unwrap();
    let inspection = store
        .owned_inspect_backup(&facts, &path, backup_file.digest())
        .unwrap();
    assert_eq!(inspection.head_seq(), source_head.0);
    assert_eq!(inspection.head_hash(), source_head.1);

    // Inspect the copied facts before any fixture adoption changes its head.
    let copy = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let integrity = Store::check_integrity(&copy).unwrap();
    assert!(integrity.valid);
    assert_eq!(integrity.event_count, source_integrity.event_count);
    assert_eq!(integrity.head_hash, source_integrity.head_hash);
    for receipt in &receipts {
        assert_eq!(
            operation_receipt(&copy, &receipt.operation_id)
                .unwrap()
                .as_ref(),
            Some(receipt)
        );
    }
    let copied_arm = arm_entry(&copy, &claim.arm_receipt.arm_id)
        .unwrap()
        .unwrap();
    assert_eq!(json!(copied_arm.receipt), json!(claim.arm_receipt));
    assert_eq!(
        operation_receipt(&copy, &claim.operation_id).unwrap(),
        claim_receipt
    );
    if claim_receipt.is_some() {
        let (_, record) = load_record(&copy, &claim.operation_id).unwrap().unwrap();
        let Input::WorkerClaim(saved_claim) = record.input else {
            panic!("copied operation must be a worker claim");
        };
        assert_eq!(json!(saved_claim), json!(claim));
    }
    let restored = load_worker(&copy, &worker.worker_id).unwrap().unwrap();
    assert_eq!(restored.state, worker.state);
    assert_eq!(restored.attempt, worker.attempt);
    assert_eq!(restored.revision, worker.revision);
    assert!(restored.quota_held);
    let quota = quota_usage(&copy, &QuotaPolicyV1::default()).unwrap();
    assert_eq!(quota.held_workers, 1);
    assert_eq!(quota.held_cpu_millis, u64::from(worker.launch.cpu_millis));
    assert_eq!(quota.held_memory_bytes, worker.launch.memory_bytes);

    if matches!(case, ClaimBackupCase::InspectConsumed) {
        return;
    }

    let previous_incarnation = token.incarnation();
    let original_identity = token.descriptor().storage_binding.source_identity();
    drop(token);
    copy.close().unwrap();
    drop(backup_file);
    drop(initialization);
    let bundle = fixture.reopen_claim_copy(bundle, source_id, &path);
    let store = &bundle.stores[&source_id];
    let token = bundle.owner.source_token(source_id).unwrap();
    assert_ne!(token.incarnation(), previous_incarnation);
    assert_ne!(
        token.descriptor().storage_binding.source_identity(),
        original_identity
    );
    assert_eq!(token.descriptor().storage_binding.path(), path);
    let epoch = bundle.owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &token).unwrap();
    let state = store.supervision_state_scoped(&access).unwrap();
    assert_eq!(state.schema_version, format);
    assert_eq!(
        state.control_namespace_uuid,
        source_state.control_namespace_uuid
    );
    assert!(!state.active);
    let before = {
        let db = store.db.lock().unwrap();
        let head = audit_head(&db).unwrap();
        let (kind, previous_hash): (String, String) = db
            .query_row(
                "SELECT kind,prev_hash FROM events WHERE seq=?1",
                [head.0],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(head.0, source_head.0 + 1);
        assert_eq!(kind, crate::audit::review_authority::INCARNATION_KIND);
        assert_eq!(previous_hash, source_head.1);
        head
    };

    let result = store.claim_armed_start_scoped(&access, &claim);
    match claim_receipt.as_ref() {
        Some(receipt) => {
            let replay = result.unwrap();
            assert_eq!(
                replay.disposition,
                Some(ClaimDispositionV1::AlreadyConsumed)
            );
            assert_eq!(&replay.receipt, receipt);
            assert_eq!(json!(replay.worker), json!(worker));
        }
        None => {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<ControlFailure>(),
                Some(&ControlFailure::SupervisionInactive)
            );
        }
    }
    let db = store.db.lock().unwrap();
    assert_eq!(audit_head(&db).unwrap(), before);
    assert_eq!(
        operation_receipt(&db, &claim.operation_id).unwrap(),
        claim_receipt
    );
    let retained = load_worker(&db, &worker.worker_id).unwrap().unwrap();
    assert_eq!(json!(retained), json!(worker));
    let held = quota_usage(&db, &QuotaPolicyV1::default()).unwrap();
    assert_eq!(held.held_workers, quota.held_workers);
    assert_eq!(held.held_cpu_millis, quota.held_cpu_millis);
    assert_eq!(held.held_memory_bytes, quota.held_memory_bytes);
}

#[test]
fn owned_supervision_reads_require_matching_live_source_and_keep_unscoped_closed() {
    let fixture = NativeFixture::new_owned_local();
    let bundle = fixture.open();
    let a = bundle.source_id("A");
    let b = bundle.source_id("B");
    let store = bundle.store("A");
    let token = bundle.owner().source_token(a).unwrap();
    let other = bundle.owner().source_token(b).unwrap();
    let epoch = bundle.owner().try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &token).unwrap();
    let foreign = HumanSourceAccess::read(&epoch, &other).unwrap();
    let head = audit_head(&store.db.lock().unwrap()).unwrap();
    let state = store.supervision_state_scoped(&access).unwrap();
    assert_eq!(state.schema_version, 15);
    assert_eq!(
        state.protocols,
        vec![SupervisionProtocolV1::BrokerSupervisionV1]
    );
    // Opening a native source does not activate execution authority on its own.
    assert!(!state.active);
    assert!(
        store
            .execution_arm_scoped(&access, &Uuid::new_v4().to_string())
            .unwrap()
            .is_none()
    );
    for error in [
        store.supervision_state().unwrap_err(),
        store.supervision_state_scoped(&foreign).unwrap_err(),
        store
            .execution_arm(&Uuid::new_v4().to_string())
            .unwrap_err(),
    ] {
        assert_eq!(
            error.downcast_ref::<review_authority::ReviewAuthorityFailure>(),
            Some(&review_authority::ReviewAuthorityFailure::Required)
        );
    }
    assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), head);
    assert!(store.permanently_healthy());
}

#[test]
fn expired_supervision_access_refuses_before_any_durable_change() {
    let fixture = NativeFixture::new_owned_local();
    let bundle = fixture.open();
    let source_id = bundle.source_id("A");
    let store = bundle.store("A");
    let token = bundle.owner().source_token(source_id).unwrap();
    let epoch = bundle.owner().try_write_epoch().unwrap();
    let access = HumanSourceAccess::write(&epoch, &token).unwrap();
    let head = audit_head(&store.db.lock().unwrap()).unwrap();
    std::thread::sleep(
        epoch
            .test_deadline()
            .saturating_duration_since(std::time::Instant::now()),
    );
    let error = store.supervision_state_scoped(&access).unwrap_err();
    assert_eq!(
        error.downcast_ref::<HumanAuthorityFailure>(),
        Some(&HumanAuthorityFailure::EpochExpired)
    );
    assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), head);
    assert!(store.permanently_healthy());
    drop(epoch);
    bundle.owner().begin_close();
    assert!(matches!(
        bundle.owner().try_read_epoch(),
        Err(HumanAuthorityFailure::Closing)
    ));
}

#[test]
fn supervision_export_and_cleanup_queries_use_indexes_with_constant_scan_cost() {
    use rusqlite::{Connection, StatementStatus};

    fn measure_profile(profile: crate::audit::fresh_tenant::FreshTenantProfile) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap();
        let db_path = dir.path().join("tenant.sqlite");
        Store::create_fresh_owned_tenant_with_profile(
            &db_path,
            "A",
            Uuid::new_v4(),
            Redactor::new(vec![]),
            10_000,
            crate::audit::AuditCapacityPolicyV1::resolved(10_000),
            profile,
        )
        .unwrap();

        let db = Connection::open(&db_path).unwrap();
        // Verify both expression indexes exist in sqlite_master.
        for index_name in [
            "supervision_exports_destination",
            "supervision_cleanups_helper",
        ] {
            let exists: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
                    [index_name],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(exists, 1, "missing index {index_name} on {profile:?}");
        }

        let insert_rows = |db: &Connection, start: usize, end: usize| {
            let mut seq: i64 = db
                .query_row("SELECT MAX(seq) FROM events", [], |r| r.get(0))
                .unwrap();
            let tx = db.unchecked_transaction().unwrap();
            for i in start..end {
                seq += 1;
                let op_export = format!("op-export-{i}");
                let dest_ref = format!("dest-ref-{i}");
                let export_payload = serde_json::json!({
                    "id": format!("evt-exp-{i}"),
                    "timestamp": "2026-12-02T00:00:00Z",
                    "source": "gateway",
                    "kind": "control.supervision.transition",
                    "provenance": "observed",
                    "data": {
                        "version": 2,
                        "input": {
                            "action": "export",
                            "request": {
                                "version": 1,
                                "operation_id": op_export,
                                "worker_id": "worker-1",
                                "attempt_id": "attempt-1",
                                "destination_ref": dest_ref,
                                "destination_intent_hash": "d".repeat(64)
                            }
                        }
                    }
                })
                .to_string();
                tx.execute(
                    "INSERT INTO events(seq,id,received_at,prev_hash,hash,payload,kind)
                     VALUES(?1,?2,'2026-12-02T00:00:00Z','p','h',?3,'control.supervision.transition')",
                    rusqlite::params![seq, format!("evt-exp-{i}"), export_payload],
                )
                .unwrap();

                seq += 1;
                let helper_id = format!("helper-id-{i}");
                let cleanup_payload = serde_json::json!({
                    "id": format!("evt-cln-{i}"),
                    "timestamp": "2026-12-02T00:00:00Z",
                    "source": "gateway",
                    "kind": "control.supervision.transition",
                    "provenance": "observed",
                    "data": {
                        "version": 2,
                        "input": {
                            "action": "helper_cleanup",
                            "request": {
                                "version": 1,
                                "operation_id": format!("op-cleanup-{i}"),
                                "helper_id": helper_id,
                                "removed": true
                            }
                        }
                    }
                })
                .to_string();
                tx.execute(
                    "INSERT INTO events(seq,id,received_at,prev_hash,hash,payload,kind)
                     VALUES(?1,?2,'2026-12-02T00:00:00Z','p','h',?3,'control.supervision.transition')",
                    rusqlite::params![seq, format!("evt-cln-{i}"), cleanup_payload],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        };

        let check_query = |db: &Connection, sql: &str, param: &str, expected_index: &str| {
            let plan: Vec<String> = db
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([param], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                plan.iter().any(|line| line.contains(expected_index)),
                "query plan did not use {expected_index}: {plan:?}"
            );
            let mut stmt = db.prepare(sql).unwrap();
            let rows: Vec<String> = stmt
                .query_map([param], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert_eq!(rows.len(), 1);
            let fullscan = stmt.get_status(StatementStatus::FullscanStep);
            let vm_steps = stmt.get_status(StatementStatus::VmStep);
            assert_eq!(
                fullscan, 0,
                "expected 0 fullscan steps for {expected_index}"
            );
            vm_steps
        };

        let export_sql = "SELECT payload FROM events
             WHERE kind='control.supervision.transition'
               AND json_extract(payload,'$.data.input.action')='export'
               AND json_extract(payload,'$.data.input.request.destination_ref')=?1
             ORDER BY seq";
        let cleanup_sql = "SELECT payload FROM events
             WHERE kind='control.supervision.transition'
               AND json_extract(payload,'$.data.input.action')='helper_cleanup'
               AND json_extract(payload,'$.data.input.request.helper_id')=?1
             ORDER BY seq";

        // 100 synthetic rows
        insert_rows(&db, 0, 100);
        let export_steps_100 = check_query(
            &db,
            export_sql,
            "dest-ref-73",
            "supervision_exports_destination",
        );
        let cleanup_steps_100 = check_query(
            &db,
            cleanup_sql,
            "helper-id-73",
            "supervision_cleanups_helper",
        );

        // Grow 10x to 1,000 synthetic rows: index lookup cost must stay O(1)!
        insert_rows(&db, 100, 1000);
        let export_steps_1000 = check_query(
            &db,
            export_sql,
            "dest-ref-733",
            "supervision_exports_destination",
        );
        let cleanup_steps_1000 = check_query(
            &db,
            cleanup_sql,
            "helper-id-733",
            "supervision_cleanups_helper",
        );
        assert!(
            export_steps_1000 <= export_steps_100 + 20,
            "export lookup scaled linearly: 100 rows={export_steps_100}, 1000 rows={export_steps_1000}"
        );
        assert!(
            cleanup_steps_1000 <= cleanup_steps_100 + 20,
            "cleanup lookup scaled linearly: 100 rows={cleanup_steps_100}, 1000 rows={cleanup_steps_1000}"
        );
    }

    measure_profile(crate::audit::fresh_tenant::FreshTenantProfile::Store15);
    measure_profile(crate::audit::fresh_tenant::FreshTenantProfile::Store16(
        crate::control::egress_flow::Source16EgressLimitsV1 {
            max_open_flows: 16,
            max_retained_flows: 64,
        },
    ));
}
