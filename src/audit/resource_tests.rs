//! Local, opt-in faults at the filesystem boundary; SQLite and the Store stay real.
use super::*;
use std::{io, os::unix::fs::PermissionsExt, sync::atomic::AtomicUsize};

mod api_cases;

type Hook = Box<dyn FnMut() -> anyhow::Result<()> + Send>;

#[derive(Default)]
pub(super) struct StorageHook(Mutex<Option<Hook>>);

impl StorageHook {
    pub(super) fn run(&self) -> anyhow::Result<()> {
        if let Some(hook) = self.0.lock().unwrap().as_mut() {
            hook()?;
        }
        Ok(())
    }

    pub(super) fn set(&self, hook: impl FnMut() -> anyhow::Result<()> + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(hook));
    }
}

fn fixture() -> (tempfile::TempDir, Store) {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(
        &directory.path().join("audit.sqlite"),
        Redactor::new(vec![]),
        100,
    )
    .unwrap();
    (directory, store)
}

fn fail_names_on(store: &Store, nth: usize, code: i32) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    store.backing.test_hook.set(move || {
        let call = observed.fetch_add(1, Ordering::SeqCst) + 1;
        if call == nth {
            return Err(io::Error::from_raw_os_error(code)).context("injected metadata failure");
        }
        Ok(())
    });
    calls
}

fn typed_code(error: &anyhow::Error, code: i32) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.raw_os_error() == Some(code))
    })
}

// A descriptor shortage suspends the Store without changing what its
// connection has validated: a rolled-back transaction is carried over by its
// witness and a known COMMIT publishes its own changes first. Recovery then
// checks catalog, quota and witness, without the chain or the replay.
#[test]
fn descriptor_shortage_at_every_store_boundary_recovers_from_the_validated_snapshot() {
    for code in [libc::EMFILE, libc::ENFILE] {
        for (operation, nth, committed) in [
            ("events", 1, false),
            ("head", 1, false),
            ("integrity", 1, false),
            ("begin_before", 1, false),
            ("begin_after", 2, false),
            ("commit_before", 3, false),
            ("commit_after", 4, true),
        ] {
            let (_directory, store) = fixture();
            let before = store.integrity().unwrap().event_count;
            let event = Event::new("fixture.resource_boundary");
            let calls = fail_names_on(&store, nth, code);
            let result = match operation {
                "events" => store.events(&EventQuery::default()).map(|_| ()),
                "head" => store.head().map(|_| ()),
                "integrity" => store.integrity().map(|_| ()),
                _ => store.append(event.clone()).map(|_| ()),
            };
            let error = result.expect_err("the faulted request must never be acknowledged");
            assert!(typed_code(&error, code), "{operation}: {error:#}");
            assert!(calls.load(Ordering::SeqCst) >= nth);
            assert!(
                !store.healthy(),
                "{operation}: authority opened before validation"
            );
            // No explicit integrity endpoint, reopen, or lease reset: an ordinary
            // validating read must recover this same live origin automatically.
            let checks = super::content_check_probe::counts();
            let events = store.events(&EventQuery::default()).unwrap();
            let now = super::content_check_probe::counts();
            assert_eq!(
                [now[1] - checks[1], now[2] - checks[2]],
                [0, 0],
                "{operation}: recovery rescanned the unchanged chain"
            );
            assert!(
                store.healthy(),
                "{operation}: resource error latched permanently"
            );
            assert_eq!(events.len() as u64, before + u64::from(committed));
            let stored = store.append(event.clone()).unwrap();
            assert_eq!(store.append(event).unwrap().seq, stored.seq);
            assert_eq!(store.integrity().unwrap().event_count, before + 1);
        }
    }
}

#[test]
fn retention_confirms_the_committed_segment_after_a_filesystem_ack_failure() {
    use crate::audit::retention::{
        AuditRetentionPolicyV1, ReclaimClassV1, RetentionApplyRequest,
        failure::{code, refusal},
    };

    let (directory, store) = fixture();
    for (index, migrate) in [
        Store::migrate_control_v3,
        Store::migrate_identity_v4,
        Store::migrate_human_access_v5,
        Store::migrate_workload_v6,
        Store::migrate_human_brokers_v7,
        Store::migrate_kubernetes_create_v8,
        Store::migrate_kubernetes_policy_v9,
        Store::migrate_human_workers_v10,
        Store::migrate_kubernetes_session_reservations_v11,
        Store::migrate_broker_checkpoints_v12,
        Store::migrate_kubernetes_recovery_v13,
    ]
    .into_iter()
    .enumerate()
    {
        migrate(&store, &directory.path().join(format!("before-{index}"))).unwrap();
    }
    store
        .install_audit_retention(&directory.path().join("pre-retention.sqlite"))
        .unwrap();
    for _ in 0..4 {
        store.append(Event::new("fixture.retention")).unwrap();
    }
    let policy = AuditRetentionPolicyV1 {
        version: 1,
        min_age_seconds: 86_400,
        keep_recent_events: 1,
        max_segment_events: 100,
        classes: vec![ReclaimClassV1::Ordinary],
    };
    let now = chrono::Utc::now() + chrono::Duration::days(2);
    let positions = std::collections::BTreeSet::new();
    let planned = store
        .audit_retention_plan(&policy, now, None, &positions)
        .unwrap();
    let archive = directory.path().join("segment");
    let request = RetentionApplyRequest {
        policy: &policy,
        now,
        through_seq: planned.plan.last_seq,
        expect_plan_sha256: &planned.plan_sha256,
        archive_dir: &archive,
        kept_positions: &positions,
    };
    let before = store.head().unwrap();
    // A separate read connection can see the ledger row only once the
    // maintenance transaction has committed.
    let observer = Connection::open_with_flags(
        directory.path().join("audit.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut awaiting_ack = true;
    store.backing.test_hook.set(move || {
        if awaiting_ack
            && observer.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_retention_segments)",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            awaiting_ack = false;
            return Err(io::Error::from_raw_os_error(libc::EMFILE))
                .context("injected postcommit retention metadata failure");
        }
        Ok(())
    });

    let error = store.apply_audit_retention(&request).unwrap_err();
    assert!(typed_code(&error, libc::EMFILE));
    assert_eq!(refusal(&error).unwrap().code, code::COMMIT_UNCONFIRMED);
    let committed = audit_head(&store.db.lock().unwrap()).unwrap();
    assert_eq!(committed.0, before + 1);
    let replayed = store.apply_audit_retention(&request).unwrap();
    assert_eq!(replayed.retention_event_seq, committed.0);
    assert_eq!(replayed.retention_event_hash, committed.1);
    assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), committed);
    let report = store.verify_audit_archives(&[archive]).unwrap();
    assert_eq!(report.verdict, "verified");
    assert_eq!(report.segments_verified, 1);
}

#[test]
fn suspended_origin_recovers_before_append_or_redaction_attachment() {
    for recover_by_append in [true, false] {
        let (_directory, store) = fixture();
        let store = Arc::new(store);
        let sibling = store.sibling().unwrap();
        fail_names_on(&store, 1, libc::EMFILE);
        assert!(store.events(&EventQuery::default()).is_err());
        assert!(!store.healthy());
        assert!(
            !sibling.healthy(),
            "suspension must cover the shared origin"
        );
        if recover_by_append {
            store
                .append(Event::new("fixture.recovery_by_append"))
                .unwrap();
        } else {
            let attached = store
                .with_additional_redaction(&Redactor::new(vec!["SyntheticResourceCanary".into()]))
                .unwrap();
            assert!(Arc::ptr_eq(
                &store.supervision_lease,
                &attached.supervision_lease
            ));
            attached
                .append(Event::new("fixture.recovery_by_attachment"))
                .unwrap();
        }
        assert!(store.healthy() && sibling.healthy());
        assert!(store.integrity().unwrap().valid);
    }
}

#[test]
fn permanent_io_unknown_error_and_error_text_never_restore_authority() {
    for code in [libc::EIO, libc::EACCES, libc::ENOENT, libc::ENOMEM] {
        let (_directory, store) = fixture();
        fail_names_on(&store, 1, code);
        let error = store
            .append(Event::new("fixture.permanent_failure"))
            .unwrap_err();
        assert!(typed_code(&error, code));
        assert!(!store.healthy());
        assert!(store.integrity().unwrap().valid);
        assert!(
            !store.healthy(),
            "unclassified IO must remain permanently closed"
        );
        assert!(
            store
                .append(Event::new("fixture.refused_after_permanent"))
                .is_err()
        );
    }
    let (_directory, store) = fixture();
    let mut first = true;
    store.backing.test_hook.set(move || {
        if std::mem::take(&mut first) {
            anyhow::bail!("Too many open files (os error {})", libc::EMFILE);
        }
        Ok(())
    });
    assert!(store.append(Event::new("fixture.untyped_error")).is_err());
    assert!(store.integrity().unwrap().valid);
    assert!(
        !store.healthy(),
        "formatted text must never be classified as an OS error"
    );
}

#[test]
fn resource_recovery_does_not_skip_metadata_schema_or_chain_validation() {
    for mutation in [
        "UPDATE quota SET bytes=0",
        "CREATE INDEX unexpected_resource_recovery ON events(kind)",
        "UPDATE events SET hash='tampered'",
        "UPDATE control_meta SET genesis_hash='tampered'",
    ] {
        let (_directory, store) = fixture();
        fail_names_on(&store, 1, libc::EMFILE);
        assert!(store.append(Event::new("fixture.pre_tamper")).is_err());
        store.db.lock().unwrap().execute_batch(mutation).unwrap();
        assert!(store.events(&EventQuery::default()).is_err(), "{mutation}");
        assert!(!store.healthy(), "{mutation}");
        assert!(
            store
                .append(Event::new("fixture.refused_after_tamper"))
                .is_err()
        );
    }
}

#[test]
fn successful_sqlite_commit_keeps_the_new_rollback_floor_when_names_are_unavailable() {
    let (_directory, store) = fixture();
    let sibling = store.sibling().unwrap();
    let before = store.head().unwrap();
    fail_names_on(&store, 4, libc::EMFILE);
    let error = store
        .append(Event::new("fixture.committed_without_ack"))
        .unwrap_err();
    assert!(typed_code(&error, libc::EMFILE));
    {
        let db = store.db.lock().unwrap();
        let committed: i64 = db
            .query_row("SELECT max(seq) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            committed,
            before + 1,
            "postcommit fault must follow a real durable mutation"
        );
        // Restore a valid earlier chain in the same inode/connection. Its quota
        // matches that prefix, so only the retained newer witness rejects it.
        db.execute("DELETE FROM events WHERE seq>?1", [before])
            .unwrap();
        db.execute("UPDATE quota SET bytes=(SELECT SUM(length(CAST(payload AS BLOB))) FROM events) WHERE id=1", []).unwrap();
        assert!(Store::check_integrity(&db).unwrap().valid);
        Store::validate_metadata(&db, store.tenant_id()).unwrap();
    }
    assert!(
        store.events(&EventQuery::default()).is_err(),
        "rollback crossed the retained witness"
    );
    assert!(!store.healthy() && !sibling.healthy());
    assert!(
        store
            .append(Event::new("fixture.refused_rollback"))
            .is_err()
    );
}

#[test]
fn activation_from_an_unacknowledged_migration_is_retained_but_never_inferred() {
    let (directory, store) = fixture();
    let observer = Connection::open(directory.path().join("audit.sqlite")).unwrap();
    let seen_commit = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&seen_commit);
    store.backing.test_hook.set(move || {
        let version: i64 = observer.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version == 3 && !observed.swap(true, Ordering::SeqCst) {
            return Err(io::Error::from_raw_os_error(libc::ENFILE))
                .context("postmigration names unavailable");
        }
        Ok(())
    });
    let error = store
        .migrate_control_v3(&directory.path().join("backup-v2.sqlite"))
        .unwrap_err();
    assert!(typed_code(&error, libc::ENFILE), "{error:#}");
    assert!(seen_commit.load(Ordering::SeqCst));
    assert!(!store.healthy());
    assert!(
        !store.lock_supervision_lease().unwrap().active,
        "activation escaped before name verification"
    );
    assert!(
        store.supervision_state().unwrap().active,
        "the exact pending activation was lost"
    );
    let reopened = Store::open(
        &directory.path().join("audit.sqlite"),
        Redactor::new(vec![]),
        100,
    )
    .unwrap();
    assert!(
        !reopened.supervision_state().unwrap().active,
        "schema alone must never recreate execution authority"
    );
}

#[test]
fn sibling_alone_reconciles_a_postcommit_fault_before_exact_replay_and_activation() {
    use crate::identity::{
        HumanAccountV1, IdentityChangeV1, IdentityMutationV1, LegacyControlRoleV1, PrincipalRefV1,
    };

    let (directory, first) = fixture();
    first
        .migrate_control_v3(&directory.path().join("backup-v2.sqlite"))
        .unwrap();
    first
        .migrate_identity_v4(&directory.path().join("backup-v3.sqlite"))
        .unwrap();
    first
        .migrate_human_access_v5(&directory.path().join("backup-v4.sqlite"))
        .unwrap();
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: "909d9572-f1a2-4a53-ad8b-a741030a2b18".into(),
        account_id: uuid::Uuid::new_v4().to_string(),
    };
    first
        .mutate_identity(&IdentityMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            actor: PrincipalRefV1::LegacyControl {
                credential_id: "resource-recovery-fixture".into(),
                role: LegacyControlRoleV1::Runner,
            },
            change: IdentityChangeV1::Account {
                expected_revision: 0,
                account: HumanAccountV1 {
                    version: 1,
                    principal: principal.clone(),
                    display_name: "Resource recovery reader".into(),
                    revision: 1,
                    active: true,
                },
            },
        })
        .unwrap();
    let sibling = first.sibling().unwrap();
    let before_head = first.head().unwrap();
    let before_bytes: i64 = first
        .db
        .lock()
        .unwrap()
        .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
        .unwrap();
    let committed = {
        let mut db = first.db.lock().unwrap();
        let tx = first.begin_checked(&mut db).unwrap();
        let receipt = first
            .record_human_read(&tx, &principal, None, "identity", 1, &Redactor::new(vec![]))
            .unwrap();
        let stored = tx
            .query_row(
                "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE id=?1",
                [&receipt.audit_event_id],
                row_event,
            )
            .unwrap();
        // Begin and the typed append are complete; the second names check
        // below is therefore after SQLite commit, not a preflight refusal.
        fail_names_on(&first, 2, libc::EMFILE);
        let error = first.commit_checked(tx).unwrap_err();
        assert!(typed_code(&error, libc::EMFILE));
        stored
    };
    let payload_bytes: i64 = first
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT length(CAST(payload AS BLOB)) FROM events WHERE id=?1",
            [&committed.event.id],
            |r| r.get(0),
        )
        .unwrap();
    let payload_bytes = u64::try_from(payload_bytes).unwrap();
    assert_eq!(committed.seq, before_head + 1);
    assert!(!first.healthy() && !sibling.healthy());
    assert_eq!(
        first
            .supervision_lease
            .capacity
            .lock()
            .unwrap()
            .tenant
            .events,
        0
    );
    // Only B performs a validating access. A's private/raw observations above
    // cannot restore the shared origin or publish its previously pending debit.
    let observed = sibling.events(&EventQuery::default()).unwrap();
    assert_eq!(observed.len() as i64, before_head + 1);
    assert!(first.healthy() && sibling.healthy());
    assert_eq!(
        first.lock_supervision_lease().unwrap().floor,
        (committed.seq, committed.hash.clone())
    );
    let replay = {
        let mut db = first.db.lock().unwrap();
        let tx = first.begin_checked(&mut db).unwrap();
        let (event, payload) = first.prepare_event(committed.event.clone()).unwrap();
        let replay = first
            .append_human_in_transaction(&tx, event, payload, &principal)
            .unwrap();
        first.commit_checked(tx).unwrap();
        replay
    };
    assert_eq!(replay.seq, committed.seq);
    assert_eq!(replay.hash, committed.hash);
    assert_eq!(replay.event.id, committed.event.id);
    let (head, copies, bytes): (i64, i64, i64) = first
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT (SELECT max(seq) FROM events),(SELECT count(*) FROM events WHERE id=?1),bytes FROM quota WHERE id=1",
            [&committed.event.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(head, before_head + 1);
    assert_eq!(copies, 1);
    assert_eq!(bytes as u64, before_bytes as u64 + payload_bytes);
    {
        let cache = first.supervision_lease.capacity.lock().unwrap();
        let expected = AuditCapacityV1 {
            events: 1,
            bytes: payload_bytes,
        };
        assert_eq!(cache.tenant, expected);
        assert_eq!(cache.principals[&principal.key().unwrap()], expected);
    }
    assert!(first.integrity().unwrap().valid);

    // A separate fresh origin exercises the exact pending activation as well.
    // B exists before migration and alone reconciles A's unacknowledged commit.
    let (directory, first) = fixture();
    let sibling = first.sibling().unwrap();
    let observer = Connection::open(directory.path().join("audit.sqlite")).unwrap();
    let mut faulted = false;
    first.backing.test_hook.set(move || {
        let version: i64 = observer.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version == 3 && !std::mem::replace(&mut faulted, true) {
            return Err(io::Error::from_raw_os_error(libc::ENFILE))
                .context("postmigration sibling recovery");
        }
        Ok(())
    });
    let error = first
        .migrate_control_v3(&directory.path().join("backup-v2.sqlite"))
        .unwrap_err();
    assert!(typed_code(&error, libc::ENFILE));
    assert!(!first.healthy() && !sibling.healthy());
    {
        let lease = first.lock_supervision_lease().unwrap();
        assert!(!lease.active);
        assert!(lease.pending_activation);
    }
    let recovered = sibling.supervision_state().unwrap();
    assert!(recovered.active);
    let recovered_floor = sibling.lock_supervision_lease().unwrap().floor.clone();
    assert!(first.healthy() && sibling.healthy());
    {
        let lease = first.lock_supervision_lease().unwrap();
        assert!(lease.active);
        assert!(!lease.pending_activation);
        assert_eq!(lease.floor, recovered_floor);
    }
    assert!(first.supervision_state().unwrap().active);
    assert_eq!(first.head().unwrap(), recovered_floor.0);
    let reopened = Store::open(
        &directory.path().join("audit.sqlite"),
        Redactor::new(vec![]),
        100,
    )
    .unwrap();
    assert!(!reopened.supervision_state().unwrap().active);
}

#[test]
fn identity_substitution_and_poison_stay_permanent_after_resource_suspension() {
    let (directory, store) = fixture();
    fail_names_on(&store, 1, libc::EMFILE);
    assert!(store.events(&EventQuery::default()).is_err());
    let original = directory.path().join("audit.sqlite");
    let retained = directory.path().join("preserved.sqlite");
    std::fs::rename(&original, &retained).unwrap();
    assert!(store.events(&EventQuery::default()).is_err());
    std::fs::rename(&retained, &original).unwrap();
    assert!(store.integrity().unwrap().valid);
    assert!(!store.healthy());

    let (_directory, store) = fixture();
    let store = Arc::new(store);
    let poison = Arc::clone(&store);
    assert!(
        std::thread::spawn(move || {
            let _lease = poison.supervision_lease.state.lock().unwrap();
            panic!("fixture lease poison");
        })
        .join()
        .is_err()
    );
    assert!(store.events(&EventQuery::default()).is_err());
    assert!(!store.healthy());
    assert!(store.integrity().is_err());
}

fn trigger_real_sqlite_full(store: &Store) -> (i64, (i64, String), i64) {
    let previous: i64 = {
        let db = store.db.lock().unwrap();
        let previous: i64 = db
            .pragma_query_value(None, "max_page_count", |row| row.get(0))
            .unwrap();
        let pages: i64 = db
            .pragma_query_value(None, "page_count", |row| row.get(0))
            .unwrap();
        let limit = pages + 1;
        assert!(previous > limit);
        db.pragma_update(None, "max_page_count", limit).unwrap();
        previous
    };
    for index in 0..256 {
        let before_head = audit_head(&store.db.lock().unwrap()).unwrap();
        let before_quota: i64 = store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
            .unwrap();
        let mut event = Event::new("fixture.sqlite_full");
        event.data = json!({"index": index, "padding": "p".repeat(128)});
        match store.append(event) {
            Ok(_) => continue,
            Err(error) => {
                assert!(
                    storage::disk_full(&error),
                    "expected typed SQLITE_FULL error, got {error:#}"
                );
                assert!(
                    error.chain().any(|cause| matches!(
                        cause.downcast_ref::<rusqlite::Error>(),
                        Some(rusqlite::Error::SqliteFailure(code, _))
                            if code.code == rusqlite::ErrorCode::DiskFull
                    )),
                    "expected rusqlite DiskFull in error chain, got {error:#}"
                );
                assert_eq!(audit_head(&store.db.lock().unwrap()).unwrap(), before_head);
                let after_quota: i64 = store
                    .db
                    .lock()
                    .unwrap()
                    .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(after_quota, before_quota);
                return (previous, before_head, before_quota);
            }
        }
    }
    panic!("bounded SQLite max_page_count did not trigger real SQLITE_FULL within 256 appends");
}

fn fixture_with_events_budget(max_events: u64) -> (tempfile::TempDir, Store) {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::open(
        &directory.path().join("audit.sqlite"),
        Redactor::new(vec![]),
        max_events,
    )
    .unwrap();
    (directory, store)
}

#[test]
fn sqlite_full_and_enospc_suspend_recoverably_and_require_full_revalidation() {
    // Part 1: real SQLITE_FULL during write/commit suspends recoverably and forces
    // full schema, metadata, hash-chain and control revalidation even via a sibling.
    let (_directory, store) = fixture_with_events_budget(1000);
    let sibling = store.sibling().unwrap();
    let (previous_limit, before_head, before_quota) = trigger_real_sqlite_full(&store);
    assert!(
        !store.healthy() && !sibling.healthy(),
        "disk-full must suspend the shared supervision origin"
    );
    assert!(
        store.permanently_healthy() && sibling.permanently_healthy(),
        "transient SQLITE_FULL on rolled-back write must not permanently latch the store"
    );
    assert!(store.supervision_lease.suspended.load(Ordering::Acquire));
    assert!(
        store
            .supervision_lease
            .full_revalidation_required
            .load(Ordering::Acquire)
    );

    // Restoring disk space alone does not clear suspension before validated access.
    store
        .db
        .lock()
        .unwrap()
        .pragma_update(None, "max_page_count", previous_limit)
        .unwrap();
    assert!(!store.healthy() && !sibling.healthy());

    // Recovery via sibling (whose own per-connection snapshot did not change) MUST
    // still run full hash-chain + control projection revalidation before reopening.
    let checks = super::content_check_probe::counts();
    let events = sibling.events(&EventQuery::default()).unwrap();
    let now = super::content_check_probe::counts();
    assert!(
        now[1] - checks[1] >= 1 && now[2] - checks[2] >= 1,
        "disk-full recovery must not skip full chain/control validation: delta={:?}",
        [now[1] - checks[1], now[2] - checks[2]]
    );
    assert_eq!(events.len() as i64, before_head.0);
    assert!(store.healthy() && sibling.healthy());
    assert!(
        !store
            .supervision_lease
            .full_revalidation_required
            .load(Ordering::Acquire)
    );

    // Subsequent checked writes commit cleanly on top of the exact rolled-back head.
    let appended = store
        .append(Event::new("fixture.after_sqlite_full"))
        .unwrap();
    assert_eq!(appended.seq, before_head.0 + 1);
    let after_quota: i64 = store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
        .unwrap();
    assert!(after_quota > before_quota);
    assert!(store.integrity().unwrap().valid);

    // Part 2: typed OS ENOSPC at pre-commit and post-commit storage boundaries also
    // suspends recoverably and requires full revalidation before reopening.
    for (operation, nth, committed) in [
        ("begin_before", 1, false),
        ("commit_before", 3, false),
        ("commit_after", 4, true),
    ] {
        let (_directory, store) = fixture();
        let before = store.integrity().unwrap().event_count;
        let event = Event::new("fixture.enospc_boundary");
        let calls = fail_names_on(&store, nth, libc::ENOSPC);
        let error = store
            .append(event.clone())
            .expect_err("faulted ENOSPC write must never be acknowledged");
        assert!(storage::disk_full(&error), "{operation}: {error:#}");
        assert!(typed_code(&error, libc::ENOSPC), "{operation}: {error:#}");
        assert!(calls.load(Ordering::SeqCst) >= nth);
        assert!(
            !store.healthy(),
            "{operation}: authority must stay suspended"
        );
        assert!(
            store.permanently_healthy(),
            "{operation}: typed ENOSPC must remain recoverable"
        );
        assert!(
            store
                .supervision_lease
                .full_revalidation_required
                .load(Ordering::Acquire),
            "{operation}: ENOSPC must require full revalidation"
        );

        let checks = super::content_check_probe::counts();
        let events = store.events(&EventQuery::default()).unwrap();
        let now = super::content_check_probe::counts();
        assert!(
            now[1] - checks[1] >= 1 && now[2] - checks[2] >= 1,
            "{operation}: ENOSPC recovery skipped full chain/control revalidation"
        );
        assert!(store.healthy(), "{operation}: store did not recover");
        assert_eq!(events.len() as u64, before + u64::from(committed));
        let stored = store.append(event.clone()).unwrap();
        assert_eq!(store.append(event).unwrap().seq, stored.seq);
        assert_eq!(store.integrity().unwrap().event_count, before + 1);
    }
}

#[test]
fn sqlite_full_suspension_permanently_latches_on_tamper_corruption_or_untyped_text() {
    // Genuine tampering/corruption while suspended after real SQLITE_FULL MUST fail
    // revalidation and permanently latch the store refused.
    for mutation in [
        "UPDATE quota SET bytes=0",
        "CREATE INDEX unexpected_disk_full_recovery ON events(kind)",
        "UPDATE events SET hash='tampered'",
        "UPDATE control_meta SET genesis_hash='tampered'",
    ] {
        let (_directory, store) = fixture_with_events_budget(1000);
        let (previous_limit, _, _) = trigger_real_sqlite_full(&store);
        assert!(store.permanently_healthy() && !store.healthy());
        {
            let db = store.db.lock().unwrap();
            db.pragma_update(None, "max_page_count", previous_limit)
                .unwrap();
            db.execute_batch(mutation).unwrap();
        }
        assert!(
            store.events(&EventQuery::default()).is_err(),
            "tamper must fail disk-full recovery: {mutation}"
        );
        assert!(
            !store.permanently_healthy() && !store.healthy(),
            "tamper during disk-full recovery must permanently latch: {mutation}"
        );
        let follow_up = store
            .append(Event::new("fixture.refused_after_disk_full_tamper"))
            .unwrap_err();
        assert!(
            format!("{follow_up:#}")
                .contains("audit integrity failure is latched; recovery required"),
            "store must remain permanently latched after tamper ({mutation}): {follow_up:#}"
        );
    }

    // Untyped error text mentioning disk full or ENOSPC must NEVER trigger recoverable
    // suspension; only typed SQLITE_FULL / OS ENOSPC is classified.
    for fake_message in [
        "database or disk is full",
        "No space left on device (os error 28)",
    ] {
        let (_directory, store) = fixture();
        let mut first = true;
        store.backing.test_hook.set(move || {
            if std::mem::take(&mut first) {
                anyhow::bail!("{fake_message}");
            }
            Ok(())
        });
        let error = store
            .append(Event::new("fixture.fake_disk_full"))
            .unwrap_err();
        assert!(!storage::disk_full(&error));
        assert!(!store.permanently_healthy() && !store.healthy());
        assert!(store.integrity().unwrap().valid);
        assert!(
            !store.permanently_healthy() && !store.healthy(),
            "formatted text '{fake_message}' must stay permanently latched"
        );
        assert!(
            store
                .append(Event::new("fixture.refused_after_fake_disk_full"))
                .is_err()
        );
    }
}

fn supervised_fixture_with_event() -> (tempfile::TempDir, Store) {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let store = Store::create_supervised_for_tenant(
        &directory.path().join("audit.sqlite"),
        "tenant-a",
        Redactor::new(vec![]),
        1000,
        &directory.path().join("before-v3.sqlite"),
    )
    .unwrap();
    let mut event = Event::new("fixture.supervised_read_seed");
    event.agent_id = Some("agent-latch-check".into());
    event.sandbox_id = Some("sandbox-latch-check".into());
    store.append(event).unwrap();
    assert!(store.lock_supervision_lease().unwrap().active);
    assert!(!store.events(&EventQuery::default()).unwrap().is_empty());
    assert!(!store.entities(false).unwrap().is_empty());
    assert!(!store.entities(true).unwrap().is_empty());
    assert!(store.overview().is_ok());
    (directory, store)
}

#[test]
fn rollback_failure_and_permanent_latch_block_reads_and_clear_lease_authority() {
    // (1) Drop of CheckedTransaction when SQLite remains non-autocommit must
    // atomically invalidate SupervisionLease (clearing lease.active) and block
    // every verify_storage read (events/entities/overview) even with !suspended.
    for explicit_rollback in [false, true] {
        let (_directory, store) = supervised_fixture_with_event();
        {
            let mut db = store.db.lock().unwrap();
            let mut tx = store.begin_checked(&mut db).unwrap();
            assert!(tx.lease.active);
            // Simulate an unrolled-back open transaction when the checked tx
            // ends (witness no-op while SQLite remains outside autocommit).
            tx.witness.committed();
            assert!(!tx.connection.is_autocommit());
            if explicit_rollback {
                let _ = tx.rollback();
            } else {
                drop(tx);
            }
            db.execute_batch("ROLLBACK").unwrap();
        }
        assert!(!store.permanently_healthy());
        assert!(!store.healthy());
        assert!(
            !store.supervision_lease.suspended.load(Ordering::Acquire),
            "rollback failure latches permanently without relying on suspension"
        );
        {
            let lease = store.lock_supervision_lease().unwrap();
            assert!(!lease.active, "rollback failure must clear lease.active");
            assert!(!lease.pending_activation);
            assert!(
                lease.invalidated,
                "rollback failure must set lease.invalidated"
            );
        }
        assert!(store.events(&EventQuery::default()).is_err());
        assert!(store.entities(false).is_err());
        assert!(store.entities(true).is_err());
        assert!(store.overview().is_err());
        assert!(
            store
                .append(Event::new("fixture.blocked_after_rollback_failure"))
                .is_err()
        );
    }

    // (2) Even if only the Store permanent latch (`unhealthy`) is set while
    // `!suspended` and `lease.invalidated == false`, every verify_storage read
    // entry point (`events`, `entities`, `overview`) must fail closed on first
    // call and clear `lease.active`.
    for first_read in [
        "events",
        "entities_agents",
        "entities_sandboxes",
        "overview",
    ] {
        let (_directory, store) = supervised_fixture_with_event();
        store.latch_integrity_failure_for_test();
        assert!(!store.permanently_healthy());
        assert!(!store.supervision_lease.suspended.load(Ordering::Acquire));
        assert!(store.lock_supervision_lease().unwrap().active);

        let err = match first_read {
            "events" => store.events(&EventQuery::default()).unwrap_err(),
            "entities_agents" => store.entities(false).unwrap_err(),
            "entities_sandboxes" => store.entities(true).unwrap_err(),
            "overview" => store.overview().unwrap_err(),
            _ => unreachable!(),
        };
        assert!(
            format!("{err:#}").contains("audit integrity failure is latched; recovery required"),
            "{first_read}: expected latched refusal, got {err:#}"
        );
        {
            let lease = store.lock_supervision_lease().unwrap();
            assert!(!lease.active, "{first_read}: lease.active must be cleared");
            assert!(lease.invalidated, "{first_read}: lease must be invalidated");
        }
        assert!(store.events(&EventQuery::default()).is_err());
        assert!(store.entities(false).is_err());
        assert!(store.entities(true).is_err());
        assert!(store.overview().is_err());
    }
}

#[test]
fn v03_sqlite_ioerr_write_quota_and_legacy_busy_commit_do_not_permanently_latch() {
    // (1) Typed SQLITE_IOERR_WRITE / FSYNC / SHMSIZE and OS EFBIG / EDQUOT classify as
    // recoverable disk/capacity exhaustion, while generic IO/corruption stay permanent.
    for ext in [
        rusqlite::ffi::SQLITE_IOERR_WRITE,
        rusqlite::ffi::SQLITE_IOERR_FSYNC,
        rusqlite::ffi::SQLITE_IOERR_SHMSIZE,
    ] {
        let err: anyhow::Error = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::SystemIoFailure,
                extended_code: ext,
            },
            None,
        )
        .into();
        assert!(
            storage::disk_full(&err),
            "extended code {ext} should be recoverable"
        );
    }
    let read_ioerr: anyhow::Error = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ErrorCode::SystemIoFailure,
            extended_code: rusqlite::ffi::SQLITE_IOERR_READ,
        },
        None,
    )
    .into();
    assert!(!storage::disk_full(&read_ioerr));
    let corrupt: anyhow::Error = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
        None,
    )
    .into();
    assert!(!storage::disk_full(&corrupt));

    for code in [libc::EFBIG, libc::EDQUOT] {
        let (_directory, store) = fixture();
        fail_names_on(&store, 1, code);
        let err = store.append(Event::new("fixture.v03_quota")).unwrap_err();
        assert!(
            storage::disk_full(&err),
            "os error {code} should be recoverable"
        );
        assert!(store.permanently_healthy());
        assert!(!store.healthy());
        assert!(store.events(&EventQuery::default()).is_ok());
        assert!(store.healthy());
    }

    // (2) Legacy DELETE-journal Store hitting SQLITE_BUSY during COMMIT (concurrent reader
    // holding a SHARED lock past busy_timeout) rolls back cleanly without latching unhealthy.
    let (directory, store) = fixture();
    {
        let db = store.db.lock().unwrap();
        let mode: String = db
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "delete");
        db.busy_timeout(std::time::Duration::from_millis(25))
            .unwrap();
    }
    let before_head = store.head().unwrap();
    let reader = Connection::open(directory.path().join("audit.sqlite")).unwrap();
    reader
        .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM events;")
        .unwrap();
    let busy_err = store
        .append(Event::new("fixture.v03_busy_commit"))
        .unwrap_err();
    assert!(
        review_access::sqlite_busy(&busy_err),
        "expected SQLITE_BUSY on DELETE-mode commit, got: {busy_err:#}"
    );
    assert!(
        store.permanently_healthy() && store.healthy(),
        "SQLITE_BUSY after clean rollback must not permanently latch Store"
    );
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    assert_eq!(store.head().unwrap(), before_head);
    let appended = store.append(Event::new("fixture.v03_after_busy")).unwrap();
    assert_eq!(appended.seq, before_head + 1);
    assert!(store.integrity().unwrap().valid);
}
