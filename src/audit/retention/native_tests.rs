//! Audit retention on native owned Store15 sources. Every operation runs
//! through its scoped entry, with short epochs of the actual owner and the
//! tenant's retained source token around long I/O done outside any epoch.
//! Ordinary activity is written by the test-only fixture seeder: it is
//! fixture setup, never evidence of native event ingestion (R7).
//!
//! The native format16 profile is not exercised here: at this source its
//! owned startup still refuses with `WriterUnavailable`, so no scoped entry
//! can reach a Store16 tenant.
use super::{
    AuditRetentionPolicyV1, PlannedRetentionV1, ReclaimClassV1, RetentionApplyRequest,
    RetentionReceiptV1, SealBrokerHeadV1,
    failure::refusal,
    ledger,
    store::{OwnedEpochs, RetentionPlanV1, TEST_POINT, TRAILING_CAP, TestPoint},
};
use crate::{
    audit::{
        Store, audit_head, content_check_probe, control, review_authority::ReviewAuthorityFailure,
        validate_schema,
    },
    human_authority::native_fixture::{
        MAX_EVENTS, NativeFixture, NativeOpened, thread_cpu_seconds,
    },
    model::Event,
};
use chrono::{Duration, Utc};
use std::{
    collections::BTreeSet,
    io::Write as _,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};

fn policy() -> AuditRetentionPolicyV1 {
    AuditRetentionPolicyV1 {
        version: 1,
        min_age_seconds: 86_400,
        keep_recent_events: 1,
        max_segment_events: 100_000,
        classes: vec![ReclaimClassV1::Ordinary, ReclaimClassV1::HumanRead],
    }
}

fn later() -> chrono::DateTime<Utc> {
    Utc::now() + Duration::days(2)
}

fn code_of(error: &anyhow::Error) -> Option<&'static str> {
    refusal(error).map(|failure| failure.code)
}

/// Private archive parent outside every tenant SQLite namespace.
fn archive_home() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap()
}

fn activity(index: usize) -> Event {
    let mut event = Event::new(if index.is_multiple_of(3) {
        "agent.started"
    } else {
        "command.requested"
    });
    event.session_id = Some(format!("session-{}", index % 4));
    event.agent_id = Some(format!("agent-{}", index % 2));
    event.sandbox_id = Some("sandbox-1".into());
    event.data = serde_json::json!({"index": index, "padding": "x".repeat(200)});
    event
}

fn seed(opened: &NativeOpened, tenant: &str, from: usize, count: usize) {
    for chunk in (from..from + count).collect::<Vec<_>>().chunks(32) {
        opened.seed_events(tenant, chunk.iter().map(|index| activity(*index)).collect());
    }
}

fn head(opened: &NativeOpened, tenant: &str) -> (i64, String) {
    opened.read(tenant, |store, access| {
        store.with_modern_read(access, |tx| audit_head(tx)).unwrap()
    })
}

/// Run `work` with the short epochs of `tenant`'s actual owned source.
fn owned<T>(
    opened: &NativeOpened,
    tenant: &str,
    work: impl FnOnce(&Store, &OwnedEpochs<'_>) -> T,
) -> T {
    let source = opened
        .owner()
        .source_token(opened.source_id(tenant))
        .unwrap();
    work(
        opened.store(tenant),
        &OwnedEpochs {
            owner: opened.owner(),
            source: &source,
        },
    )
}

/// Set the one test action of this thread at `point`.
fn act_at(
    point: TestPoint,
    action: impl FnOnce(&Store, &OwnedEpochs<'_>) -> anyhow::Result<()> + 'static,
) {
    TEST_POINT.with(|slot| *slot.borrow_mut() = Some((point, Box::new(action))));
}

/// A concurrent writer: one ordinary event under a fresh write epoch.
fn append_one(store: &Store, epochs: &OwnedEpochs<'_>) -> anyhow::Result<()> {
    let epoch = epochs.owner.try_write_epoch()?;
    store
        .seed_fixture_events_scoped(&epoch, epochs.source, vec![activity(9_000)])
        .map(|_| ())
}

fn plan(opened: &NativeOpened, tenant: &str) -> anyhow::Result<PlannedRetentionV1> {
    owned(opened, tenant, |store, epochs| {
        store.audit_retention_plan_scoped(epochs, &policy(), later(), None, &BTreeSet::new())
    })
}

fn apply(
    opened: &NativeOpened,
    tenant: &str,
    planned: &PlannedRetentionV1,
    archive: &Path,
) -> anyhow::Result<RetentionReceiptV1> {
    owned(opened, tenant, |store, epochs| {
        store.apply_audit_retention_scoped(
            epochs,
            &RetentionApplyRequest {
                policy: &policy(),
                now: later(),
                through_seq: planned.plan.last_seq,
                expect_plan_sha256: &planned.plan_sha256,
                archive_dir: archive,
                kept_positions: &BTreeSet::new(),
            },
        )
    })
}

fn verify(
    opened: &NativeOpened,
    tenant: &str,
    archives: &[PathBuf],
) -> super::RetentionVerificationV1 {
    owned(opened, tenant, |store, epochs| {
        store
            .verify_audit_archives_scoped(epochs, archives)
            .unwrap()
    })
}

fn segments(opened: &NativeOpened, tenant: &str) -> usize {
    opened.read(tenant, |store, access| {
        store
            .with_modern_read(access, |tx| Ok(ledger::segments(tx)?.len()))
            .unwrap()
    })
}

#[test]
fn a_native_store_is_born_with_retention_and_refuses_install_and_unscoped_entries() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let present = opened.read("A", |store, access| {
        store
            .with_modern_read(access, |tx| {
                Ok((
                    ledger::capability_present(tx)?,
                    ledger::segments(tx)?.is_empty(),
                ))
            })
            .unwrap()
    });
    assert_eq!(present, (true, true));
    let before = head(&opened, "A");

    let backups = archive_home();
    let backup = backups.path().join("pre-retention.sqlite");
    let refused = opened
        .store("A")
        .install_audit_retention(&backup)
        .unwrap_err();
    assert_eq!(code_of(&refused), Some("retention_native_store"));
    assert!(!backup.exists());

    // The historical entries stay closed on an owned native source.
    let unscoped = opened
        .store("A")
        .audit_retention_plan(&policy(), later(), None, &BTreeSet::new())
        .unwrap_err();
    assert!(
        unscoped
            .chain()
            .any(|cause| cause.downcast_ref::<ReviewAuthorityFailure>()
                == Some(&ReviewAuthorityFailure::Required)),
        "{unscoped:#}"
    );
    let export = backups.path().join("export");
    assert!(
        opened
            .store("A")
            .export_audit_archive(&export, None, None)
            .is_err()
    );
    assert!(!export.exists());
    assert!(opened.store("A").verify_audit_archives(&[]).is_err());
    assert_eq!(head(&opened, "A"), before);
}

#[test]
fn a_native_segment_reclaims_ordinary_events_and_verifies_across_reopening() {
    let fixture = NativeFixture::new_owned_local();
    let archives = archive_home();
    let archive_1 = archives.path().join("segment-1");
    let export = archives.path().join("export-1");
    let archive_2 = archives.path().join("segment-2");

    let opened = fixture.open();
    seed(&opened, "A", 0, 40);
    let other_tenant = head(&opened, "B");
    let planned = plan(&opened, "A").unwrap();
    assert_eq!(planned.plan.segment_index, 1);
    assert_eq!(planned.plan.first_seq, 1);
    assert!(planned.plan.reclaimed_events > 0);
    // Four sessions, two agents and one sandbox are first sighted once each.
    assert!(planned.plan.retained_pins >= 4);
    let receipt = apply(&opened, "A", &planned, &archive_1).unwrap();
    assert_eq!(receipt.reclaimed_events, planned.plan.reclaimed_events);
    assert_eq!(
        receipt.usage_after.stored_events,
        planned.usage_before.stored_events - planned.plan.reclaimed_events + 1
    );
    assert!(receipt.usage_after.stored_bytes < planned.usage_before.stored_bytes);
    assert_eq!(head(&opened, "A").0, receipt.retention_event_seq);
    // Every projection still references a live event; the other tenant is untouched.
    let dangling = opened.read("A", |store, access| {
        store
            .with_modern_read(access, |tx| {
                let mut statement = tx.prepare("PRAGMA foreign_key_check")?;
                Ok(statement.query_map([], |_| Ok(()))?.count())
            })
            .unwrap()
    });
    assert_eq!(dangling, 0);
    assert_eq!(head(&opened, "B"), other_tenant);

    let verified = verify(&opened, "A", std::slice::from_ref(&archive_1));
    assert_eq!(verified.verdict, "verified", "{:?}", verified.failure);
    assert_eq!(verified.segments_verified, 1);
    let missing = verify(&opened, "A", &[]);
    assert_eq!(missing.verdict, "refused");
    assert_eq!(missing.failure.unwrap().code, "archive_missing");

    // An export of the live suffix verifies with the archived prefix.
    let exported = owned(&opened, "A", |store, epochs| {
        store
            .export_audit_archive_scoped(epochs, &export, None, None)
            .unwrap()
    });
    assert_eq!(exported.first_seq, planned.plan.last_seq + 1);
    let verified = verify(&opened, "A", &[archive_1.clone(), export.clone()]);
    assert_eq!(verified.verdict, "verified", "{:?}", verified.failure);
    assert_eq!(verified.exports_verified, 1);
    drop(opened);

    // The owned startup replays the retention ledger; a second segment chains.
    let opened = fixture.open();
    assert_eq!(segments(&opened, "A"), 1);
    seed(&opened, "A", 100, 20);
    let planned_2 = plan(&opened, "A").unwrap();
    assert_eq!(planned_2.plan.segment_index, 2);
    assert_eq!(planned_2.plan.first_seq, planned.plan.last_seq + 1);
    apply(&opened, "A", &planned_2, &archive_2).unwrap();
    let verified = verify(&opened, "A", &[archive_2.clone(), archive_1.clone()]);
    assert_eq!(verified.verdict, "verified", "{:?}", verified.failure);
    assert_eq!(verified.segments_verified, 2);

    // One flipped payload byte in the first archive refuses the whole prefix.
    let events = archive_1.join(super::EVENTS_FILE);
    let original = std::fs::read(&events).unwrap();
    let mut tampered = original.clone();
    let at = tampered
        .windows(7)
        .position(|window| window == b"padding")
        .unwrap();
    tampered[at] = b'P';
    std::fs::write(&events, &tampered).unwrap();
    let refused = verify(&opened, "A", &[archive_1.clone(), archive_2.clone()]);
    assert_eq!(refused.verdict, "refused");
    assert_eq!(refused.failure.unwrap().code, "archive_chain_invalid");
    std::fs::write(&events, &original).unwrap();
    let restored = verify(&opened, "A", &[archive_1, archive_2]);
    assert_eq!(restored.verdict, "verified", "{:?}", restored.failure);
}

#[test]
fn a_native_apply_reissues_its_durable_receipt_after_a_lost_acknowledgement() {
    let fixture = NativeFixture::new_owned_local();
    let archives = archive_home();
    let archive = archives.path().join("segment");
    let opened = fixture.open();
    seed(&opened, "A", 0, 18);
    let planned = plan(&opened, "A").unwrap();
    let committed = apply(&opened, "A", &planned, &archive).unwrap();
    // A new process replays the operation after a further append.
    seed(&opened, "A", 50, 1);
    drop(opened);

    let opened = fixture.open();
    let before = head(&opened, "A");
    let replayed = apply(&opened, "A", &planned, &archive).unwrap();
    assert_eq!(
        serde_json::to_value(replayed).unwrap(),
        serde_json::to_value(committed).unwrap()
    );
    assert_eq!(head(&opened, "A"), before);
    assert_eq!(segments(&opened, "A"), 1);
}

#[test]
fn native_refusals_leave_the_live_chain_and_destinations_unchanged() {
    let fixture = NativeFixture::new_owned_local();
    let archives = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 10);
    let young = owned(&opened, "A", |store, epochs| {
        store.audit_retention_plan_scoped(epochs, &policy(), Utc::now(), None, &BTreeSet::new())
    })
    .unwrap_err();
    assert_eq!(code_of(&young), Some("nothing_to_reclaim"));
    let planned = plan(&opened, "A").unwrap();
    let before = head(&opened, "A");

    let fresh = archives.path().join("segment");

    // When the write epoch cannot be acquired after the archive is written
    // (here a read epoch holds the gate), nothing is reclaimed and the error
    // names the complete orphan archive.
    let orphan = archives.path().join("segment-orphan");
    let held = opened.owner().try_read_epoch().unwrap();
    let refused = apply(&opened, "A", &planned, &orphan).unwrap_err();
    drop(held);
    assert!(
        format!("{refused:#}").contains(&orphan.display().to_string()),
        "{refused:#}"
    );
    let busy = Some(&crate::human_authority::HumanAuthorityFailure::GateBusy);
    assert!(
        refused.chain().any(|cause| cause
            .downcast_ref::<crate::human_authority::HumanAuthorityFailure>()
            == busy),
        "{refused:#}"
    );
    assert!(orphan.join(super::MANIFEST_FILE).exists());
    assert_eq!(head(&opened, "A"), before);
    assert_eq!(segments(&opened, "A"), 0);

    // Another tenant's source token never opens this Store.
    let foreign = {
        let token = opened.owner().source_token(opened.source_id("B")).unwrap();
        let epochs = OwnedEpochs {
            owner: opened.owner(),
            source: &token,
        };
        opened
            .store("A")
            .audit_retention_plan_scoped(&epochs, &policy(), later(), None, &BTreeSet::new())
            .unwrap_err()
    };
    assert!(
        foreign
            .chain()
            .any(|cause| cause.downcast_ref::<ReviewAuthorityFailure>()
                == Some(&ReviewAuthorityFailure::Required)),
        "{foreign:#}"
    );

    let existing = archives.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reused = apply(&opened, "A", &planned, &existing).unwrap_err();
    assert_eq!(code_of(&reused), Some("archive_destination_not_new"));
    assert!(std::fs::read_dir(&existing).unwrap().next().is_none());

    let mismatch = owned(&opened, "A", |store, epochs| {
        store.apply_audit_retention_scoped(
            epochs,
            &RetentionApplyRequest {
                policy: &policy(),
                now: later(),
                through_seq: planned.plan.last_seq,
                expect_plan_sha256: &"0".repeat(64),
                archive_dir: &fresh,
                kept_positions: &BTreeSet::new(),
            },
        )
    })
    .unwrap_err();
    assert_eq!(code_of(&mismatch), Some("plan_mismatch"));
    assert!(!fresh.exists());
    assert_eq!(head(&opened, "A"), before);

    // A writer between plan and apply changes the plan.
    seed(&opened, "A", 100, 1);
    let moved = apply(&opened, "A", &planned, &fresh).unwrap_err();
    assert_eq!(code_of(&moved), Some("plan_mismatch"));
    assert!(!fresh.exists());
    assert_eq!(head(&opened, "A").0, before.0 + 1);
    assert_eq!(segments(&opened, "A"), 0);
    drop(opened);
    // The same Store reopens through the owned startup and still plans.
    assert!(plan(&fixture.open(), "A").is_ok());
}

#[test]
fn a_full_native_store_recovers_ordinary_capacity_through_retention() {
    let fixture = NativeFixture::new_owned_local();
    let archives = archive_home();
    let opened = fixture.open();
    // Fill the ordinary budget by batches, then event by event to its edge.
    let mut filled = 0;
    for size in [64, 1] {
        loop {
            let batch: Vec<Event> = (filled..filled + size).map(activity).collect();
            match opened.write("A", |store, epoch, source| {
                store.seed_fixture_events_scoped(epoch, source, batch)
            }) {
                Ok(stored) => filled += stored.len(),
                Err(error) => {
                    assert!(format!("{error:#}").contains("audit capacity"), "{error:#}");
                    break;
                }
            }
            assert!(
                u64::try_from(filled).unwrap() <= MAX_EVENTS,
                "the ordinary budget never closed"
            );
        }
    }
    assert!(filled > 0);

    let planned = plan(&opened, "A").unwrap();
    let archive = archives.path().join("segment");
    let receipt = apply(&opened, "A", &planned, &archive).unwrap();
    assert!(receipt.usage_after.stored_events < planned.usage_before.stored_events);
    // The retention record itself was admitted on the full store, and
    // ordinary capacity is available again.
    seed(&opened, "A", filled + 1, 1);
    let verified = verify(&opened, "A", &[archive]);
    assert_eq!(verified.verdict, "verified", "{:?}", verified.failure);
}

fn absent_broker_head() -> SealBrokerHeadV1 {
    SealBrokerHeadV1 {
        operation_id: "operation-absent".into(),
        head_revision: None,
        head_hash: None,
        worker_state: None,
        quota_held: None,
        runtime_status: None,
        pending_rpc_count: None,
        cancel_requested: false,
    }
}

#[test]
fn native_seal_selection_refuses_an_unknown_worker_without_effect() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let before = head(&opened, "A");
    let refused = owned(&opened, "A", |store, epochs| {
        store.select_sealed_worker_scoped(epochs, "worker-absent", &absent_broker_head())
    })
    .unwrap_err();
    assert_eq!(code_of(&refused), Some("seal_worker_not_found"));
    assert_eq!(head(&opened, "A"), before);
}

#[test]
fn the_historical_seal_selection_never_reads_a_native_chain() {
    let fixture = NativeFixture::new_owned_local();
    let opened = fixture.open();
    let before = head(&opened, "A");
    let refused = opened
        .store("A")
        .select_sealed_worker("worker-absent", &absent_broker_head())
        .unwrap_err();
    assert!(
        refused
            .chain()
            .any(|cause| cause.downcast_ref::<ReviewAuthorityFailure>()
                == Some(&ReviewAuthorityFailure::Required)),
        "{refused:#}"
    );
    assert_eq!(head(&opened, "A"), before);
}

fn create_backup(
    opened: &NativeOpened,
    tenant: &str,
    directory: &Path,
) -> anyhow::Result<super::backup::AuditBackupManifestV1> {
    owned(opened, tenant, |store, epochs| {
        store.create_audit_backup_scoped(epochs, directory)
    })
}

/// The `detail.cause` of a refused backup verification.
fn backup_cause(directory: &Path, tenant: &str) -> String {
    let report = super::backup::verify_audit_backup(directory, tenant).unwrap();
    report
        .failure
        .and_then(|failure| failure.detail.get("cause").cloned())
        .and_then(|cause| cause.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn backup_code(directory: &Path, tenant: &str) -> Option<&'static str> {
    let report = super::backup::verify_audit_backup(directory, tenant).unwrap();
    report.failure.map(|failure| failure.code)
}

#[test]
fn a_native_backup_is_written_to_a_new_directory_and_verifies_offline() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 24);
    // A sparse prefix after one segment is part of what the backup proves.
    let planned = plan(&opened, "A").unwrap();
    apply(&opened, "A", &planned, &homes.path().join("segment-1")).unwrap();
    let live = head(&opened, "A");

    let directory = homes.path().join("backup-1");
    let manifest = create_backup(&opened, "A", &directory).unwrap();
    assert_eq!((manifest.head_seq, manifest.head_hash.clone()), live);
    assert_eq!(manifest.store_format, 15);
    assert_eq!(manifest.tenant_id, "A");
    assert_eq!(manifest.source_id, opened.source_id("A").to_string());
    assert_eq!(manifest.retention_segments, 1);
    assert_eq!(manifest.archived_through_seq, planned.plan.last_seq);
    assert_eq!(
        head(&opened, "A"),
        live,
        "a backup never writes the live Store"
    );
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&directory), 0o700);
    let database = directory.join(super::backup::DATABASE_FILE);
    let published = directory.join(super::backup::MANIFEST_FILE);
    assert_eq!((mode(&database), mode(&published)), (0o600, 0o600));

    let report = super::backup::verify_audit_backup(&directory, "A").unwrap();
    assert_eq!(report.verdict, "verified", "{:?}", report.failure);
    assert_eq!(report.manifest.as_ref(), Some(&manifest));
    assert_eq!(backup_code(&directory, "B"), Some("backup_tenant_mismatch"));

    // A destination is never reused.
    let reused = create_backup(&opened, "A", &directory).unwrap_err();
    assert_eq!(code_of(&reused), Some("backup_destination_not_new"));

    // One changed byte of the copy refuses before the copy is opened.
    let original = std::fs::read(&database).unwrap();
    let mut tampered = original.clone();
    let middle = tampered.len() / 2;
    tampered[middle] ^= 0x01;
    std::fs::write(&database, &tampered).unwrap();
    assert_eq!(backup_code(&directory, "A"), Some("backup_digest_mismatch"));
    std::fs::write(&database, &original).unwrap();
    assert_eq!(backup_code(&directory, "A"), None);

    // A manifest naming other heads than its copy is refused.
    let bytes = std::fs::read(&published).unwrap();
    let mut other: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    other["head_seq"] = serde_json::json!(manifest.head_seq - 1);
    std::fs::write(&published, serde_json::to_vec(&other).unwrap()).unwrap();
    assert_eq!(
        backup_code(&directory, "A"),
        Some("backup_manifest_mismatch")
    );
    std::fs::remove_file(&published).unwrap();
    assert_eq!(
        backup_code(&directory, "A"),
        Some("backup_manifest_invalid")
    );
}

#[test]
fn a_native_backup_refuses_a_foreign_source_before_creating_anything() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    let directory = homes.path().join("backup-foreign");
    let refused = {
        let token = opened.owner().source_token(opened.source_id("B")).unwrap();
        let epochs = OwnedEpochs {
            owner: opened.owner(),
            source: &token,
        };
        opened
            .store("A")
            .create_audit_backup_scoped(&epochs, &directory)
            .unwrap_err()
    };
    assert!(
        refused
            .chain()
            .any(|cause| cause.downcast_ref::<ReviewAuthorityFailure>()
                == Some(&ReviewAuthorityFailure::Required)),
        "{refused:#}"
    );
    assert!(!directory.exists());
}

/// Recompute the size and SHA-256 of an altered copy in its manifest, so that
/// only the proof of the copy itself can refuse it.
fn reseal(directory: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    use sha2::Digest;
    let bytes = std::fs::read(directory.join(super::backup::DATABASE_FILE)).unwrap();
    let path = directory.join(super::backup::MANIFEST_FILE);
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest["database_bytes"] = serde_json::json!(bytes.len());
    manifest["database_sha256"] = serde_json::json!(hex::encode(sha2::Sha256::digest(&bytes)));
    edit(&mut manifest);
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

fn alter_copy(directory: &Path, sql: &str) {
    let db = rusqlite::Connection::open(directory.join(super::backup::DATABASE_FILE)).unwrap();
    db.execute_batch(sql).unwrap();
    db.close().unwrap();
}

#[test]
fn a_native_backup_proof_refuses_a_resealed_copy_whose_chain_ledger_or_format_differs() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 24);
    let planned = plan(&opened, "A").unwrap();
    apply(&opened, "A", &planned, &homes.path().join("segment-1")).unwrap();
    seed(&opened, "A", 100, 2);

    // A live event payload changed in place: the chain no longer verifies.
    let chain = homes.path().join("backup-chain");
    create_backup(&opened, "A", &chain).unwrap();
    alter_copy(
        &chain,
        "UPDATE events SET payload=replace(payload,'padding','Padding') \
         WHERE seq=(SELECT MAX(seq) FROM events WHERE kind='command.requested')",
    );
    reseal(&chain, |_| {});
    assert_eq!(backup_code(&chain, "A"), Some("backup_invalid"));
    assert!(backup_cause(&chain, "A").starts_with("chain"));

    // A retention ledger row that its applied event does not account for.
    let ledger = homes.path().join("backup-ledger");
    create_backup(&opened, "A", &ledger).unwrap();
    alter_copy(
        &ledger,
        "UPDATE audit_retention_segments SET reclaimed_bytes=reclaimed_bytes+1",
    );
    reseal(&ledger, |_| {});
    assert_eq!(backup_code(&ledger, "A"), Some("backup_invalid"));
    assert!(
        backup_cause(&ledger, "A").starts_with("control projections and retention ledger"),
        "{}",
        backup_cause(&ledger, "A")
    );

    // A copy and manifest that both claim a retired non-native format.
    let format = homes.path().join("backup-format");
    create_backup(&opened, "A", &format).unwrap();
    alter_copy(&format, "PRAGMA user_version=14");
    reseal(&format, |manifest| {
        manifest["store_format"] = serde_json::json!(14);
    });
    assert_eq!(
        backup_code(&format, "A"),
        Some("backup_requires_native_format")
    );
}

#[test]
fn a_native_backup_refuses_a_reserved_destination_and_a_head_that_moves() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 4);

    // A destination inside the live SQLite namespace is refused untouched.
    let live = opened.store("A").backing.path().to_path_buf();
    let reserved = live.with_file_name(format!(
        "{}-JOURNAL",
        live.file_name().unwrap().to_str().unwrap()
    ));
    let refused = create_backup(&opened, "A", &reserved).unwrap_err();
    assert_eq!(code_of(&refused), Some("backup_destination_reserved"));
    assert!(!reserved.exists());

    // An append between the proven copy and the second read of the head.
    let directory = homes.path().join("backup-drift");
    act_at(TestPoint::BetweenEpochs, append_one);
    let drifted = create_backup(&opened, "A", &directory).unwrap_err();
    assert_eq!(code_of(&drifted), Some("backup_head_drift"));
    assert!(directory.join(super::backup::DATABASE_FILE).exists());
    assert!(!directory.join(super::backup::MANIFEST_FILE).exists());
    assert_eq!(
        backup_code(&directory, "A"),
        Some("backup_manifest_invalid")
    );
}

#[derive(clap::Parser)]
struct OfflineCli {
    #[command(subcommand)]
    command: OfflineCommand,
}

#[derive(clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
enum OfflineCommand {
    AuditRetention(super::cli::AuditRetentionArgs),
    AuditBackup(super::cli::AuditBackupArgs),
}

/// The owned options are required by the parser; the test opener ignores
/// them and opens the fixture's actual owned union instead.
const OWNED_OPTIONS: [&str; 6] = [
    "--human-sources-manifest",
    "/unused/manifest.json",
    "--tenants-file",
    "/unused/tenants.json",
    "--human-control-config-revision",
    "1",
];

fn offline(fixture: &NativeFixture, arguments: &[&str]) -> (i32, serde_json::Value, f64) {
    use clap::Parser;
    let opener = |_: &super::cli::OwnedSourceArgs, _: u64| Ok(fixture.owned_request().into());
    let mut argv = vec![
        "agentsandbox",
        arguments[0],
        arguments[1],
        "--tenant-id",
        "A",
    ];
    if arguments[1] != "verify" || arguments[0] == "audit-retention" {
        argv.extend(OWNED_OPTIONS);
    }
    argv.extend(&arguments[2..]);
    let started = std::time::Instant::now();
    let completed = match OfflineCli::try_parse_from(argv).unwrap().command {
        OfflineCommand::AuditRetention(args) => super::cli::run_at(args, &opener, later()),
        OfflineCommand::AuditBackup(args) => super::cli::run_backup_with(args, &opener),
    };
    (
        completed.exit_code,
        serde_json::from_str(&completed.stdout).unwrap(),
        started.elapsed().as_secs_f64(),
    )
}

/// An ordinary event of about 32 KiB, so that the byte budget binds first.
fn bulky(index: usize) -> Event {
    let mut event = activity(index);
    event.data = serde_json::json!({"index": index, "padding": "x".repeat(32 * 1024)});
    event
}

/// Seed bulky events until `payload` bytes are written or the ordinary
/// budget refuses; returns the number written and whether it refused.
fn fill(opened: &NativeOpened, payload: Option<u64>) -> (usize, bool) {
    let mut filled = 0;
    for size in [64, 1] {
        loop {
            if payload.is_some_and(|bytes| (filled as u64) * 32 * 1024 >= bytes) {
                return (filled, false);
            }
            let batch: Vec<Event> = (filled..filled + size).map(bulky).collect();
            let started = std::time::Instant::now();
            match opened.write("A", |store, epoch, source| {
                store.seed_fixture_events_scoped(epoch, source, batch)
            }) {
                Ok(stored) => filled += stored.len(),
                Err(error) => {
                    // The message starts with "Error" so that the line the lane
                    // receipt captures carries the stage, size and batch time.
                    let message = format!("{error:#}");
                    assert!(
                        message.contains("audit capacity"),
                        "Error fill stage: {filled} events (~{} MiB), batch of {size} took {:.3} s: {message}",
                        filled * 32 / 1024,
                        started.elapsed().as_secs_f64()
                    );
                    break;
                }
            }
            assert!(
                u64::try_from(filled).unwrap() <= MAX_EVENTS,
                "the ordinary budget never closed"
            );
        }
    }
    (filled, true)
}

/// Time the owned phases every command needs before any retention work: a
/// maintenance opening (its incarnation runs under a write epoch) and a first
/// checked read under a read epoch. A failure names its phase and time on the
/// line that the lane receipt captures.
fn probe_owned_phases(fixture: &NativeFixture) -> Vec<(&'static str, f64)> {
    use crate::human_authority::startup::HumanOwnedStartupBundle;
    let started = std::time::Instant::now();
    let opened = HumanOwnedStartupBundle::open_native_sqlite_for_maintenance(
        fixture.owned_request(),
        fixture.source("A").source_id,
    );
    let open = started.elapsed().as_secs_f64();
    let bundle = opened.unwrap_or_else(|error| {
        panic!("Error stage=maintenance_open seconds={open:.3}: {error:#}")
    });
    let source = bundle.owner().source_token(bundle.source_id()).unwrap();
    let epochs = OwnedEpochs {
        owner: bundle.owner(),
        source: &source,
    };
    let started = std::time::Instant::now();
    let head = bundle.store().unwrap().epoch_head(&epochs);
    let read = started.elapsed().as_secs_f64();
    if let Err(error) = head {
        panic!("Error stage=first_epoch_read open={open:.3} seconds={read:.3}: {error:#}");
    }
    vec![("maintenance_open", open), ("first_epoch_read", read)]
}

/// While a command holds the owned sources (here during a backup of the
/// large Store, after its copy), a gateway start is refused at once: the
/// owner locks are exclusive and taken without waiting, so the Store lock
/// held by a long copy never stalls a gateway. Returns the refusal time.
fn gateway_start_refused_during_a_backup(fixture: &NativeFixture, homes: &Path) -> f64 {
    let opened = fixture.open();
    let refusal = std::sync::Arc::new(std::sync::Mutex::new(None));
    let observed = std::sync::Arc::clone(&refusal);
    let request = std::sync::Mutex::new(Some(fixture.owned_request()));
    act_at(
        TestPoint::BetweenEpochs,
        move |_: &Store, _: &OwnedEpochs<'_>| {
            let request = request.lock().unwrap().take().unwrap();
            let started = std::time::Instant::now();
            let refused =
                crate::human_authority::startup::HumanOwnedStartupBundle::open_native_sqlite(
                    request,
                )
                .err()
                .expect("a second owner opened the held sources");
            let contended = Some(&crate::human_authority::HumanAuthorityFailure::OwnerContended);
            assert!(refused.chain().any(|cause| {
                cause.downcast_ref::<crate::human_authority::HumanAuthorityFailure>() == contended
            }));
            *observed.lock().unwrap() = Some(started.elapsed().as_secs_f64());
            Ok(())
        },
    );
    create_backup(&opened, "A", &homes.join("backup-held")).unwrap();
    let seconds = refusal.lock().unwrap().take().unwrap();
    assert!(seconds < 5.0, "gateway refusal took {seconds} s");
    seconds
}

/// A command started while the sources are held (here by a running
/// owner) is refused at once with a closed, retryable code and no effect.
fn offline_command_refused_while_held(fixture: &NativeFixture, homes: &Path) -> f64 {
    let gateway = fixture.open();
    let before = head(&gateway, "A");
    let backup = homes.join("backup-refused").display().to_string();
    let (exit, refused, seconds) = offline(
        fixture,
        &[
            "audit-backup",
            "create",
            "--backup-dir",
            &backup,
            "--confirm-control-stopped",
        ],
    );
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("owned_sources_busy")),
        "{refused}"
    );
    assert!(seconds < 5.0, "command refusal took {seconds} s");
    assert!(!homes.join("backup-refused").exists());
    assert_eq!(head(&gateway, "A"), before);
    seconds
}

/// Plan, apply and verify a segment, then create and verify a backup, all
/// through the offline commands on a closed native installation. Every
/// phase held under an epoch must stay below its 2 s bound, otherwise the
/// command fails; the wall times of the commands are bounded too.
/// The private policy file of `policy()`, for the offline commands.
fn policy_file(homes: &Path) -> String {
    let policy = homes.join("retention-policy.json");
    if !policy.exists() {
        std::fs::write(
            &policy,
            br#"{"version":1,"min_age_seconds":86400,"keep_recent_events":1,"max_segment_events":100000,"classes":["ordinary","human_read"]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    policy.display().to_string()
}

/// `plan` in one opening of the installation: its `last_seq` and hash.
fn offline_plan(fixture: &NativeFixture, homes: &Path) -> (String, String) {
    let policy = policy_file(homes);
    let (exit, planned, seconds) = offline(
        fixture,
        &[
            "audit-retention",
            "plan",
            "--policy",
            &policy,
            "--without-signed-checkpoints",
            "--confirm-control-stopped",
        ],
    );
    assert_eq!(exit, 0, "stage=plan seconds={seconds:.3} {planned}");
    (
        planned["plan"]["last_seq"].as_i64().unwrap().to_string(),
        planned["plan_sha256"].as_str().unwrap().to_owned(),
    )
}

/// `apply` of a reviewed plan in another opening of the installation.
fn offline_apply(
    fixture: &NativeFixture,
    homes: &Path,
    (last, sha): &(String, String),
    archive: &Path,
) -> (i32, serde_json::Value) {
    let policy = policy_file(homes);
    let archive = archive.display().to_string();
    let (exit, document, _) = offline(
        fixture,
        &[
            "audit-retention",
            "apply",
            "--policy",
            &policy,
            "--through-seq",
            last,
            "--expect-plan",
            sha,
            "--archive-dir",
            &archive,
            "--without-signed-checkpoints",
            "--confirm-control-stopped",
        ],
    );
    (exit, document)
}

fn offline_commands_recover(fixture: &NativeFixture, homes: &Path) -> Vec<(&'static str, f64)> {
    let policy = policy_file(homes);
    let segment = homes.join("segment-1").display().to_string();
    let backup = homes.join("backup-1").display().to_string();
    let attest = "--confirm-control-stopped";
    let checkpoints = "--without-signed-checkpoints";
    let mut times = probe_owned_phases(fixture);

    let (exit, planned, seconds) = offline(
        fixture,
        &[
            "audit-retention",
            "plan",
            "--policy",
            &policy,
            checkpoints,
            attest,
        ],
    );
    assert_eq!(exit, 0, "stage=plan seconds={seconds:.3} {planned}");
    times.push(("plan", seconds));
    let last = planned["plan"]["last_seq"].as_i64().unwrap().to_string();
    let sha = planned["plan_sha256"].as_str().unwrap().to_owned();
    let (exit, applied, seconds) = offline(
        fixture,
        &[
            "audit-retention",
            "apply",
            "--policy",
            &policy,
            "--through-seq",
            &last,
            "--expect-plan",
            &sha,
            "--archive-dir",
            &segment,
            checkpoints,
            attest,
        ],
    );
    assert_eq!(exit, 0, "stage=apply seconds={seconds:.3} {applied}");
    assert!(applied["reclaimed_events"].as_i64().unwrap() > 0);
    times.push(("apply", seconds));
    let (exit, verified, seconds) = offline(
        fixture,
        &[
            "audit-retention",
            "verify",
            "--archive-dir",
            &segment,
            attest,
        ],
    );
    assert_eq!(
        (exit, verified["verdict"].as_str()),
        (0, Some("verified")),
        "stage=verify seconds={seconds:.3} {verified}"
    );
    times.push(("verify", seconds));
    let (exit, created, seconds) = offline(
        fixture,
        &["audit-backup", "create", "--backup-dir", &backup, attest],
    );
    assert_eq!(
        exit, 0,
        "stage=backup_create seconds={seconds:.3} {created}"
    );
    times.push(("backup_create", seconds));
    let (exit, checked, seconds) = offline(
        fixture,
        &["audit-backup", "verify", "--backup-dir", &backup],
    );
    assert_eq!(
        (exit, checked["verdict"].as_str()),
        (0, Some("verified")),
        "stage=backup_verify seconds={seconds:.3} {checked}"
    );
    times.push(("backup_verify", seconds));
    times.push((
        "command_refused_while_held",
        offline_command_refused_while_held(fixture, homes),
    ));
    times.push((
        "gateway_refused_during_backup",
        gateway_start_refused_during_a_backup(fixture, homes),
    ));
    for (_, seconds) in &times {
        assert!(*seconds < 600.0, "offline command durations: {times:?}");
    }
    times
}

#[test]
fn offline_commands_complete_on_a_native_store_holding_64_mib_of_events() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    let (filled, refused) = fill(&opened, Some(64 * 1024 * 1024));
    assert!(!refused && filled >= 2048);
    drop(opened);
    offline_commands_recover(&fixture, homes.path());
}

#[test]
fn a_native_store_at_its_ordinary_byte_cap_recovers_through_the_offline_commands() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    let (filled, refused) = fill(&opened, None);
    // About 160 MiB: the byte budget of a 256 MiB Store binds before its
    // 6,250-event ordinary budget.
    assert!(refused && filled > 4_000 && filled < 6_000, "{filled}");
    let stored: i64 = opened.read("A", |store, access| {
        store
            .with_modern_read(access, |tx| {
                Ok(tx.query_row("SELECT bytes FROM quota WHERE id=1", [], |row| row.get(0))?)
            })
            .unwrap()
    });
    assert!(stored > 150 * 1024 * 1024, "{stored}");
    drop(opened);

    // Closed at the cap: every offline command takes the owner locks, opens
    // only tenant A (one incarnation), and still completes.
    offline_commands_recover(&fixture, homes.path());
    let reopened = fixture.open();
    reopened.seed_events("A", vec![bulky(filled + 1)]);
}

fn checks_since(before: [u64; 3]) -> [u64; 3] {
    let now = content_check_probe::counts();
    [now[0] - before[0], now[1] - before[1], now[2] - before[2]]
}

fn publish_retention_scale_report(report: &str) {
    println!("retention-scale {report}");
    let Some(directory) = std::env::var_os("RUNNER_TEMP") else {
        return;
    };
    let receipt = Path::new(&directory).join("lane-check-receipt.txt");
    if receipt.is_file()
        && let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&receipt)
    {
        let _ = writeln!(file, "  report: retention-scale {report}");
    }
}

#[test]
fn partial_reclaim_stays_bounded_without_full_store_recheck_on_a_large_native_store() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    // Seed ~88 MiB so reclaiming a 1,000-event segment (~31 MiB) leaves >50 MiB
    // of live events in the Store.
    let (filled, refused) = fill(&opened, Some(88 * 1024 * 1024));
    assert!(!refused && filled >= 2_816, "{filled}");

    let partial = AuditRetentionPolicyV1 {
        version: 1,
        min_age_seconds: 86_400,
        keep_recent_events: 1,
        max_segment_events: 1_000,
        classes: vec![ReclaimClassV1::Ordinary, ReclaimClassV1::HumanRead],
    };
    let planned = owned(&opened, "A", |store, epochs| {
        store.audit_retention_plan_scoped(epochs, &partial, later(), None, &BTreeSet::new())
    })
    .unwrap();
    assert_eq!(planned.plan.archived_events, 1_000);
    assert!(planned.plan.reclaimed_events > 900);
    assert!(
        planned.usage_after_reclaim.stored_bytes > 50 * 1024 * 1024,
        "partial reclaim must leave >50 MiB live events: {}",
        planned.usage_after_reclaim.stored_bytes
    );

    let archive = homes.path().join("partial-segment-1");
    type EpochMark = (Instant, f64, [u64; 3]);
    let epoch_mark: Arc<Mutex<Option<EpochMark>>> = Arc::new(Mutex::new(None));
    let mark = Arc::clone(&epoch_mark);
    act_at(TestPoint::BetweenEpochs, move |_, _| {
        *mark.lock().unwrap() = Some((
            Instant::now(),
            thread_cpu_seconds(),
            content_check_probe::counts(),
        ));
        Ok(())
    });

    let apply_checks_before = content_check_probe::counts();
    let receipt = owned(&opened, "A", |store, epochs| {
        store.apply_audit_retention_scoped(
            epochs,
            &RetentionApplyRequest {
                policy: &partial,
                now: later(),
                through_seq: planned.plan.last_seq,
                expect_plan_sha256: &planned.plan_sha256,
                archive_dir: &archive,
                kept_positions: &BTreeSet::new(),
            },
        )
    })
    .unwrap();
    let apply_checks = checks_since(apply_checks_before);
    let (epoch_started, epoch_cpu_before, epoch_checks_before) = epoch_mark
        .lock()
        .unwrap()
        .take()
        .expect("BetweenEpochs hook must run before the apply WriteEpoch");
    let write_epoch_wall = epoch_started.elapsed().as_secs_f64();
    let write_epoch_cpu = thread_cpu_seconds() - epoch_cpu_before;
    let write_epoch_checks = checks_since(epoch_checks_before);

    publish_retention_scale_report(&format!(
        "partial_reclaim reclaimed={} remaining_mib={} write_epoch={write_epoch_wall:.3}s/{write_epoch_cpu:.3}s checks={write_epoch_checks:?} apply_checks={apply_checks:?}",
        receipt.reclaimed_events,
        receipt.usage_after.stored_bytes / (1024 * 1024)
    ));

    assert!(
        receipt.usage_after.stored_bytes > 50 * 1024 * 1024,
        "remaining live bytes: {}",
        receipt.usage_after.stored_bytes
    );
    assert_eq!(
        write_epoch_checks,
        [0, 0, 0],
        "apply WriteEpoch must not run full-Store content checks"
    );
    assert_eq!(
        apply_checks,
        [0, 0, 0],
        "apply_audit_retention_scoped must not run full-Store content checks on a validated Store"
    );
    assert!(
        write_epoch_cpu < 1.0,
        "apply WriteEpoch CPU {write_epoch_cpu:.3}s exceeded 1.0s margin"
    );

    // Full archive verification against the live Store.
    let verified = verify(&opened, "A", std::slice::from_ref(&archive));
    assert_eq!(verified.verdict, "verified", "{verified:?}");
    assert_eq!(verified.segments_verified, 1);

    // Independent full Store::validate_metadata + Store::check_integrity + control::validate.
    {
        let store = opened.store("A");
        let db = store.db.lock().unwrap();
        let tx = rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)
            .unwrap();
        validate_schema(&tx, false).unwrap();
        Store::validate_metadata(&tx, store.tenant_id()).unwrap();
        let integrity = Store::check_integrity(&tx).unwrap();
        assert!(integrity.valid, "{integrity:?}");
        assert_eq!(
            integrity.event_count,
            u64::try_from(receipt.retention_event_seq).unwrap()
        );
        assert_eq!(integrity.head_hash, receipt.retention_event_hash);
        control::validate(&tx).unwrap();
    }

    // Full reopen (preflight + writer full check) passes 100% and admits new events.
    drop(opened);
    let reopened = fixture.open();
    assert_eq!(segments(&reopened, "A"), 1);
    let post_reopen_head = head(&reopened, "A");
    assert_eq!(
        post_reopen_head.0,
        receipt.retention_event_seq + 1,
        "reopen adds one startup incarnation after the retention record"
    );
    reopened.seed_events("A", vec![bulky(filled + 1)]);
}

#[test]
fn an_external_tamper_between_archive_and_reclaim_is_caught_before_reclaiming() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 20);
    let planned = plan(&opened, "A").unwrap();
    let events_before = planned.usage_before.stored_events;
    let path = fixture.source("A").storage_binding.path();
    let target_seq = planned.plan.last_seq;
    // Tamper with a stored payload from another SQLite connection after the
    // archive is written and before the apply WriteEpoch starts. Same byte
    // length and same head (seq, hash), so only ValidatedSnapshot's
    // data_version check triggers a full pre-reclaim check in begin_checked_scoped.
    act_at(TestPoint::BetweenEpochs, move |_, _| {
        let other = rusqlite::Connection::open(&path)?;
        let changed = other.execute(
            "UPDATE events SET payload=replace(payload,'xxxx','yyyy') WHERE seq=?1",
            [target_seq],
        )?;
        anyhow::ensure!(changed == 1, "expected target event to be altered");
        Ok(())
    });

    let checks_before = content_check_probe::counts();
    let archive = homes.path().join("tampered-segment-1");
    let error = apply(&opened, "A", &planned, &archive).unwrap_err();
    let checks = checks_since(checks_before);
    // Quota matches (same length), chain check refuses before control replay.
    assert_eq!(checks, [1, 1, 0]);
    let message = format!("{error:#}");
    assert!(
        message.contains("audit integrity failure")
            && message.contains(&archive.display().to_string()),
        "{message}"
    );
    assert!(!opened.store("A").healthy());
    // Nothing was reclaimed or recorded in audit_retention_segments.
    let db = rusqlite::Connection::open_with_flags(
        fixture.source("A").storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let (recorded, events_after): (i64, i64) = db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM audit_retention_segments), (SELECT COUNT(*) FROM events)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(recorded, 0);
    assert_eq!(events_after, events_before);
}

#[test]
fn retention_pins_and_protects_kubernetes_origin_seq_across_reopen() {
    use crate::{
        audit::{
            HumanSourceAccess, OwnedBrokerWindow, OwnedRetainedSourceFacts,
            fresh_tenant::NativeActivationOutcomeV1,
            kubernetes_session::{
                OwnedSessionScope, native_gates_tests::Native, owned_tests as k8s_owned,
            },
        },
        control::QuotaPolicyV1,
    };

    let native = Native::create().unwrap();
    let source_id = native.descriptor.source_id;
    let homes = archive_home();
    let bundle = native.open().unwrap();
    assert!(matches!(
        bundle
            .activate_native_execution_outcomes()
            .unwrap()
            .remove(&source_id),
        Some(Ok(NativeActivationOutcomeV1::Activated { .. }))
    ));
    let broker = k8s_owned::enroll(&bundle, source_id).unwrap();
    let (k8s_intent, k8s_policy) = k8s_owned::intent(
        native.descriptor.installation_id,
        native.descriptor.durable_namespace_id,
        &broker,
    )
    .unwrap();
    let quota = QuotaPolicyV1::default();

    let token = bundle.owner.source_token(source_id).unwrap();
    let store = &bundle.stores[&source_id];
    let epochs = OwnedEpochs {
        owner: &bundle.owner,
        source: &token,
    };

    // Seed three ordinary events sharing the exact same resource ids: the first
    // is pinned as FirstSighting, while the third is purely reclaimable and
    // becomes the live audit head captured as Kubernetes `origin_seq`.
    let same_resource = |index: usize| {
        let mut event = Event::new("command.requested");
        event.session_id = Some("session-k8s-origin".into());
        event.agent_id = Some("agent-k8s-origin".into());
        event.sandbox_id = Some("sandbox-k8s-origin".into());
        event.data = serde_json::json!({"index": index, "padding": "x".repeat(200)});
        event
    };
    let seeded_before = {
        let epoch = bundle.owner.try_write_epoch().unwrap();
        store
            .seed_fixture_events_scoped(
                &epoch,
                &token,
                vec![same_resource(0), same_resource(1), same_resource(2)],
            )
            .unwrap()
    };
    let origin_seq = seeded_before.last().unwrap().seq;

    // Reserve a native Kubernetes session: captures `origin_seq` inside its
    // JSON `control_decision.origin_seq` (no SQLite FK on `origin_seq`).
    let created = {
        let epoch = bundle.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &token).unwrap();
        let facts = OwnedRetainedSourceFacts::from_token(&token).unwrap();
        let generation = store.modern_discovery_generation(&access).unwrap();
        let window = OwnedBrokerWindow::new(generation, k8s_owned::TOKEN);
        let identity = store
            .owned_window_authenticate(&access, &window, &facts)
            .unwrap();
        let scope = OwnedSessionScope::new(&access, &window, &facts, &identity);
        store
            .owned_reserve_kubernetes_session(&scope, &k8s_intent, &k8s_policy, &quota)
            .unwrap()
    };
    assert!(!created.replayed);

    // Confirm the reservation event actually embedded our reclaimable `origin_seq`.
    {
        let db = store.db.lock().unwrap();
        let embedded_origin: i64 = db
            .query_row(
                "SELECT json_extract(payload, '$.data.control_decision.origin_seq')
                 FROM events WHERE kind='control.kubernetes.session.reserved'
                 ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(embedded_origin, origin_seq);
    }

    // Seed trailing ordinary events so `origin_seq` is strictly interior to the
    // segment (not the boundary) and eligible for reclaim unless pinned.
    {
        let epoch = bundle.owner.try_write_epoch().unwrap();
        store
            .seed_fixture_events_scoped(&epoch, &token, (3..8).map(same_resource).collect())
            .unwrap();
    }

    // Confirm both control-reference queries use the `events_kind` index (never a full table scan).
    {
        let db = store.db.lock().unwrap();
        for sql in super::store::REFERENCED_CONTROL_QUERIES {
            let plan_sql = format!("EXPLAIN QUERY PLAN {sql}");
            let mut stmt = db.prepare(&plan_sql).unwrap();
            let details: Vec<String> = stmt
                .query_map([], |row| row.get(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                details
                    .iter()
                    .any(|detail| detail.contains("USING INDEX events_kind")),
                "expected indexed scan on events_kind for `{sql}`, got: {details:?}"
            );
        }
    }

    // Plan must pin `origin_seq` in `kept_positions` so reclaim never drops it.
    let planned = store
        .audit_retention_plan_scoped(&epochs, &policy(), later(), None, &BTreeSet::new())
        .unwrap();
    assert!(
        planned.plan.first_seq < origin_seq && origin_seq < planned.plan.last_seq,
        "origin_seq={origin_seq} must be strictly interior to {}..={}",
        planned.plan.first_seq,
        planned.plan.last_seq
    );
    assert!(
        planned.plan.kept_positions.contains(&origin_seq),
        "plan must pin Kubernetes origin_seq={origin_seq} in kept_positions: {:?}",
        planned.plan.kept_positions
    );

    // Direct fail-closed check: even if a stale/forged segment omitted `origin_seq`
    // from `kept_positions` and placed it in `reclaim`, `reclaim_segment` refuses
    // with `reclaim_referenced_event` before deleting a single row.
    {
        let epoch = bundle.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &token).unwrap();
        let mut db = store.db.lock().unwrap();
        let tx = store
            .begin_checked_scoped(
                &mut db,
                &access,
                crate::audit::StoreOperationClass::Business,
            )
            .unwrap();
        let unpinned_archive = homes.path().join("k8s-origin-unpinned");
        let refused = store
            .try_reclaim_unpinned_for_test(
                &tx,
                &RetentionApplyRequest {
                    policy: &policy(),
                    now: later(),
                    through_seq: planned.plan.last_seq,
                    expect_plan_sha256: &planned.plan_sha256,
                    archive_dir: &unpinned_archive,
                    kept_positions: &BTreeSet::new(),
                },
                origin_seq,
            )
            .unwrap_err();
        assert_eq!(
            code_of(&refused),
            Some(super::failure::code::RECLAIM_REFERENCED_EVENT),
            "{refused:#}"
        );
        assert_eq!(
            refusal(&refused)
                .and_then(|failure| failure.detail.get("seq"))
                .and_then(|value| value.as_i64()),
            Some(origin_seq)
        );
        drop(tx);
        let still_present: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE seq=?1)",
                [origin_seq],
                |row| row.get(0),
            )
            .unwrap();
        assert!(still_present);
        let segment_count: i64 = db
            .query_row("SELECT COUNT(*) FROM audit_retention_segments", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(segment_count, 0);
    }

    // Apply succeeds, keeps `origin_seq` live, and verifies end-to-end.
    let archive = homes.path().join("k8s-origin-segment-1");
    let receipt = store
        .apply_audit_retention_scoped(
            &epochs,
            &RetentionApplyRequest {
                policy: &policy(),
                now: later(),
                through_seq: planned.plan.last_seq,
                expect_plan_sha256: &planned.plan_sha256,
                archive_dir: &archive,
                kept_positions: &BTreeSet::new(),
            },
        )
        .unwrap();
    assert!(receipt.reclaimed_events > 0);
    let verified = store
        .verify_audit_archives_scoped(&epochs, std::slice::from_ref(&archive))
        .unwrap();
    assert_eq!(verified.verdict, "verified", "{verified:?}");

    // Cold reopen runs full preflight + writer `validate_metadata` + `check_integrity`
    // + `control::validate` (including `kubernetes_session::validate` on `origin_seq`).
    // Drop `token` too: `OwnedSourceToken` retains `Arc<Owner>` and its exclusive lock.
    drop(token);
    drop(bundle);
    let reopened = native.open().unwrap();
    let reopened_store = &reopened.stores[&source_id];
    {
        let db = reopened_store.db.lock().unwrap();
        let tx = rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)
            .unwrap();
        validate_schema(&tx, false).unwrap();
        Store::validate_metadata(&tx, reopened_store.tenant_id()).unwrap();
        assert!(Store::check_integrity(&tx).unwrap().valid);
        control::validate(&tx).unwrap();
        let segment_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM audit_retention_segments", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(segment_count, 1);
    }
}

/// The head of a tenant Store read from its file, without opening any owner.
fn raw_head(fixture: &NativeFixture, tenant: &str) -> (i64, String) {
    let db = rusqlite::Connection::open_with_flags(
        fixture.source(tenant).storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    db.query_row(
        "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

#[test]
fn a_tenant_at_its_absolute_cap_no_longer_blocks_the_maintenance_of_another() {
    use crate::human_authority::startup::HumanOwnedStartupBundle;
    let fixture = NativeFixture::new_owned_local_with_max_events(128);
    let homes = archive_home();
    // B runs ahead of A by its whole ordinary budget.
    let (a_before, b_before) = {
        let opened = fixture.open();
        for index in 0..128 {
            if opened
                .write("B", |store, epoch, source| {
                    store.seed_fixture_events_scoped(epoch, source, vec![activity(index)])
                })
                .is_err()
            {
                break;
            }
        }
        drop(opened);
        (raw_head(&fixture, "A").0, raw_head(&fixture, "B").0)
    };
    // Whole-union openings, as gateway starts, append one incarnation to each
    // source until B's absolute cap refuses one.
    let mut opened = 0;
    let blocked = loop {
        assert!(opened < 128, "B never reached its absolute cap");
        match HumanOwnedStartupBundle::open_native_sqlite(fixture.owned_request()) {
            Ok(_) => opened += 1,
            Err(error) => break error,
        }
    };
    assert!(
        format!("{blocked:#}").contains("audit capacity"),
        "{blocked:#}"
    );
    // B grew by exactly the successful openings, to its event bound; A by the
    // same openings, plus at most the incarnation of the refused one.
    assert_eq!(raw_head(&fixture, "B").0, 128, "{blocked:#}");
    assert_eq!(b_before + opened, 128, "{blocked:#}");
    let a_after = raw_head(&fixture, "A").0;
    assert!(
        a_after == a_before + opened || a_after == a_before + opened + 1,
        "A {a_before} -> {a_after} after {opened} openings"
    );
    assert!(a_after < 128);
    let still = HumanOwnedStartupBundle::open_native_sqlite(fixture.owned_request())
        .err()
        .expect("the whole union stays blocked by B");
    assert!(format!("{still:#}").contains("audit capacity"), "{still:#}");
    let b_before = raw_head(&fixture, "B");

    // A's maintenance takes every owner lock but opens only A.
    let (exit, verified, _) = offline(
        &fixture,
        &["audit-retention", "verify", "--confirm-control-stopped"],
    );
    assert_eq!(
        (exit, verified["verdict"].as_str()),
        (0, Some("verified")),
        "{verified}"
    );
    let backup = homes.path().join("backup-a").display().to_string();
    let (exit, created, _) = offline(
        &fixture,
        &[
            "audit-backup",
            "create",
            "--backup-dir",
            &backup,
            "--confirm-control-stopped",
        ],
    );
    assert_eq!(exit, 0, "{created}");
    assert_eq!(raw_head(&fixture, "B"), b_before, "B was not touched");

    // B itself cannot be opened even alone: its opening needs an incarnation.
    let alone = HumanOwnedStartupBundle::open_native_sqlite_for_maintenance(
        fixture.owned_request(),
        fixture.source("B").source_id,
    )
    .err()
    .expect("B opened beyond its absolute cap");
    assert!(format!("{alone:#}").contains("audit capacity"), "{alone:#}");
    assert_eq!(raw_head(&fixture, "B"), b_before);
}

#[test]
fn a_head_moved_between_epochs_refuses_plan_verify_export_and_apply() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 18);
    let moved = |error: &anyhow::Error| code_of(error) == Some("live_head_moved");

    // plan and verify: a writer moves the head before their second epoch.
    act_at(TestPoint::BetweenEpochs, append_one);
    assert!(moved(&plan(&opened, "A").unwrap_err()));
    act_at(TestPoint::BetweenEpochs, append_one);
    let refused = owned(&opened, "A", |store, epochs| {
        store.verify_audit_archives_scoped(epochs, &[])
    })
    .unwrap_err();
    assert!(moved(&refused), "{refused:#}");

    // export: the written directory is named and must not be handed out.
    let export = homes.path().join("export-moved");
    act_at(TestPoint::BetweenEpochs, append_one);
    let refused = owned(&opened, "A", |store, epochs| {
        store.export_audit_archive_scoped(epochs, &export, None, None)
    })
    .unwrap_err();
    assert!(moved(&refused), "{refused:#}");
    assert_eq!(
        refusal(&refused).unwrap().detail["unconfirmed_export"],
        export.display().to_string()
    );

    // apply: the write transaction refuses at the moved head, reclaims
    // nothing and names the complete orphan archive.
    let planned = plan(&opened, "A").unwrap();
    let archive = homes.path().join("segment-moved");
    act_at(TestPoint::BetweenEpochs, append_one);
    let refused = apply(&opened, "A", &planned, &archive).unwrap_err();
    assert!(moved(&refused), "{refused:#}");
    assert_eq!(
        refusal(&refused).unwrap().detail["orphan_archive"],
        archive.display().to_string()
    );
    assert!(archive.join(super::MANIFEST_FILE).exists());
    assert_eq!(segments(&opened, "A"), 0);
}

#[test]
fn an_expired_write_epoch_at_commit_reclaims_nothing_and_names_the_archive() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 18);
    let planned = plan(&opened, "A").unwrap();
    let before = head(&opened, "A");
    let archive = homes.path().join("segment-expired");
    // The reclaim transaction outlives its write epoch before COMMIT.
    act_at(TestPoint::BeforeCommit, |_: &Store, _: &OwnedEpochs<'_>| {
        std::thread::sleep(
            crate::human_authority::MAX_EPOCH_TIME + std::time::Duration::from_millis(200),
        );
        Ok(())
    });
    let refused = apply(&opened, "A", &planned, &archive).unwrap_err();
    assert_eq!(
        code_of(&refused),
        Some("retention_commit_unconfirmed"),
        "{refused:#}"
    );
    assert_eq!(
        refusal(&refused).unwrap().detail["archive"],
        archive.display().to_string()
    );
    assert_eq!(head(&opened, "A"), before);
    assert_eq!(segments(&opened, "A"), 0);
    // Retrying the same command: nothing was committed, so the archive
    // directory is not new and the operator applies into another one.
    let retried = apply(&opened, "A", &planned, &archive).unwrap_err();
    assert_eq!(code_of(&retried), Some("archive_destination_not_new"));
    apply(&opened, "A", &planned, &homes.path().join("segment-2")).unwrap();
    assert_eq!(segments(&opened, "A"), 1);
}

#[test]
fn a_backup_whose_manifest_names_another_source_is_refused() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 4);
    let directory = homes.path().join("backup-source");
    create_backup(&opened, "A", &directory).unwrap();
    reseal(&directory, |manifest| {
        manifest["source_id"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
    });
    assert_eq!(backup_code(&directory, "A"), Some("backup_source_mismatch"));
}

#[test]
fn a_live_owner_and_an_offline_command_exclude_each_other_at_once() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    {
        let opened = fixture.open();
        seed(&opened, "A", 0, 4);
    }
    offline_command_refused_while_held(&fixture, homes.path());
    gateway_start_refused_during_a_backup(&fixture, homes.path());
}

/// A closed small installation with reclaimable history in tenant A.
fn closed_installation() -> (NativeFixture, tempfile::TempDir) {
    let fixture = NativeFixture::new_owned_local();
    {
        let opened = fixture.open();
        seed(&opened, "A", 0, 24);
    }
    (fixture, archive_home())
}

#[test]
fn offline_commands_plan_and_apply_in_separate_openings_of_a_small_store() {
    let (fixture, homes) = closed_installation();
    // Each command is its own opening, as separate processes are, and each
    // opening records an incarnation after the planned head.
    offline_commands_recover(&fixture, homes.path());
    assert_eq!(segments(&fixture.open(), "A"), 1);
}

#[test]
fn an_unrelated_event_between_plan_and_apply_refuses_plan_mismatch() {
    let (fixture, homes) = closed_installation();
    let reviewed = offline_plan(&fixture, homes.path());
    // Another opening appends an ordinary event after the planned head.
    fixture.open().seed_events("A", vec![activity(700)]);
    let archive = homes.path().join("segment-after-event");
    let (exit, refused) = offline_apply(&fixture, homes.path(), &reviewed, &archive);
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("plan_mismatch")),
        "{refused}"
    );
    assert!(!archive.exists());
    assert_eq!(segments(&fixture.open(), "A"), 0);
}

#[test]
fn after_an_unconfirmed_commit_a_new_opening_applies_the_reviewed_plan_into_a_new_directory() {
    let (fixture, homes) = closed_installation();
    let reviewed = offline_plan(&fixture, homes.path());
    let first = homes.path().join("segment-unconfirmed");
    act_at(TestPoint::BeforeCommit, |_: &Store, _: &OwnedEpochs<'_>| {
        std::thread::sleep(
            crate::human_authority::MAX_EPOCH_TIME + std::time::Duration::from_millis(200),
        );
        Ok(())
    });
    let (exit, refused) = offline_apply(&fixture, homes.path(), &reviewed, &first);
    assert_eq!(
        (exit, refused["code"].as_str()),
        (1, Some("retention_commit_unconfirmed")),
        "{refused}"
    );
    assert_eq!(segments(&fixture.open(), "A"), 0);
    // Same command, same directory: nothing was committed, so it is not new.
    let (exit, refused) = offline_apply(&fixture, homes.path(), &reviewed, &first);
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("archive_destination_not_new")),
        "{refused}"
    );
    // A new opening applies the same reviewed plan into a new directory.
    let second = homes.path().join("segment-new");
    let (exit, applied) = offline_apply(&fixture, homes.path(), &reviewed, &second);
    assert_eq!(exit, 0, "{applied}");
    assert_eq!(applied["plan_sha256"].as_str(), Some(reviewed.1.as_str()));
    assert!(applied["reclaimed_events"].as_i64().unwrap() > 0);
    assert_eq!(segments(&fixture.open(), "A"), 1);
    // A retry of that successful command returns its receipt.
    let (exit, replayed) = offline_apply(&fixture, homes.path(), &reviewed, &second);
    assert_eq!(exit, 0, "{replayed}");
    assert_eq!(
        replayed["retention_event_seq"],
        applied["retention_event_seq"]
    );
    assert_eq!(segments(&fixture.open(), "A"), 1);
}

#[test]
fn a_backup_manifest_with_a_non_canonical_source_id_is_invalid() {
    let fixture = NativeFixture::new_owned_local();
    let homes = archive_home();
    let opened = fixture.open();
    seed(&opened, "A", 0, 4);
    let directory = homes.path().join("backup-upper");
    let manifest = create_backup(&opened, "A", &directory).unwrap();
    // The same identifier in upper case still parses as a UUID.
    let upper = manifest.source_id.to_uppercase();
    assert_ne!(upper, manifest.source_id);
    reseal(&directory, |document| {
        document["source_id"] = serde_json::json!(upper);
    });
    assert_eq!(
        backup_code(&directory, "A"),
        Some("backup_manifest_invalid")
    );
}

/// The kinds of tenant A's events after `seq`, read from its file.
fn kinds_after(fixture: &NativeFixture, seq: i64) -> Vec<String> {
    let db = rusqlite::Connection::open_with_flags(
        fixture.source("A").storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let mut statement = db
        .prepare("SELECT kind FROM events WHERE seq>?1 ORDER BY seq")
        .unwrap();
    statement
        .query_map([seq], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn the_walk_over_trailing_incarnations_stops_at_its_cap() {
    let (fixture, homes) = closed_installation();
    let reviewed = offline_plan(&fixture, homes.path());
    // Two more openings, then apply's own: three incarnations to walk over.
    drop(fixture.open());
    drop(fixture.open());
    TRAILING_CAP.with(|cap| cap.set(2));
    let first = homes.path().join("segment-cap-2");
    let (exit, refused) = offline_apply(&fixture, homes.path(), &reviewed, &first);
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("plan_mismatch")),
        "{refused}"
    );
    assert!(!first.exists());
    // The next apply's opening makes four; a cap of four reaches the head.
    TRAILING_CAP.with(|cap| cap.set(4));
    let (exit, applied) = offline_apply(
        &fixture,
        homes.path(),
        &reviewed,
        &homes.path().join("segment-cap-4"),
    );
    TRAILING_CAP.with(|cap| cap.set(1024));
    assert_eq!(exit, 0, "{applied}");
    assert_eq!(segments(&fixture.open(), "A"), 1);
}

#[test]
fn the_walk_refuses_a_head_that_the_policy_would_not_have_admitted() {
    let (fixture, homes) = closed_installation();
    let policy = policy_file(homes.path());
    let (exit, planned, _) = offline(
        &fixture,
        &[
            "audit-retention",
            "plan",
            "--policy",
            &policy,
            "--without-signed-checkpoints",
            "--confirm-control-stopped",
        ],
    );
    assert_eq!(exit, 0, "{planned}");
    // A hash forged for the same segment at head = last_seq, which
    // keep_recent_events (1) never admits; only incarnation records follow
    // last_seq, so without that bound the walk would reach it.
    let mut forged: RetentionPlanV1 = serde_json::from_value(planned["plan"].clone()).unwrap();
    let last = forged.last_seq;
    assert!(
        kinds_after(&fixture, last)
            .iter()
            .all(|kind| kind == "control.review_authority.incarnation")
    );
    let db = rusqlite::Connection::open_with_flags(
        fixture.source("A").storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    forged.head_hash = db
        .query_row("SELECT hash FROM events WHERE seq=?1", [last], |row| {
            row.get(0)
        })
        .unwrap();
    drop(db);
    forged.head_seq = last;
    let reviewed = (last.to_string(), forged.sha256());
    let (exit, refused) = offline_apply(
        &fixture,
        homes.path(),
        &reviewed,
        &homes.path().join("segment-forged"),
    );
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("plan_mismatch")),
        "{refused}"
    );
    assert_eq!(segments(&fixture.open(), "A"), 0);
}

#[test]
fn an_ordinary_event_right_after_the_planned_head_refuses_plan_mismatch() {
    let (fixture, homes) = closed_installation();
    // Plan and an ordinary event in the same opening: no incarnation
    // separates the planned head from that event.
    let reviewed = {
        let opened = fixture.open();
        let planned = plan(&opened, "A").unwrap();
        opened.seed_events("A", vec![activity(800)]);
        assert_eq!(
            kinds_after(&fixture, planned.plan.head_seq).len(),
            1,
            "the ordinary event directly follows the planned head"
        );
        (planned.plan.last_seq.to_string(), planned.plan_sha256)
    };
    let archive = homes.path().join("segment-right-after");
    let (exit, refused) = offline_apply(&fixture, homes.path(), &reviewed, &archive);
    assert_eq!(
        (exit, refused["code"].as_str()),
        (2, Some("plan_mismatch")),
        "{refused}"
    );
    assert!(!archive.exists());
}
