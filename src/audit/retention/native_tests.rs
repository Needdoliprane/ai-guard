//! Audit retention on native owned Store15 sources. Every operation runs
//! through its scoped entry, inside the checked transaction of the actual
//! owner's epoch and the tenant's retained source token. Ordinary activity is
//! written by the test-only fixture seeder: it is fixture setup, never
//! evidence of native event ingestion (R7).
//!
//! The native format16 profile is not exercised here: at this source its
//! owned startup still refuses with `WriterUnavailable`, so no scoped entry
//! can reach a Store16 tenant.
use super::{
    AuditRetentionPolicyV1, PlannedRetentionV1, ReclaimClassV1, RetentionApplyRequest,
    RetentionReceiptV1, SealBrokerHeadV1, failure::refusal, ledger,
};
use crate::{
    audit::{
        HumanSourceAccess, audit_head, review_access::ReviewAccessFailure,
        review_authority::ReviewAuthorityFailure,
    },
    human_authority::native_fixture::{MAX_EVENTS, NativeFixture, NativeOpened},
    model::Event,
};
use chrono::{Duration, Utc};
use std::{
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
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
    let mut event = Event::new(if index % 3 == 0 {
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

fn plan(opened: &NativeOpened, tenant: &str) -> anyhow::Result<PlannedRetentionV1> {
    opened.read(tenant, |store, access| {
        store.audit_retention_plan_scoped(access, &policy(), later(), None, &BTreeSet::new())
    })
}

fn apply(
    opened: &NativeOpened,
    tenant: &str,
    planned: &PlannedRetentionV1,
    archive: &Path,
) -> anyhow::Result<RetentionReceiptV1> {
    opened.write(tenant, |store, epoch, source| -> anyhow::Result<_> {
        let access = HumanSourceAccess::write(epoch, source)?;
        store.apply_audit_retention_scoped(
            &access,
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
    opened.read(tenant, |store, access| {
        store
            .verify_audit_archives_scoped(access, archives)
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
    let exported = opened.read("A", |store, access| {
        store
            .export_audit_archive_scoped(access, &export, None, None)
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
    let young = opened
        .read("A", |store, access| {
            store.audit_retention_plan_scoped(access, &policy(), Utc::now(), None, &BTreeSet::new())
        })
        .unwrap_err();
    assert_eq!(code_of(&young), Some("nothing_to_reclaim"));
    let planned = plan(&opened, "A").unwrap();
    let before = head(&opened, "A");

    // Reclaiming needs the owner's write epoch, never a read epoch.
    let fresh = archives.path().join("segment");
    let read_only = opened
        .read("A", |store, access| {
            store.apply_audit_retention_scoped(
                access,
                &RetentionApplyRequest {
                    policy: &policy(),
                    now: later(),
                    through_seq: planned.plan.last_seq,
                    expect_plan_sha256: &planned.plan_sha256,
                    archive_dir: &fresh,
                    kept_positions: &BTreeSet::new(),
                },
            )
        })
        .unwrap_err();
    assert_eq!(
        read_only.downcast_ref::<ReviewAccessFailure>(),
        Some(&ReviewAccessFailure::WriteEpochRequired)
    );
    assert!(!fresh.exists());

    // Another tenant's source token never opens this Store.
    let foreign = {
        let token = opened.owner().source_token(opened.source_id("B")).unwrap();
        let epoch = opened.owner().try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &token).unwrap();
        opened
            .store("A")
            .audit_retention_plan_scoped(&access, &policy(), later(), None, &BTreeSet::new())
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

    let mismatch = opened
        .write("A", |store, epoch, source| -> anyhow::Result<_> {
            let access = HumanSourceAccess::write(epoch, source)?;
            store.apply_audit_retention_scoped(
                &access,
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
    let refused = opened
        .read("A", |store, access| {
            store.select_sealed_worker_scoped(access, "worker-absent", &absent_broker_head())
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
    opened.read(tenant, |store, access| {
        store.create_audit_backup_scoped(access, directory)
    })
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
        let epoch = opened.owner().try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &token).unwrap();
        opened
            .store("A")
            .create_audit_backup_scoped(&access, &directory)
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

    // A retention ledger row that its applied event does not account for.
    let ledger = homes.path().join("backup-ledger");
    create_backup(&opened, "A", &ledger).unwrap();
    alter_copy(
        &ledger,
        "UPDATE audit_retention_segments SET reclaimed_bytes=reclaimed_bytes+1",
    );
    reseal(&ledger, |_| {});
    assert_eq!(backup_code(&ledger, "A"), Some("backup_invalid"));

    // A copy and manifest that both claim another format.
    let format = homes.path().join("backup-format");
    create_backup(&opened, "A", &format).unwrap();
    alter_copy(&format, "PRAGMA user_version=16");
    reseal(&format, |manifest| {
        manifest["store_format"] = serde_json::json!(16);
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
    let drifted = opened
        .write("A", |store, epoch, source| -> anyhow::Result<_> {
            let access = HumanSourceAccess::write(epoch, source)?;
            Ok(store.create_audit_backup_observed(&access, &directory, || {
                store
                    .seed_fixture_events_scoped(epoch, source, vec![activity(500)])
                    .map(|_| ())
            }))
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(code_of(&drifted), Some("backup_head_drift"));
    assert!(directory.join(super::backup::DATABASE_FILE).exists());
    assert!(!directory.join(super::backup::MANIFEST_FILE).exists());
    assert_eq!(
        backup_code(&directory, "A"),
        Some("backup_manifest_invalid")
    );
}
