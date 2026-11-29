//! Verified backup of a native owned tenant Store (R12, V1 scope: create and
//! verify; a restore procedure is outside V1).
//!
//! `create` reads the live head through the owned source's checked
//! transaction, copies the Store with the SQLite backup API into
//! `tenant.sqlite` inside a **new** private directory, proves that the copy has
//! the exact catalog, tenant binding, verified chain, control projections and
//! retention ledger of that head, checks that the live head did not move, and
//! only then publishes `backup-manifest.json` with the heads and the SHA-256 of
//! the copy. A directory without a manifest is not a backup. `verify` re-checks
//! a backup offline, from its two files alone, without opening any live source.
use super::{
    failure::{RetentionFailure, code},
    ledger,
    store::OwnedEpochs,
};
use crate::{
    audit::{Store, audit_head, control, review_authority, storage::StoreStorage, validate_schema},
    broker_registry::format_time,
    control_fs::{Directory, absolute_path},
};
use anyhow::Context;
use chrono::Utc;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const BACKUP_FORMAT: &str = "ai-guard.audit.backup.v1";
pub const BACKUP_VERIFICATION_FORMAT: &str = "ai-guard.audit.backup-verification.v1";
/// The copied tenant Store inside a backup directory.
pub const DATABASE_FILE: &str = "tenant.sqlite";
/// Published last: its presence marks a complete, verified backup.
pub const MANIFEST_FILE: &str = "backup-manifest.json";
/// The only native format whose catalog and control replay are served here.
const SERVED_FORMAT: i64 = 15;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const COPY_STEP_PAGES: i32 = 1024;
const COPY_DEADLINE: Duration = Duration::from_secs(600);

/// The published description of one verified backup.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditBackupManifestV1 {
    pub format: String,
    pub tenant_id: String,
    pub installation_id: String,
    pub source_id: String,
    pub store_format: i64,
    pub head_seq: i64,
    pub head_hash: String,
    pub stored_events: i64,
    pub archived_through_seq: i64,
    pub retention_segments: i64,
    pub database_file: String,
    pub database_bytes: u64,
    pub database_sha256: String,
    pub created_at: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct AuditBackupFailureV1 {
    pub code: &'static str,
    pub message: String,
    pub detail: serde_json::Map<String, serde_json::Value>,
}

/// The offline verdict of `verify`.
#[derive(Serialize, Clone, Debug)]
pub struct AuditBackupVerificationV1 {
    pub format: &'static str,
    pub verdict: &'static str,
    pub backup_dir: String,
    pub manifest: Option<AuditBackupManifestV1>,
    pub failure: Option<AuditBackupFailureV1>,
}

/// What the manifest binds, read from one consistent snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Heads {
    store_format: i64,
    head_seq: i64,
    head_hash: String,
    stored_events: i64,
    archived_through_seq: i64,
    retention_segments: i64,
}

fn heads(db: &Connection) -> anyhow::Result<Heads> {
    let store_format: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let (head_seq, head_hash) = audit_head(db)?;
    let (archived_through_seq, _) = ledger::base(db)?;
    Ok(Heads {
        store_format,
        head_seq,
        head_hash,
        stored_events: ledger::stored_events(db, head_seq)?,
        archived_through_seq,
        retention_segments: ledger::segment_count(db)?,
    })
}

fn refused(code: &'static str, message: &str) -> RetentionFailure {
    RetentionFailure::new(code, message)
}

/// The copy must carry the exact native catalog, the tenant binding, a chain
/// that verifies from its genesis (sparse prefix included), the replayed
/// control projections and an intact SQLite file.
fn prove_copy(db: &Connection, tenant_id: &str) -> anyhow::Result<Proven> {
    // The header, then the exact catalog, before any query that a foreign
    // schema object could intercept. Callers set trusted_schema=OFF.
    let store_format: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    anyhow::ensure!(
        store_format == SERVED_FORMAT,
        refused(
            code::BACKUP_REQUIRES_FORMAT,
            "a verified backup is served for native format 15 Stores"
        )
        .with("store_format", store_format)
    );
    // Each step names itself in the refusal's `cause`.
    let proof = (|| -> anyhow::Result<Proven> {
        validate_schema(db, false).context("catalog")?;
        let found = heads(db).context("heads")?;
        Store::validate_metadata(db, tenant_id).context("tenant binding")?;
        let integrity = Store::check_integrity(db).context("chain")?;
        anyhow::ensure!(
            integrity.valid
                && integrity.event_count == u64::try_from(found.head_seq)?
                && integrity.head_hash == found.head_hash,
            "chain: the copied chain does not verify to its head"
        );
        control::validate(db).context("control projections and retention ledger")?;
        let quick: String = db
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .context("quick_check")?;
        anyhow::ensure!(quick == "ok", "quick_check: SQLite integrity check failed");
        // The durable source anchor names the installation and the source.
        let anchor = review_authority::replay(db)
            .context("source anchor")?
            .anchor;
        Ok(Proven {
            heads: found,
            installation_id: anchor.installation_id,
            source_id: anchor.source_id,
        })
    })();
    Ok(proof.map_err(|error| {
        refused(
            code::BACKUP_INVALID,
            "the backed-up Store does not verify; keep it for diagnosis",
        )
        .with("cause", format!("{error:#}"))
    })?)
}

/// What the proof of a copy established.
struct Proven {
    heads: Heads,
    installation_id: uuid::Uuid,
    source_id: uuid::Uuid,
}

/// SHA-256 and size of a private regular file, streamed, with its identity
/// unchanged across the read.
fn digest_file(directory: &Directory, name: &str) -> anyhow::Result<(u64, String)> {
    let (mut file, before) = directory.open_private_stream(name)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 16];
    let mut bytes = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        bytes += u64::try_from(read)?;
    }
    let after = file.metadata()?;
    anyhow::ensure!(
        (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec()
        ) == (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec()
        ) && after.len() == bytes,
        "the backup database changed while it was read"
    );
    Ok((bytes, hex::encode(digest.finalize())))
}

/// A new private directory under an existing private parent, outside the
/// SQLite namespace of the live Store.
fn new_destination(path: &Path, live: &StoreStorage) -> Result<Directory, RetentionFailure> {
    let unavailable = |message: &str, error: &dyn std::fmt::Display| {
        refused(code::BACKUP_DESTINATION_UNAVAILABLE, message)
            .with("path", path.display().to_string())
            .with("cause", error.to_string())
    };
    let path = absolute_path(path)
        .map_err(|error| unavailable("the backup path is not usable", &error))?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(refused(
            code::BACKUP_DESTINATION_UNAVAILABLE,
            "the backup path needs a parent and a UTF-8 name",
        ));
    };
    let not_new = || {
        refused(
            code::BACKUP_DESTINATION_NOT_NEW,
            "the backup destination already exists; choose a new path",
        )
        .with("path", path.display().to_string())
    };
    match std::fs::symlink_metadata(&path) {
        Ok(_) => return Err(not_new()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(unavailable("the backup path cannot be inspected", &error)),
    }
    let parent = Directory::open_existing(parent).map_err(|error| {
        unavailable(
            "the backup parent must be an existing private directory",
            &error,
        )
    })?;
    if live
        .reserves_directory_name(&parent, name)
        .map_err(|error| unavailable("the backup parent could not be compared", &error))?
    {
        return Err(refused(
            code::BACKUP_DESTINATION_RESERVED,
            "choose an ASCII name outside the SQLite namespace or another private parent",
        ));
    }
    parent.exclusive_child(name).map_err(|error| {
        if std::fs::symlink_metadata(&path).is_ok() {
            not_new()
        } else {
            unavailable("the backup directory could not be created", &error)
        }
    })
}

impl Store {
    /// Create a verified backup of this owned native Store into a new private
    /// directory. Two short read epochs read the head before the copy and
    /// after its proof; the copy, its proof and its digest run outside any
    /// epoch, under the Store lock and the owner locks.
    pub(crate) fn create_audit_backup_scoped(
        &self,
        epochs: &OwnedEpochs<'_>,
        destination: &Path,
    ) -> anyhow::Result<AuditBackupManifestV1> {
        let descriptor = epochs.source.descriptor().clone();
        let read_heads = || epochs.read(|access| self.with_modern_read(access, |tx| heads(tx)));
        let before = read_heads()?;
        anyhow::ensure!(
            before.store_format == SERVED_FORMAT,
            refused(
                code::BACKUP_REQUIRES_FORMAT,
                "a verified backup is served for native format 15 Stores"
            )
            .with("store_format", before.store_format)
        );
        let directory = new_destination(destination, &self.backing)?;
        let incomplete = directory.path().display().to_string();
        let proven = self
            .copy_into(&directory)
            .map_err(|error| match super::failure::refusal(&error) {
                Some(failure) => anyhow::Error::from(
                    failure
                        .clone()
                        .with("incomplete_backup", incomplete.clone()),
                ),
                None => error.context(
                    refused(
                        code::BACKUP_WRITE_FAILED,
                        "the backup could not be written; the directory has no manifest and is not a backup",
                    )
                    .with("incomplete_backup", incomplete.clone()),
                ),
            })?;
        if proven.heads != before {
            return Err(refused(
                code::BACKUP_HEAD_DRIFT,
                "the copy differs from the live head read under the epoch; stop the control and retry",
            )
            .with("incomplete_backup", incomplete)
            .into());
        }
        if (proven.installation_id, proven.source_id)
            != (descriptor.installation_id, descriptor.source_id)
        {
            return Err(refused(
                code::BACKUP_SOURCE_MISMATCH,
                "the copy's durable anchor names another installation or source",
            )
            .with("incomplete_backup", incomplete)
            .into());
        }
        let (database_bytes, database_sha256) = digest_file(&directory, DATABASE_FILE)?;
        #[cfg(test)]
        super::store::at_test_point(super::store::TestPoint::BetweenEpochs, self, epochs)?;
        let after = read_heads()?;
        if after != before {
            return Err(refused(
                code::BACKUP_HEAD_DRIFT,
                "the live head moved during the backup; stop the control and retry",
            )
            .with("incomplete_backup", incomplete)
            .into());
        }
        let manifest = AuditBackupManifestV1 {
            format: BACKUP_FORMAT.into(),
            tenant_id: self.tenant_id.clone(),
            installation_id: descriptor.installation_id.to_string(),
            source_id: descriptor.source_id.to_string(),
            store_format: before.store_format,
            head_seq: before.head_seq,
            head_hash: before.head_hash,
            stored_events: before.stored_events,
            archived_through_seq: before.archived_through_seq,
            retention_segments: before.retention_segments,
            database_file: DATABASE_FILE.into(),
            database_bytes,
            database_sha256,
            created_at: format_time(Utc::now()),
        };
        directory.persistent_create(MANIFEST_FILE, &serde_json::to_vec_pretty(&manifest)?)?;
        directory.sync()?;
        Ok(manifest)
    }

    /// Copy the live Store page by page into the new directory, set the copy to
    /// a rollback journal, prove it and synchronize it once closed.
    fn copy_into(&self, directory: &Directory) -> anyhow::Result<Proven> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let (backing, guard) = StoreStorage::create_new(&directory.path().join(DATABASE_FILE))?;
        self.backing.verify(&db)?;
        let mut copy = Connection::open_with_flags(
            backing.path(),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        backing.verify(&copy)?;
        copy.busy_timeout(Duration::from_secs(1))?;
        copy.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
        {
            let backup = rusqlite::backup::Backup::new(&db, &mut copy)?;
            let deadline = Instant::now() + COPY_DEADLINE;
            loop {
                backing.verify_names()?;
                self.backing.verify(&db)?;
                if backup.step(COPY_STEP_PAGES)? == rusqlite::backup::StepResult::Done {
                    break;
                }
                anyhow::ensure!(Instant::now() < deadline, "backup deadline exceeded");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        self.backing.verify(&db)?;
        drop(db);
        let mode: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        anyhow::ensure!(
            mode.eq_ignore_ascii_case("delete"),
            "the backup copy keeps a non-rollback journal"
        );
        backing.verify(&copy)?;
        let copied = prove_copy(&copy, &self.tenant_id)?;
        backing.verify(&copy)?;
        copy.close().map_err(|(_, error)| error)?;
        backing.sync_closed(&guard)?;
        Ok(copied)
    }
}

/// Verify a backup offline: the manifest, the SHA-256 and size of the copy,
/// then the copy itself against the heads the manifest names.
pub fn verify_audit_backup(
    backup_dir: &Path,
    tenant_id: &str,
) -> anyhow::Result<AuditBackupVerificationV1> {
    let mut report = AuditBackupVerificationV1 {
        format: BACKUP_VERIFICATION_FORMAT,
        verdict: "refused",
        backup_dir: backup_dir.display().to_string(),
        manifest: None,
        failure: None,
    };
    match verify_in(backup_dir, tenant_id, &mut report) {
        Ok(()) => report.verdict = "verified",
        Err(failure) => {
            report.failure = Some(AuditBackupFailureV1 {
                code: failure.code,
                message: failure.message,
                detail: failure.detail,
            })
        }
    }
    Ok(report)
}

fn verify_in(
    backup_dir: &Path,
    tenant_id: &str,
    report: &mut AuditBackupVerificationV1,
) -> Result<(), RetentionFailure> {
    let unavailable = |message: &str, error: &dyn std::fmt::Display| {
        refused(code::BACKUP_UNAVAILABLE, message).with("cause", error.to_string())
    };
    let path: PathBuf = absolute_path(backup_dir)
        .map_err(|error| unavailable("the backup path is not usable", &error))?;
    let directory = Directory::open_existing(&path)
        .map_err(|error| unavailable("the backup must be an existing private directory", &error))?;
    let manifest_file = directory
        .read_private_file(MANIFEST_FILE, MAX_MANIFEST_BYTES)
        .map_err(|error| {
            refused(
                code::BACKUP_MANIFEST_INVALID,
                "the backup has no readable private manifest; it is not a complete backup",
            )
            .with("cause", error.to_string())
        })?;
    let manifest: AuditBackupManifestV1 =
        serde_json::from_slice(manifest_file.bytes()).map_err(|error| {
            refused(
                code::BACKUP_MANIFEST_INVALID,
                "the backup manifest is not a version 1 manifest",
            )
            .with("cause", error.to_string())
        })?;
    report.manifest = Some(manifest.clone());
    if manifest.format != BACKUP_FORMAT || manifest.database_file != DATABASE_FILE {
        return Err(refused(
            code::BACKUP_MANIFEST_INVALID,
            "the backup manifest is not a version 1 manifest",
        ));
    }
    if manifest.tenant_id != tenant_id {
        return Err(refused(
            code::BACKUP_TENANT_MISMATCH,
            "the backup belongs to another tenant",
        )
        .with("backup_tenant_id", manifest.tenant_id.clone()));
    }
    let digest = |stage: &str| {
        digest_file(&directory, DATABASE_FILE).map_err(|error| {
            unavailable("the backup database could not be read", &error).with("stage", stage)
        })
    };
    let (bytes, sha256) = digest("before")?;
    if bytes != manifest.database_bytes || sha256 != manifest.database_sha256 {
        return Err(refused(
            code::BACKUP_DIGEST_MISMATCH,
            "the backup database differs from its manifest",
        )
        .with("database_sha256", sha256));
    }
    let db = Connection::open_with_flags(
        directory.path().join(DATABASE_FILE),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| unavailable("the backup database could not be opened", &error))?;
    db.execute_batch("PRAGMA trusted_schema=OFF")
        .map_err(|error| unavailable("the backup database could not be configured", &error))?;
    let proven =
        prove_copy(&db, tenant_id).map_err(|error| match super::failure::refusal(&error) {
            Some(failure) => failure.clone(),
            None => refused(code::BACKUP_INVALID, "the backed-up Store does not verify")
                .with("cause", format!("{error:#}")),
        })?;
    drop(db);
    let bound = Heads {
        store_format: manifest.store_format,
        head_seq: manifest.head_seq,
        head_hash: manifest.head_hash.clone(),
        stored_events: manifest.stored_events,
        archived_through_seq: manifest.archived_through_seq,
        retention_segments: manifest.retention_segments,
    };
    let found = proven.heads;
    if found != bound {
        return Err(refused(
            code::BACKUP_MANIFEST_MISMATCH,
            "the backed-up Store verifies to other heads than its manifest",
        )
        .with("head_seq", found.head_seq)
        .with("head_hash", found.head_hash));
    }
    // Only the canonical text of each identifier is a manifest the tool wrote.
    let canonical = |text: &str| {
        uuid::Uuid::parse_str(text)
            .ok()
            .filter(|parsed| parsed.to_string() == text)
    };
    let (Some(installation_id), Some(source_id)) = (
        canonical(&manifest.installation_id),
        canonical(&manifest.source_id),
    ) else {
        return Err(refused(
            code::BACKUP_MANIFEST_INVALID,
            "the backup manifest does not name a canonical installation and source",
        ));
    };
    if (proven.installation_id, proven.source_id) != (installation_id, source_id) {
        return Err(refused(
            code::BACKUP_SOURCE_MISMATCH,
            "the copy's durable anchor names another installation or source than its manifest",
        ));
    }
    // The read-only checks left the copy byte-identical.
    if digest("after")? != (bytes, sha256) {
        return Err(refused(
            code::BACKUP_DIGEST_MISMATCH,
            "the backup database changed during verification",
        ));
    }
    Ok(())
}
