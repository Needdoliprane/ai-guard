//! Offline witness for the two stopped snapshots of a disposable Compose recipe.
use super::{
    CommittedRead, checked_identity, checked_resources_receipt, durable_resources_read, readonly,
};
use agentsandbox::{
    control_fs::{Directory, MAX_PRIVATE_FILE_BYTES, PrivateFile},
    human_authority::{HumanSourceDescriptorV1, HumanSourceKindV1},
    identity::{ContextModeV1, HumanIdentityV1, HumanReadReceiptV1, MembershipV1, PrincipalRefV1},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{ErrorKind, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

// Independent stat and digest observations made on the stopped, read-only volume.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    volume: String,
    parent_dev_ino: [u64; 2],
    main_dev_ino: [u64; 2],
    main_sha256: String,
    wal_sha256: String,
}

fn copy_verified(snapshot: &Directory, scratch: &Path, name: &str, digest: &str) -> Result<()> {
    let file = captured_file(snapshot, name, MAX_PRIVATE_FILE_BYTES)?;
    ensure!(file.digest() == digest, "capture digest mismatch");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(scratch.join(name))?
        .write_all(file.bytes())?;
    Ok(())
}

fn captured_file(snapshot: &Directory, name: &str, max_bytes: u64) -> Result<PrivateFile> {
    // Keep ENOENT distinct from a rejected symlink, permission failure or changed input.
    fs::symlink_metadata(snapshot.path().join(name))?;
    snapshot.read_private_file(name, max_bytes)
}

fn require_absent(snapshot: &Directory, name: &str) -> Result<()> {
    match fs::symlink_metadata(snapshot.path().join(name)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!("unexpected SQLite companion in the capture"),
    }
}

fn stage_database(
    root: &Directory,
    snapshot: &Directory,
    main_sha: &str,
    wal_sha: &str,
) -> Result<tempfile::TempDir> {
    require_absent(snapshot, "events.sqlite-journal")?;
    let scratch = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(root.path())?;
    copy_verified(snapshot, scratch.path(), "events.sqlite", main_sha)?;
    if wal_sha == "absent" {
        require_absent(snapshot, "events.sqlite-wal")?;
    } else {
        copy_verified(snapshot, scratch.path(), "events.sqlite-wal", wal_sha)?;
    }
    snapshot.revalidate()?;
    Ok(scratch)
}

struct Incarnation {
    revision: i64,
    seq: i64,
    owner: Uuid,
}

fn incarnation(db: &Connection, source: &HumanSourceDescriptorV1) -> Result<Incarnation> {
    let schema: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let integrity: String = db.pragma_query_value(None, "quick_check", |row| row.get(0))?;
    ensure!(
        schema == 15 && integrity == "ok",
        "expected a sound Store15"
    );
    let (revision, seq, owner): (i64, i64, String) = db.query_row(
        "SELECT r.incarnation_revision,i.seq,json_extract(i.payload,'$.data.record.owner_incarnation')
         FROM review_authority_meta r
         JOIN events a ON a.seq=r.anchor_seq AND a.hash=r.anchor_hash
         JOIN events i ON i.seq=r.incarnation_seq AND i.hash=r.incarnation_hash
         JOIN control_meta c ON c.singleton=1 AND c.namespace_uuid=?1
         JOIN tenant_binding t ON t.singleton=1 AND t.tenant_id='local'
         WHERE r.singleton=1 AND r.source_id=?2 AND r.anchor_seq=?3 AND r.anchor_hash=?4
           AND a.kind='control.review_authority.source_anchor'
           AND json_extract(a.payload,'$.data.record.installation_id')=?5
           AND json_extract(a.payload,'$.data.record.source_id')=r.source_id
           AND json_extract(a.payload,'$.data.record.durable_namespace_id')=c.namespace_uuid
           AND json_extract(a.payload,'$.data.record.format')=15
           AND i.kind='control.review_authority.incarnation'
           AND json_extract(i.payload,'$.data.record.revision')=r.incarnation_revision
           AND json_extract(i.payload,'$.data.record.anchor.seq')=a.seq
           AND json_extract(i.payload,'$.data.record.anchor.hash')=a.hash",
        params![source.durable_namespace_id.to_string(), source.source_id.to_string(),
            source.authority_marker_receipt.seq, source.authority_marker_receipt.hash,
            source.installation_id.to_string()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let owner = Uuid::parse_str(&owner)?;
    ensure!(revision > 0 && seq > source.authority_marker_receipt.seq && !owner.is_nil());
    Ok(Incarnation {
        revision,
        seq,
        owner,
    })
}

fn membership(db: &Connection, identity: &HumanIdentityV1) -> Result<MembershipV1> {
    let context = &identity.contexts[0]; // checked_identity requires exactly one.
    let json: String = db.query_row(
        "SELECT m.payload_json FROM identity_memberships m
         JOIN identity_credentials c ON c.principal_key=m.principal_key
         JOIN identity_accounts a ON a.principal_key=m.principal_key
         WHERE m.principal_key=?1 AND m.organization_scope=?2 AND m.active=1
           AND json_extract(m.payload_json,'$.membership_id')=m.membership_id
           AND c.credential_id=?3 AND c.active=1
           AND json_extract(a.payload_json,'$.display_name')=?4
           AND json_extract(a.payload_json,'$.active')=1",
        params![
            identity.principal.key()?,
            context.organization_scope,
            identity.authentication.credential_id,
            identity.display_name
        ],
        |r| r.get(0),
    )?;
    let member: MembershipV1 = serde_json::from_str(&json)?;
    member.validate()?;
    ensure!(
        member.active
            && member.principal == identity.principal
            && member.tenant_id == context.tenant_id
            && member.organization_scope == context.organization_scope
            && member.capabilities.iter().eq(context.capabilities.iter())
            && member.revision.to_string() == context.membership_revision
            && context.mode == ContextModeV1::Personal,
        "captured identity differs from its durable membership"
    );
    Ok(member)
}

struct Reading {
    source: HumanSourceDescriptorV1,
    identity: HumanIdentityV1,
    member: MembershipV1,
    receipt: HumanReadReceiptV1,
    event: CommittedRead,
    incarnation: Incarnation,
}

fn read_phase(
    root: &Directory,
    phase: &str,
    project: &str,
    previous: Option<&Reading>,
) -> Result<Reading> {
    let snapshot = Directory::open_existing(&root.path().join(phase))?;
    let capture: Capture =
        serde_json::from_slice(captured_file(&snapshot, "capture.json", 2048)?.bytes())?;
    let source: HumanSourceDescriptorV1 =
        serde_json::from_slice(captured_file(&snapshot, "source.json", 8192)?.bytes())?;
    let binding = &source.storage_binding;
    ensure!(
        capture.volume == format!("{project}_audit_data")
            && binding.parent_path == Path::new("/data/installation")
            && binding.file_name == "events.sqlite"
            && capture.parent_dev_ino == [binding.parent_device, binding.parent_inode]
            && capture.main_dev_ino == [binding.source_device, binding.source_inode]
            && binding.parent_inode != 0
            && binding.source_inode != 0
            && binding.parent_device == binding.source_device
            && source.kind == HumanSourceKindV1::TenantStore
            && source.required_format == 15
            && !source.installation_id.is_nil()
            && !source.durable_namespace_id.is_nil()
            && !source.source_id.is_nil()
            && source.tenant_id.as_deref() == Some("local"),
        "stopped volume differs from the recorded Compose Store15"
    );
    let identity = checked_identity(
        captured_file(&snapshot, "identity.json", 128 * 1024)?.bytes(),
        "local",
        "Compose QA operator",
        "compose-qa",
    )?;
    ensure!(
        matches!(&identity.principal, PrincipalRefV1::HumanLocal { installation_id, .. }
        if installation_id == &source.durable_namespace_id.to_string()),
        "local principal belongs to another namespace"
    );
    let context = &identity.contexts[0];
    let receipt = checked_resources_receipt(
        captured_file(&snapshot, "resources.json", 16 * 1024)?.bytes(),
        context,
    )?;
    // SQLite can rebuild shared memory or recover a WAL only in this private scratch directory.
    let scratch = stage_database(root, &snapshot, &capture.main_sha256, &capture.wal_sha256)?;
    let db = readonly(&scratch.path().join("events.sqlite"))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let incarnation = incarnation(&db, &source)?;
    let member = membership(&db, &identity)?;
    let event = durable_resources_read(&db, &receipt, &member, context)?;
    ensure!(
        event.seq > incarnation.seq,
        "access precedes the recorded incarnation"
    );
    if let Some(before) = previous {
        ensure!(
            before.source == source
                && before.member == member
                && before.identity.authentication.credential_id
                    == identity.authentication.credential_id
                && before.incarnation.owner != incarnation.owner
                && before.incarnation.revision < incarnation.revision
                && before.event.seq < incarnation.seq
                && before.receipt.request_id != receipt.request_id
                && before.receipt.audit_event_id != receipt.audit_event_id,
            "reopen changed source or operator, or failed to produce a new incarnation and read"
        );
        ensure!(
            durable_resources_read(
                &db,
                &before.receipt,
                &before.member,
                &before.identity.contexts[0]
            )? == before.event,
            "reopen changed the first receipt's event"
        );
    }
    Ok(Reading {
        source,
        identity,
        member,
        receipt,
        event,
        incarnation,
    })
}

#[test]
fn stopped_snapshot_preserves_and_requires_the_observed_wal() -> Result<()> {
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let root = Directory::open_existing(dir.path())?;
    let snapshot = root.child("capture")?;
    let main = snapshot.path().join("events.sqlite");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&main)?;
    {
        let writer = Connection::open(&main)?;
        writer.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )?;
        writer.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
            CREATE TABLE receipt(seq INTEGER PRIMARY KEY); PRAGMA wal_checkpoint(TRUNCATE);
            INSERT INTO receipt VALUES(47);",
        )?;
    }
    let main_sha = snapshot
        .read_private_file("events.sqlite", MAX_PRIVATE_FILE_BYTES)?
        .digest()
        .to_owned();
    let wal_sha = snapshot
        .read_private_file("events.sqlite-wal", MAX_PRIVATE_FILE_BYTES)?
        .digest()
        .to_owned();
    let rows = |scratch: tempfile::TempDir| -> Result<i64> {
        let db = readonly(&scratch.path().join("events.sqlite"))?;
        Ok(
            db.query_row("SELECT count(*) FROM receipt WHERE seq=47", [], |r| {
                r.get(0)
            })?,
        )
    };
    ensure!(rows(stage_database(&root, &snapshot, &main_sha, &wal_sha)?)? == 1);
    ensure!(stage_database(&root, &snapshot, &main_sha, "absent").is_err());
    ensure!(stage_database(&root, &snapshot, &main_sha, &"0".repeat(64)).is_err());
    let omitted = root.child("omitted")?;
    copy_verified(&snapshot, omitted.path(), "events.sqlite", &main_sha)?;
    ensure!(stage_database(&root, &omitted, &main_sha, &wal_sha).is_err());
    ensure!(rows(stage_database(&root, &omitted, &main_sha, "absent")?)? == 0);
    ensure!(
        snapshot
            .read_private_file("events.sqlite-wal", MAX_PRIVATE_FILE_BYTES)?
            .digest()
            == wal_sha
    );
    Ok(())
}

fn verify() -> Result<(CommittedRead, CommittedRead)> {
    let path = std::env::var_os("AI_GUARD_QA_COMPOSE_SNAPSHOT")
        .map(PathBuf::from)
        .ok_or(std::io::Error::new(
            ErrorKind::NotFound,
            "private recipe snapshot is required",
        ))?;
    let project = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("recipe project name required")?;
    let suffix = project
        .strip_prefix("qa-native-")
        .context("disposable Compose project required")?;
    let uuid = Uuid::parse_str(suffix).context("invalid recipe project identity")?;
    ensure!(
        !uuid.is_nil() && uuid.simple().to_string() == suffix,
        "invalid recipe project identity"
    );
    let root = Directory::open_existing(&path).context("private recipe directory unavailable")?;
    let before = read_phase(&root, "before", project, None)
        .context("first stopped snapshot did not prove the resource read")?;
    let after = read_phase(&root, "after", project, Some(&before))
        .context("reopened snapshot did not prove both resource reads")?;
    root.revalidate()
        .context("recipe directory changed during verification")?;
    Ok((before.event, after.event))
}

#[test]
#[ignore = "requires both private snapshots from the stopped disposable Compose project"]
fn stopped_volume_receipts() -> Result<()> {
    const EVIDENCE_SCOPE: &str = "stopped_volume_snapshot_read";
    match verify() {
        Ok((before, after)) => {
            println!(
                "{}",
                serde_json::json!({"evidence_scope":EVIDENCE_SCOPE,"verdict":"PASS","before":before,"after":after})
            );
            Ok(())
        }
        Err(error) => {
            let missing = error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == ErrorKind::NotFound)
            });
            let verdict = if missing { "BLOCKED" } else { "FAIL" };
            println!(
                "{}",
                serde_json::json!({"evidence_scope":EVIDENCE_SCOPE,"verdict":verdict})
            );
            // Only the fixed phase label is displayed. Parser and SQLite diagnostics may contain input.
            anyhow::bail!("{error}")
        }
    }
}
