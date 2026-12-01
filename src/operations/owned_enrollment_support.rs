//! Test support shared by the library and binary tests that enroll an owned
//! broker the way an operator does: a verified backup of the tenant Store,
//! then an enrollment request with one canonical UUID authority. It performs
//! no enrollment itself and grants nothing; the maintenance entry verifies
//! the backup again before its first mutation.
use agentsandbox::{
    broker_registry::BrokerRuntimeKindV1,
    human_authority::broker_identity::{
        BrokerEnrollmentRequestV1, BrokerIdentityBackupV1, BrokerSelectionV1,
    },
};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// An online SQLite backup of the tenant Store `store` into the new file
/// `target` (mode 0600, rollback journal), refused if SQLite left a sidecar,
/// with the SHA-256 the operator hands to the maintenance.
pub fn backup_owned_tenant_store(store: &Path, target: &Path) -> Result<BrokerIdentityBackupV1> {
    ensure!(!target.exists(), "the backup target already exists");
    {
        let from = rusqlite::Connection::open_with_flags(
            store,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut to = rusqlite::Connection::open(target)?;
        rusqlite::backup::Backup::new(&from, &mut to)?.run_to_completion(
            1024,
            std::time::Duration::ZERO,
            None,
        )?;
        to.pragma_update(None, "journal_mode", "DELETE")?;
    }
    fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = target.as_os_str().to_owned();
        sidecar.push(suffix);
        ensure!(
            !Path::new(&sidecar).exists(),
            "the backup kept a SQLite sidecar"
        );
    }
    Ok(BrokerIdentityBackupV1 {
        path: target.to_owned(),
        sha256: hex::encode(Sha256::digest(fs::read(target)?)),
    })
}

/// The enrollment of an owned execution broker: one fresh canonical UUID
/// authority of `runtime`, a 60-second lease and a grant until `not_after`,
/// without replacing an active grant.
pub fn owned_enrollment_request(
    tenant: &str,
    broker_id: Uuid,
    runtime: BrokerRuntimeKindV1,
    not_after: chrono::DateTime<chrono::Utc>,
    gateway_origin: &str,
    backup: BrokerIdentityBackupV1,
    plan_dir: PathBuf,
) -> BrokerEnrollmentRequestV1 {
    BrokerEnrollmentRequestV1 {
        tenant_id: tenant.into(),
        broker: BrokerSelectionV1::Existing(broker_id),
        authority_id: Uuid::new_v4().to_string(),
        runtime_kind: runtime,
        lease_seconds: 60,
        grant_not_after: not_after.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        credential_expires_at: None,
        gateway_origin: gateway_origin.into(),
        replace_active_grant: false,
        backup,
        plan_dir,
    }
}
