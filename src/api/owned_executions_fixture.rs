//! Natively prepared two-tenant owned gateway with one owned broker enrolled
//! per tenant, for the execution profile tests. Every Store is created fresh
//! by the native setup; nothing is adopted or migrated. The broker bindings
//! come from the real offline enrollment (backup proof, durable plan, grant
//! and digest-only binding), with the control stopped, before the gateway
//! opens the same union and rebuilds its candidate index.
use super::*;
use crate::{
    broker_registry::BrokerRuntimeKindV1,
    human_authority::broker_identity::{
        BrokerEnrollmentRequestV1, BrokerIdentityBackupV1, BrokerIdentityMaintenance,
        BrokerSelectionV1,
    },
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub(crate) const TENANT_A: &str = "tenant-a";
pub(crate) const TENANT_B: &str = "tenant-b";
/// Canonical loopback origin pinned in the enrollment; tests drive the
/// router in process, so no listener is bound at this address.
pub(crate) const GATEWAY_ORIGIN: &str = "http://127.0.0.1:18787";

/// One enrolled owned broker: its private bearer and its public handoff.
pub(crate) struct EnrolledBroker {
    pub(crate) bearer: String,
    pub(crate) enrollment: Value,
}

pub(crate) struct NativeBrokerFixture {
    _files: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) state: GatewayState,
    pub(crate) broker_a: EnrolledBroker,
    pub(crate) broker_b: EnrolledBroker,
}

fn private_directory(path: &Path) -> anyhow::Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Consistent single-file copy of a stopped tenant Store, with its digest,
/// in a private directory outside every source directory.
fn backup(root: &Path, tenant: &str, backups: &Path) -> anyhow::Result<BrokerIdentityBackupV1> {
    let source = root.join("tenants").join(tenant).join("audit.sqlite");
    let target = backups.join(format!("{tenant}.sqlite"));
    {
        let from = rusqlite::Connection::open_with_flags(
            &source,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut to = rusqlite::Connection::open(&target)?;
        rusqlite::backup::Backup::new(&from, &mut to)?.run_to_completion(
            1024,
            std::time::Duration::ZERO,
            None,
        )?;
        to.pragma_update(None, "journal_mode", "DELETE")?;
    }
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
    for suffix in ["-wal", "-shm", "-journal"] {
        anyhow::ensure!(
            !backups.join(format!("{tenant}.sqlite{suffix}")).exists(),
            "fixture backup kept a SQLite sidecar"
        );
    }
    let sha256 = hex::encode(Sha256::digest(fs::read(&target)?));
    Ok(BrokerIdentityBackupV1 {
        path: target,
        sha256,
    })
}

fn enrollment_request(
    tenant: &str,
    backup: BrokerIdentityBackupV1,
    plan_dir: PathBuf,
) -> BrokerEnrollmentRequestV1 {
    let not_after = (chrono::Utc::now() + chrono::Duration::days(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    BrokerEnrollmentRequestV1 {
        tenant_id: tenant.into(),
        broker: BrokerSelectionV1::New,
        authority_id: format!("{tenant}-local-docker"),
        runtime_kind: BrokerRuntimeKindV1::Docker,
        lease_seconds: 60,
        grant_not_after: not_after,
        credential_expires_at: None,
        gateway_origin: GATEWAY_ORIGIN.into(),
        replace_active_grant: false,
        backup,
        plan_dir,
    }
}

fn enrolled(plan_dir: &Path) -> anyhow::Result<EnrolledBroker> {
    let bearer = fs::read_to_string(plan_dir.join("bearer"))?;
    let bearer = bearer
        .strip_suffix('\n')
        .ok_or_else(|| anyhow::anyhow!("fixture bearer framing differs"))?
        .to_owned();
    let enrollment = serde_json::from_slice(&fs::read(plan_dir.join("enrollment.json"))?)?;
    Ok(EnrolledBroker { bearer, enrollment })
}

impl NativeBrokerFixture {
    pub(crate) fn new() -> anyhow::Result<Self> {
        let files = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let root = files.path().join("native");
        let config: Value = serde_json::from_str(include_str!(
            "../../docs/setup/sso/examples/gateway.https.json"
        ))?;
        let manifest = json!({
            "version": 2,
            "gateway": config["gateway"],
            "authentication_policy": config["authentication_audit"]["policy"],
            "capacity_plan": config["authentication_audit"]["capacity_plan"],
            "ca_bundle_pem": include_str!("../../tests/diagnose_support/fixtures/public-test-root.pem"),
            "tenants": [
                {"tenant_id": TENANT_A, "organization_id": "org-a", "identities": []},
                {"tenant_id": TENANT_B, "organization_id": "org-b", "identities": []},
            ],
        });
        crate::setup::prepare_owned_gateway_fixture(&root, manifest)?;
        let backups = files.path().join("backups");
        let plans = files.path().join("plans");
        private_directory(&backups)?;
        private_directory(&plans)?;
        // Backups precede the maintenance session's own incarnation record.
        let backup_a = backup(&root, TENANT_A, &backups)?;
        let backup_b = backup(&root, TENANT_B, &backups)?;
        {
            let (bundle, technical) = crate::setup::open_owned_maintenance_fixture(&root)?;
            let maintenance = BrokerIdentityMaintenance::open(bundle, technical)?;
            maintenance.enroll(enrollment_request(TENANT_A, backup_a, plans.join("a")))?;
            maintenance.enroll(enrollment_request(TENANT_B, backup_b, plans.join("b")))?;
        }
        let broker_a = enrolled(&plans.join("a"))?;
        let broker_b = enrolled(&plans.join("b"))?;
        let state = crate::setup::open_owned_gateway_fixture(&root)?;
        Ok(Self {
            _files: files,
            root,
            state,
            broker_a,
            broker_b,
        })
    }

    /// The technical credential the native setup still writes for tenant A.
    /// It must never authenticate an execution member.
    pub(crate) fn technical_credential(&self) -> anyhow::Result<String> {
        let material: Value =
            serde_json::from_slice(&fs::read(self.root.join("secret-material.json"))?)?;
        material["tenants"][0]["runner"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("fixture technical credential absent"))
    }
}
