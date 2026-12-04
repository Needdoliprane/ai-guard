//! First local human enrollment under the still-unpublished native bootstrap.

use super::{FreshDirectory, InitialOwnedOperator, InitialOwnedOperatorFiles};
use crate::{
    audit::fresh_tenant::FreshTenantProfile,
    control_fs::{Directory, PrivateFile},
    human_authority::{
        HumanAuthorityClosureV1,
        startup::{HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::{
        HumanCapabilityV1, IdentityChangeV1, IdentityReceiptV1, PrincipalRefV1,
        TrustedControlComponentV1,
    },
    identity_cli::{LocalProvisionInput, prepare_local_provision},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use uuid::Uuid;

const DIRECTORY: &str = "initial-operator";
const CREDENTIAL: &str = "credential";
const PREPARATION: &str = "provision.json";
const RECEIPT: &str = "receipt.json";

#[cfg(test)]
thread_local! {
    static FAIL_AFTER_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl InitialOwnedOperator<'_> {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            [(self.name, 160), (self.organization, 128)]
                .into_iter()
                .all(|(value, maximum)| !value.trim().is_empty()
                    && value.len() <= maximum
                    && !value
                        .chars()
                        .any(crate::identity::is_forbidden_identity_char)),
            "invalid initial operator name or organization"
        );
        ensure!(
            !self.capabilities.is_empty(),
            "the initial operator needs at least one capability"
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct InitialOperatorReceipt<'a> {
    version: u32,
    installation_id: Uuid,
    closure_id: Uuid,
    source_id: Uuid,
    tenant_id: &'a str,
    /// The exact capabilities of the initial membership.
    capabilities: Vec<HumanCapabilityV1>,
    receipts: Vec<IdentityReceiptV1>,
}

pub(super) struct PreparedInitialOperator {
    credential: PrivateFile,
    provision: PrivateFile,
    receipt: PrivateFile,
    capabilities: Vec<HumanCapabilityV1>,
}

impl FreshDirectory {
    pub(super) fn prepare_initial_operator(
        &self,
        stage: &Directory,
        operator: InitialOwnedOperator<'_>,
        closure: &HumanAuthorityClosureV1,
        request: HumanOwnedStartupRequest,
        profile: FreshTenantProfile,
    ) -> Result<PreparedInitialOperator> {
        self.0.require_absent_child("closure")?;
        let [source] = closure.sources.as_slice() else {
            anyhow::bail!("initial operator requires one native tenant");
        };
        ensure!(
            source.storage_binding.parent_path == self.0.path()
                && stage.path().parent() == Some(self.0.path())
                && request.manifest.path().parent() == Some(stage.path()),
            "initial operator requires the creator's unpublished installation"
        );
        let tenant_id = source
            .tenant_id
            .as_deref()
            .context("missing native tenant")?;
        let namespace = source.durable_namespace_id.to_string();
        // The declared installer of this installation, never a credential: no
        // bearer or role assignment is attached to the new human account.
        let actor = PrincipalRefV1::trusted_control(
            closure.installation_id,
            TrustedControlComponentV1::Installer,
        );
        let secret = self.initial_operator_secret()?;
        let input = prepare_local_provision(LocalProvisionInput {
            namespace: &namespace,
            tenant_id,
            name: operator.name,
            organization: operator.organization,
            capabilities: operator.capabilities.clone(),
            secret: &secret,
            actor: &actor,
        })?;
        let files = stage.exclusive_child(DIRECTORY)?;
        let credential = files.persistent_create(CREDENTIAL, secret.as_bytes())?;
        let provision = files.persistent_create(PREPARATION, &serde_json::to_vec(&input)?)?;
        credential.persistent_sync()?;
        provision.persistent_sync()?;
        files.durable_bootstrap()?;

        let bundle = match profile {
            FreshTenantProfile::Store15 => HumanOwnedStartupBundle::open_native_sqlite(request)?,
            FreshTenantProfile::Store16(limits) => {
                HumanOwnedStartupBundle::open_native_sqlite_with_limits(
                    request,
                    &std::collections::BTreeMap::from([(source.source_id, limits)]),
                )?
            }
        };
        let token = bundle.owner.source_token(source.source_id)?;
        let epoch = bundle.owner.try_write_epoch()?;
        credential.persistent_revalidate()?;
        provision.persistent_revalidate()?;
        let store = bundle
            .stores
            .get(&source.source_id)
            .context("missing owned Store")?;
        let receipts = store.provision_initial_local_human_scoped(&epoch, &token, &input)?;
        // The reported list is the committed membership's own, in wire order.
        let IdentityChangeV1::Membership { membership, .. } = &input.mutations[2].change else {
            anyhow::bail!("initial operator provisioning lacks its membership");
        };
        let capabilities: Vec<_> = membership.capabilities.iter().copied().collect();
        drop(epoch);
        drop(token);
        #[cfg(test)]
        if FAIL_AFTER_COMMIT.with(|fail| fail.replace(false)) {
            anyhow::bail!("fixture stopped before the initial operator receipt");
        }
        let receipt = files.persistent_create(
            RECEIPT,
            &serde_json::to_vec(&InitialOperatorReceipt {
                version: 1,
                installation_id: closure.installation_id,
                closure_id: closure.closure_id,
                source_id: source.source_id,
                tenant_id,
                capabilities: capabilities.clone(),
                receipts,
            })?,
        )?;
        receipt.persistent_sync()?;
        files.durable_bootstrap()?;
        let prepared = PreparedInitialOperator {
            credential,
            provision,
            receipt,
            capabilities,
        };
        prepared.revalidate()?;
        // The startup authority protects the Store until the receipt is ready.
        // Its retained staging path must be released before publication.
        drop(bundle);
        Ok(prepared)
    }
}

#[cfg(test)]
#[test]
fn interruption_after_initial_commit_preserves_credential_without_publishing() -> Result<()> {
    use super::initialize_fresh_owned_sqlite;
    use std::{fs, os::unix::fs::PermissionsExt};

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let output = temporary.path().canonicalize()?.join("interrupted");
    let init = || {
        initialize_fresh_owned_sqlite(
            &output,
            "tenant-a",
            100_000,
            Some(InitialOwnedOperator::administrator(
                "Fixture Operator",
                "fixture",
            )),
            |_, _| Ok("a".repeat(64)),
        )
    };
    FAIL_AFTER_COMMIT.with(|fail| fail.set(true));
    let failure = init().err().context("expected interrupted bootstrap")?;
    assert!(failure.to_string().contains("fixture stopped"));
    assert!(!output.join("closure").exists());
    let stage = fs::read_dir(&output)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("closure-stage-")
        })
        .context("missing retained staging directory")?;
    let files = stage.path().join(DIRECTORY);
    let credential = fs::read(files.join(CREDENTIAL))?;
    let provision = fs::read(files.join(PREPARATION))?;
    assert!(!files.join(RECEIPT).exists());
    assert!(init().is_err());
    assert!(fs::read(files.join(CREDENTIAL))? == credential);
    assert_eq!(fs::read(files.join(PREPARATION))?, provision);
    assert!(!output.join("closure").exists());

    let db = rusqlite::Connection::open_with_flags(
        output.join("events.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let identity_operations: i64 =
        db.query_row("SELECT count(*) FROM identity_operations", [], |row| {
            row.get(0)
        })?;
    assert_eq!(identity_operations, 3);
    Ok(())
}

#[cfg(test)]
#[test]
fn initial_operator_validation_rejects_bidi_controls_in_name_and_organization() {
    for bad in [
        "Eve Admin\u{202E}",
        "Alice\u{200E}",
        "Bob\u{061C}",
        "Carol\u{2066}",
    ] {
        assert!(
            InitialOwnedOperator::administrator(bad, "acme")
                .validate()
                .is_err(),
            "name {bad:?} must be rejected"
        );
        assert!(
            InitialOwnedOperator::administrator("Alice Admin", bad)
                .validate()
                .is_err(),
            "organization {bad:?} must be rejected"
        );
    }
    InitialOwnedOperator::administrator("Alice Admin", "acme-org")
        .validate()
        .unwrap();
}

impl PreparedInitialOperator {
    pub(super) fn revalidate(&self) -> Result<()> {
        for file in [&self.credential, &self.provision, &self.receipt] {
            file.persistent_revalidate()?;
        }
        Ok(())
    }

    pub(super) fn verify_publication(
        self,
        closure: &Directory,
    ) -> Result<InitialOwnedOperatorFiles> {
        let final_files = closure.open_existing_child(DIRECTORY)?;
        for (name, prepared) in [
            (CREDENTIAL, &self.credential),
            (PREPARATION, &self.provision),
            (RECEIPT, &self.receipt),
        ] {
            let actual = final_files.read_private_file(name, prepared.bytes().len() as u64)?;
            ensure!(
                actual.bytes() == prepared.bytes(),
                "published initial operator files changed"
            );
        }
        Ok(InitialOwnedOperatorFiles {
            credential_file: final_files.path().join(CREDENTIAL),
            receipt_file: final_files.path().join(RECEIPT),
            capabilities: self.capabilities,
        })
    }
}
