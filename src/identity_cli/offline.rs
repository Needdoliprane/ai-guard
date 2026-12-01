use crate::{
    control_fs::{Directory, PrivateFile, absolute_path},
    identity::*,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Write, path::Path};
use uuid::Uuid;

/// The output parent must already be private. The final ASCII name is limited
/// because persistent control namespaces deliberately use a closed alphabet.
pub(super) fn destination(path: &Path) -> Result<(Directory, String)> {
    let path = absolute_path(path)?;
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("output destination requires an ASCII directory name")?;
    ensure!(
        !leaf.is_empty()
            && leaf.len() <= 96
            && leaf != "."
            && leaf != ".."
            && leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "output directory name must contain 1..96 ASCII letters, digits, dots, underscores or hyphens"
    );
    let parent = Directory::open_existing(
        path.parent()
            .context("output destination requires an existing private parent")?,
    )?;
    Ok((parent, leaf.to_owned()))
}

pub(super) fn save(directory: &Directory, name: &str, bytes: &[u8]) -> Result<PrivateFile> {
    let file = directory.persistent_create(name, bytes)?;
    file.persistent_sync()?;
    directory.sync()?;
    file.persistent_revalidate()?;
    Ok(file)
}

pub(crate) struct LocalProvisionInput<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) tenant_id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) organization: &'a str,
    pub(crate) capabilities: BTreeSet<HumanCapabilityV1>,
    pub(crate) secret: &'a str,
    pub(crate) actor: &'a PrincipalRefV1,
}

pub(crate) fn prepare_local_provision(
    input: LocalProvisionInput<'_>,
) -> Result<LocalHumanProvisionV1> {
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: input.namespace.to_owned(),
        account_id: Uuid::new_v4().to_string(),
    };
    let changes = [
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: principal.clone(),
                display_name: input.name.to_owned(),
                revision: 1,
                active: true,
            },
        },
        IdentityChangeV1::Credential {
            expected_revision: 0,
            binding: LocalCredentialV1 {
                version: 1,
                credential_id: Uuid::new_v4().to_string(),
                principal: principal.clone(),
                sha256_digest: hex::encode(Sha256::digest(input.secret.as_bytes())),
                revision: 1,
                active: true,
                expires_at: None,
            },
        },
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: MembershipV1 {
                version: 1,
                membership_id: Uuid::new_v4().to_string(),
                principal,
                tenant_id: input.tenant_id.to_owned(),
                organization_scope: input.organization.to_owned(),
                revision: 1,
                active: true,
                capabilities: input.capabilities,
            },
        },
    ];
    let provision = LocalHumanProvisionV1 {
        version: 1,
        mutations: changes.map(|change| IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: input.actor.clone(),
            change,
        }),
    };
    provision.validate()?;
    Ok(provision)
}

pub(super) fn print_json(value: &serde_json::Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    std::io::stdout()
        .lock()
        .write_all(&bytes)
        .context("human CLI output unavailable")
}
