use super::*;
use crate::{
    control_fs::{Directory, PrivateFile, publication::PublicationFailure},
    identity::{generate_local_credential, local_credential_format},
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::Metadata,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[cfg(test)]
thread_local! { pub(super) static FAIL_AFTER_INTENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeIdentity {
    device: u64,
    inode: u64,
    uid: u32,
}
impl NativeIdentity {
    fn encoded_upper_bound() -> Self {
        Self {
            device: u64::MAX,
            inode: u64::MAX,
            uid: u32::MAX,
        }
    }

    fn from_metadata(facts: &Metadata) -> Self {
        Self {
            device: facts.dev(),
            inode: facts.ino(),
            uid: facts.uid(),
        }
    }
    pub(super) fn directory(directory: &Directory) -> Result<Self> {
        Ok(Self::from_metadata(
            &directory.try_clone_file()?.metadata()?,
        ))
    }
    pub(super) fn entry(directory: &Directory, name: &str) -> Result<Option<Self>> {
        let before = directory.private_entry(OsStr::new(name))?;
        if before.is_none() {
            return Ok(None);
        }
        // Metadata only: never open/close a second raw SQLite descriptor while
        // a Store owns POSIX locks for this inode.
        let facts = std::fs::symlink_metadata(directory.path().join(name))?;
        ensure!(
            directory.private_entry(OsStr::new(name))? == before,
            "setup entry changed during inspection"
        );
        Ok(Some(Self::from_metadata(&facts)))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IdentityOperations {
    pub account: Uuid,
    pub membership: Uuid,
    pub membership_id: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TenantOperations {
    pub tenant_id: String,
    pub identities: Vec<IdentityOperations>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeCredentialIds {
    pub(super) tenant_id: String,
    pub(super) runner: Uuid,
    pub(super) viewer: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeOwnedPreparation {
    pub(super) closure_id: Uuid,
    pub(super) control_revision: u64,
    pub(super) mapping_revision: u64,
    pub(super) credential_ids: Vec<NativeCredentialIds>,
}
impl NativeOwnedPreparation {
    fn deserialize_present<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Self>, D::Error> {
        // Absence denotes a historical intent. A present tag must be complete.
        Self::deserialize(deserializer).map(Some)
    }

    fn new(manifest: &SetupManifest) -> Self {
        Self {
            closure_id: Uuid::new_v4(),
            control_revision: 1,
            mapping_revision: 1,
            credential_ids: manifest
                .tenants
                .iter()
                .map(|tenant| NativeCredentialIds {
                    tenant_id: tenant.tenant_id.clone(),
                    runner: Uuid::new_v4(),
                    viewer: Uuid::new_v4(),
                })
                .collect(),
        }
    }

    fn validate(&self, manifest: &SetupManifest, ids: &mut BTreeSet<Uuid>) -> Result<()> {
        ensure!(
            self.control_revision == 1
                && self.mapping_revision == 1
                && !self.closure_id.is_nil()
                && ids.insert(self.closure_id)
                && self.credential_ids.len() == manifest.tenants.len(),
            "retained native setup closure, revisions or credential count conflict"
        );
        for (credentials, tenant) in self.credential_ids.iter().zip(&manifest.tenants) {
            ensure!(
                credentials.tenant_id == tenant.tenant_id
                    && !credentials.runner.is_nil()
                    && !credentials.viewer.is_nil()
                    && ids.insert(credentials.runner)
                    && ids.insert(credentials.viewer),
                "retained native setup tenant or credential identities conflict"
            );
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preparation {
    pub version: u32,
    pub installation_id: Uuid,
    pub input_sha256: String,
    pub manifest: SetupManifest,
    pub final_path: PathBuf,
    pub stage_path: PathBuf,
    pub directory: NativeIdentity,
    pub parent: NativeIdentity,
    pub secret_material: NativeIdentity,
    pub secret_material_sha256: String,
    pub operations: Vec<TenantOperations>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_namespace_id: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "NativeOwnedPreparation::deserialize_present"
    )]
    pub(super) native_owned: Option<NativeOwnedPreparation>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TenantSecrets {
    pub tenant_id: String,
    pub runner: String,
    pub viewer: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SecretMaterial {
    pub version: u32,
    pub installation_id: Uuid,
    pub tenants: Vec<TenantSecrets>,
}

pub(super) fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec_pretty(value)?;
    ensure!(
        bytes.len() as u64 <= MAX_RECOVERY,
        "setup recovery record exceeds its bound"
    );
    Ok(bytes)
}
pub(super) fn save(directory: &Directory, name: &str, bytes: &[u8]) -> Result<PrivateFile> {
    let file = directory.persistent_create(name, bytes)?;
    file.persistent_sync()?;
    directory.sync()?;
    file.persistent_revalidate()?;
    Ok(file)
}
pub(super) fn exact(directory: &Directory, name: &str, bytes: &[u8]) -> Result<()> {
    if let Some(file) = directory.persistent_read(name, MAX_RECOVERY, &[])? {
        ensure!(
            file.bytes() == bytes,
            "retained setup record conflicts; preserve all material for diagnosis"
        );
        file.persistent_sync()?;
        directory.sync()?;
    } else {
        save(directory, name, bytes)?;
    }
    Ok(())
}
pub(super) fn read<T: for<'de> Deserialize<'de>>(
    directory: &Directory,
    name: &str,
) -> Result<Option<T>> {
    directory
        .persistent_read(name, MAX_RECOVERY, &[])?
        .map(|file| {
            serde_json::from_slice(file.bytes()).map_err(|_| {
                anyhow::anyhow!("invalid retained setup record; preserve it for diagnosis")
            })
        })
        .transpose()
}
fn destination(path: &Path) -> Result<(Directory, String)> {
    let path = absolute_path(path)?;
    let leaf = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("setup destination requires an ASCII name")?;
    ensure!(
        !leaf.is_empty()
            && leaf.len() <= 96
            && leaf != "."
            && leaf != ".."
            && leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "setup destination requires 1..96 ASCII letters, digits, dots, underscores or hyphens"
    );
    let parent = Directory::open_existing(
        path.parent()
            .context("setup requires an existing private parent")?,
    )?;
    Ok((parent, leaf.to_owned()))
}
fn stage_name(final_path: &Path) -> String {
    format!(
        ".setup-{}",
        &hex::encode(Sha256::digest(final_path.as_os_str().as_encoded_bytes()))[..24]
    )
}

pub(super) fn prepare(manifest: impl Into<SetupManifest>, path: &Path) -> Result<PathBuf> {
    let manifest = manifest.into();
    // No directory, lock, secret or database may precede this pure preflight.
    manifest.validate()?;
    let (parent, leaf) = destination(path)?;
    parent.require_absent_child(&leaf)?;
    let final_path = parent.path().join(&leaf);
    let installation_id = Uuid::new_v4();
    let material = SecretMaterial {
        version: 1,
        installation_id,
        tenants: manifest
            .tenants
            .iter()
            .map(|tenant| -> Result<_> {
                Ok(TenantSecrets {
                    tenant_id: tenant.tenant_id.clone(),
                    runner: generate_local_credential()?,
                    viewer: generate_local_credential()?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let native = native::selected(&manifest);
    let staging_leaf = stage_name(&final_path);
    // Size the actual intention before the destination exists. Only the
    // directory and material file identities must wait for creation.
    let mut preparation = Preparation {
        version: if native { 3 } else { manifest.version },
        installation_id,
        input_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&manifest)?)),
        final_path: final_path.clone(),
        stage_path: if native {
            final_path.clone()
        } else {
            parent.path().join(&staging_leaf)
        },
        directory: NativeIdentity::encoded_upper_bound(),
        parent: NativeIdentity::directory(&parent)?,
        secret_material: NativeIdentity::encoded_upper_bound(),
        secret_material_sha256: "0".repeat(64),
        operations: manifest
            .tenants
            .iter()
            .map(|tenant| TenantOperations {
                tenant_id: tenant.tenant_id.clone(),
                identities: tenant
                    .identities
                    .iter()
                    .map(|_| IdentityOperations {
                        account: Uuid::new_v4(),
                        membership: Uuid::new_v4(),
                        membership_id: Uuid::new_v4(),
                    })
                    .collect(),
            })
            .collect(),
        authentication_namespace_id: (!native && manifest.version == 2).then(Uuid::new_v4),
        native_owned: native.then(|| NativeOwnedPreparation::new(&manifest)),
        manifest,
    };
    let stage = if native {
        native::preflight(&preparation, &material)?;
        parent
            .require_absent_child(&staging_leaf)
            .context("staging sibling must be absent for a new native installation")?;
        // Owner closure binds the final path. Reserve it once and keep it there.
        parent.exclusive_child(&leaf)?
    } else {
        parent.exclusive_child(&staging_leaf)?
    };
    let result = (|| {
        if native {
            save(&stage, NATIVE_OIDC_SETUP_MARKER, b"")?;
        }
        // This is retained recovery material, never a runtime credential file.
        // It is durable before the intent binds it, and is never regenerated.
        // A crash before a complete intent is retained is diagnostic-only.
        let secrets = save(&stage, "secret-material.json", &bytes(&material)?)?;
        preparation.directory = NativeIdentity::directory(&stage)?;
        preparation.secret_material = NativeIdentity::entry(&stage, "secret-material.json")?
            .context("setup secret material unavailable")?;
        preparation.secret_material_sha256 = secrets.digest().to_owned();
        let intent = save(&stage, "preparation.json", &bytes(&preparation)?)?;
        ensure!(intent.persistent_try_lock()?, "setup preparation is in use");
        stage.durable_bootstrap()?;
        #[cfg(test)]
        if FAIL_AFTER_INTENT.with(|flag| flag.replace(false)) {
            anyhow::bail!("injected failure after real durable setup intent");
        }
        if native {
            validate(&parent, &stage, &preparation, &material)?;
            secrets.persistent_revalidate()?;
            intent.persistent_revalidate()?;
            return native::complete(&stage, &preparation, &material);
        }
        finish(
            &parent,
            &stage,
            &intent,
            &preparation,
            &material,
            MAX_EVENTS,
        )
    })();
    if native {
        return result.with_context(|| {
            format!(
                "native setup retained at {}. Preserve all material. With controls stopped, use \
                 setup resume --recovery-dir <retained directory> --confirm-control-stopped to \
                 confirm a completed setup. An incomplete native setup requires a different new destination",
                final_path.display()
            )
        });
    }
    result.with_context(|| format!("setup material retained at {} or, after publication, {}; do not overwrite or regenerate it; stop controls and use setup resume --recovery-dir <retained directory> --confirm-control-stopped", stage.path().display(), final_path.display()))
}

pub(super) fn resume(path: &Path) -> Result<PathBuf> {
    let stage = Directory::open_existing(&absolute_path(path)?)?;
    let intent = stage.persistent_read("preparation.json",MAX_RECOVERY,&[])?.context("complete setup intent unavailable; preserve the incomplete preparation and use a different new destination")?;
    ensure!(
        intent.persistent_try_lock()?,
        "setup preparation is in use; retry after the other command exits"
    );
    let preparation: Preparation = serde_json::from_slice(intent.bytes())
        .map_err(|_| anyhow::anyhow!("invalid retained setup intent"))?;
    let (parent, _) = destination(&preparation.final_path)?;
    let secret_file = stage
        .persistent_read("secret-material.json", MAX_RECOVERY, &[])?
        .context(
            "retained setup secret material unavailable; credentials must not be regenerated",
        )?;
    ensure!(
        secret_file.digest() == preparation.secret_material_sha256
            && NativeIdentity::entry(&stage, "secret-material.json")?
                == Some(preparation.secret_material.clone()),
        "retained setup secret material was substituted"
    );
    let material: SecretMaterial = serde_json::from_slice(secret_file.bytes())
        .map_err(|_| anyhow::anyhow!("invalid retained setup secret material"))?;
    // Classify only after checking the retained identities and physical paths.
    // A native interruption may only be diagnosed or confirmed in place.
    validate(&parent, &stage, &preparation, &material)?;
    if preparation.version == 3 || preparation.native_owned.is_some() {
        secret_file.persistent_revalidate()?;
        intent.persistent_revalidate()?;
        return native::confirm_published(&stage, &preparation, &material);
    }
    if native::selected(&preparation.manifest) && stage.path() == preparation.final_path {
        // A historical publication can rebuild completion.json from its bound
        // database. Its original creation receipt distinguishes it from a
        // partial native destination with damaged format and staging fields.
        installation::verify_published_v2_creation(&stage, &preparation)?;
    }
    secret_file.persistent_sync()?;
    publish_staged(&parent, &stage, &intent, &preparation, &material, MAX_EVENTS).context(
        "setup recovery remains unresolved; preserve the exact retained files and retry after resolving the reported error",
    )
}

fn validate(
    parent: &Directory,
    directory: &Directory,
    preparation: &Preparation,
    material: &SecretMaterial,
) -> Result<()> {
    preparation.manifest.validate()?;
    let schema_matches = match (
        preparation.version,
        preparation.manifest.version,
        preparation.authentication_namespace_id,
        &preparation.native_owned,
    ) {
        (1, 1, None, None) => true,
        (2, 2, Some(namespace), None) => !namespace.is_nil(),
        (3, 2, None, Some(_)) => native::selected(&preparation.manifest),
        _ => false,
    };
    ensure!(
        schema_matches
            && !preparation.installation_id.is_nil()
            && material.version == 1
            && material.installation_id == preparation.installation_id
            && preparation.input_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(&preparation.manifest)?)),
        "retained setup identities or manifest fingerprint conflict"
    );
    let (expected_parent, leaf) = destination(&preparation.final_path)?;
    ensure!(
        expected_parent.path() == parent.path()
            && preparation.final_path == parent.path().join(&leaf)
            && preparation.directory == NativeIdentity::directory(directory)?
            && preparation.parent == NativeIdentity::directory(parent)?,
        "retained setup paths, ownership or directory identities conflict"
    );
    let staging = stage_name(&preparation.final_path);
    if preparation.native_owned.is_some() {
        ensure!(
            preparation.final_path.as_os_str() == directory.path().as_os_str()
                && preparation.stage_path.as_os_str() == directory.path().as_os_str(),
            "native setup must retain its original final path"
        );
        parent
            .require_absent_child(&staging)
            .context("staging sibling conflicts with the native setup destination")?;
    } else {
        ensure!(
            preparation.stage_path == parent.path().join(staging)
                && (directory.path() == preparation.stage_path
                    || directory.path() == preparation.final_path),
            "retained setup staging and publication paths conflict"
        );
    }
    ensure!(
        material.tenants.len() == preparation.manifest.tenants.len()
            && preparation.operations.len() == material.tenants.len(),
        "retained setup tenant count conflicts"
    );
    let mut operations = BTreeSet::new();
    if let Some(native) = &preparation.native_owned {
        operations.insert(preparation.installation_id);
        native.validate(&preparation.manifest, &mut operations)?;
    }
    let mut credentials = BTreeSet::new();
    for ((tenant, secrets), ops) in preparation
        .manifest
        .tenants
        .iter()
        .zip(&material.tenants)
        .zip(&preparation.operations)
    {
        ensure!(
            tenant.tenant_id == secrets.tenant_id
                && tenant.tenant_id == ops.tenant_id
                && tenant.identities.len() == ops.identities.len(),
            "retained setup tenant or identity order conflicts"
        );
        for token in [&secrets.runner, &secrets.viewer] {
            ensure!(
                local_credential_format(token)
                    && credentials.insert(hex::encode(Sha256::digest(token.as_bytes()))),
                "invalid or duplicate retained technical credential"
            );
        }
        for ids in &ops.identities {
            for id in [ids.account, ids.membership, ids.membership_id] {
                ensure!(
                    !id.is_nil() && operations.insert(id),
                    "invalid or duplicate retained operation identity"
                );
            }
        }
    }
    Ok(())
}

pub(super) fn finish(
    parent: &Directory,
    directory: &Directory,
    intent: &PrivateFile,
    preparation: &Preparation,
    material: &SecretMaterial,
    capacity: u64,
) -> Result<PathBuf> {
    validate(parent, directory, preparation, material)?;
    publish_staged(parent, directory, intent, preparation, material, capacity)
}

fn publish_staged(
    parent: &Directory,
    directory: &Directory,
    intent: &PrivateFile,
    preparation: &Preparation,
    material: &SecretMaterial,
    capacity: u64,
) -> Result<PathBuf> {
    ensure!(
        matches!(preparation.version, 1 | 2) && preparation.native_owned.is_none(),
        "native setup cannot publish a historical staging directory"
    );
    intent.persistent_sync()?;
    directory.durable_bootstrap()?;
    let leaf = preparation
        .final_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("retained final name unavailable")?;
    let already_published = directory.path() == preparation.final_path;
    if already_published {
        ensure!(
            parent
                .persistent_child(&stage_name(&preparation.final_path), false)?
                .is_none(),
            "both staging and final setup directories exist; preserve both for diagnosis"
        );
    } else {
        parent.require_absent_child(leaf)?;
    }
    installation::complete(directory, preparation, material, capacity)?;
    // All SQLite owners have dropped before filesystem synchronization or
    // rename. Never open another raw DB descriptor while SQLite holds locks.
    sync_tree(directory)?;
    intent.persistent_revalidate()?;
    if !already_published {
        match parent.publish_child_exclusive(directory, leaf) {
            Ok(()) => {}
            Err(PublicationFailure::NotPublished) => anyhow::bail!(
                "setup directory publication failed; resume the retained staging directory"
            ),
            Err(PublicationFailure::DurabilityUnknown) => anyhow::bail!(
                "setup was published but parent durability is unconfirmed; preserve the final directory and resume it with controls stopped"
            ),
        }
    }
    let published = Directory::open_existing(&preparation.final_path)?;
    ensure!(
        NativeIdentity::directory(&published)? == preparation.directory,
        "published setup directory identity changed"
    );
    let published_intent = published
        .persistent_read("preparation.json", MAX_RECOVERY, &[])?
        .context("published setup intent unavailable")?;
    ensure!(
        published_intent.bytes() == intent.bytes(),
        "published setup intent differs"
    );
    published.durable_bootstrap()?;
    Ok(preparation.final_path.clone())
}

pub(super) fn sync_tree(directory: &Directory) -> Result<()> {
    for entry in directory.persistent_entries(4096)? {
        if entry.directory {
            let child = directory
                .persistent_child(&entry.name, false)?
                .context("setup child disappeared")?;
            sync_tree(&child)?;
        } else {
            directory.sync_closed_private_entry(&entry.name)?;
        }
    }
    directory.sync()
}
