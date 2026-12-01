use super::*;
use crate::control_fs::{Directory, PrivateFile};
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
pub(super) struct NativeOwnedPreparation {
    pub(super) closure_id: Uuid,
    pub(super) control_revision: u64,
    pub(super) mapping_revision: u64,
}
impl NativeOwnedPreparation {
    fn deserialize_present<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Self>, D::Error> {
        // Absence denotes a historical intent. A present tag must be complete.
        Self::deserialize(deserializer).map(Some)
    }

    fn new(_manifest: &SetupManifest) -> Self {
        Self {
            closure_id: Uuid::new_v4(),
            control_revision: 1,
            mapping_revision: 1,
        }
    }

    fn validate(&self, _manifest: &SetupManifest, ids: &mut BTreeSet<Uuid>) -> Result<()> {
        ensure!(
            self.control_revision == 1
                && self.mapping_revision == 1
                && !self.closure_id.is_nil()
                && ids.insert(self.closure_id),
            "retained native setup closure or revisions conflict"
        );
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
    ensure!(
        native::selected(&manifest),
        "native V2 setup requires an explicit OIDC transport and capacity plan"
    );
    let (parent, leaf) = destination(path)?;
    parent.require_absent_child(&leaf)?;
    let final_path = parent.path().join(&leaf);
    let installation_id = Uuid::new_v4();
    let material = SecretMaterial {
        version: 1,
        installation_id,
        tenants: Vec::new(),
    };
    let staging_leaf = stage_name(&final_path);
    // Size the actual intention before the destination exists. Only the
    // directory and material file identities must wait for creation.
    let mut preparation = Preparation {
        version: 3,
        installation_id,
        input_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&manifest)?)),
        final_path: final_path.clone(),
        stage_path: final_path.clone(),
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
        authentication_namespace_id: None,
        native_owned: Some(NativeOwnedPreparation::new(&manifest)),
        manifest,
    };
    native::preflight(&preparation, &material)?;
    parent
        .require_absent_child(&staging_leaf)
        .context("staging sibling must be absent for a new native installation")?;
    // Owner closure binds the final path. Reserve it once and keep it there.
    let stage = parent.exclusive_child(&leaf)?;
    let result = (|| {
        save(&stage, NATIVE_OIDC_SETUP_MARKER, b"")?;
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
        validate(&parent, &stage, &preparation, &material)?;
        secrets.persistent_revalidate()?;
        intent.persistent_revalidate()?;
        native::complete(&stage, &preparation, &material)
    })();
    result.with_context(|| {
        format!(
            "native setup retained at {}. Preserve all material. With controls stopped, use \
             setup resume --recovery-dir <retained directory> --confirm-control-stopped to \
             confirm a completed setup. An incomplete native setup requires a different new destination",
            final_path.display()
        )
    })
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
    ensure!(
        preparation.version == 3 && preparation.native_owned.is_some(),
        "historical non-native setup requires a new destination. Preserve this directory and run setup prepare with a version 2 manifest"
    );
    validate(&parent, &stage, &preparation, &material)?;
    secret_file.persistent_revalidate()?;
    intent.persistent_revalidate()?;
    native::confirm_published(&stage, &preparation, &material)
}

fn validate(
    parent: &Directory,
    directory: &Directory,
    preparation: &Preparation,
    material: &SecretMaterial,
) -> Result<()> {
    preparation.manifest.validate()?;
    let schema_matches = matches!(
        (
            preparation.version,
            preparation.manifest.version,
            preparation.authentication_namespace_id,
            &preparation.native_owned,
        ),
        (3, 2, None, Some(_)) if native::selected(&preparation.manifest)
    );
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
    ensure!(
        preparation.final_path.as_os_str() == directory.path().as_os_str()
            && preparation.stage_path.as_os_str() == directory.path().as_os_str(),
        "native setup must retain its original final path"
    );
    parent
        .require_absent_child(&staging)
        .context("staging sibling conflicts with the native setup destination")?;
    ensure!(
        preparation.operations.len() == preparation.manifest.tenants.len()
            && material.tenants.is_empty(),
        "retained setup tenant count conflicts"
    );
    let mut operations = BTreeSet::new();
    if let Some(native) = &preparation.native_owned {
        operations.insert(preparation.installation_id);
        native.validate(&preparation.manifest, &mut operations)?;
    }
    for (tenant, ops) in preparation
        .manifest
        .tenants
        .iter()
        .zip(&preparation.operations)
    {
        ensure!(
            tenant.tenant_id == ops.tenant_id && tenant.identities.len() == ops.identities.len(),
            "retained setup tenant or identity order conflicts"
        );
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
