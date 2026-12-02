//! Exclusive local SQLite bootstrap for one owned tenant.

use crate::{
    audit::{
        AuditCapacityPolicyV1, Store, WorkloadAuditPolicyV1, fresh_tenant::FreshTenantProfile,
    },
    control_fs::{Directory, PrivateFile, publication::PublicationFailure},
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourceKindV1,
        HumanSourcesConfigurationV1, HumanStorageProfileV1,
        private_input::{observe_private_file_binding, validate_absolute_path},
        startup::{
            HumanOwnedSourceOptions, HumanOwnedStartupRequest, observe_human_storage_binding,
        },
    },
    redaction::Redactor,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use uuid::Uuid;

mod initial_operator;
#[cfg(test)]
mod tests;

const INITIAL_REVISION: u64 = 1;
/// SQLite `unixFullPathname` caps paths at 512 bytes (including NUL) and adds
/// sidecar suffixes up to `-journal` (8 bytes), leaving at most 503 bytes for
/// the database file path itself.
pub(crate) const MAX_SQLITE_DATABASE_PATH_BYTES: usize = 503;

fn validate_sqlite_bootstrap_path(output: &Path) -> Result<()> {
    let parent_path = output.parent().context("missing bootstrap parent")?;
    let leaf = output
        .file_name()
        .and_then(|name| name.to_str())
        .context("missing bootstrap destination name")?;
    let raw_db = output.join("events.sqlite");
    let raw_len = raw_db.as_os_str().as_encoded_bytes().len();
    ensure!(
        raw_len <= MAX_SQLITE_DATABASE_PATH_BYTES,
        "sqlite_path_too_long: SQLite database path is {raw_len} bytes (maximum {MAX_SQLITE_DATABASE_PATH_BYTES} bytes including -journal/-wal sidecars); choose a shorter parent directory"
    );
    if let Ok(parent_dir) = Directory::open_existing(parent_path) {
        let canonical_db = parent_dir.path().join(leaf).join("events.sqlite");
        let canonical_len = canonical_db.as_os_str().as_encoded_bytes().len();
        ensure!(
            canonical_len <= MAX_SQLITE_DATABASE_PATH_BYTES,
            "sqlite_path_too_long: canonical SQLite database path is {canonical_len} bytes (maximum {MAX_SQLITE_DATABASE_PATH_BYTES} bytes including -journal/-wal sidecars); choose a shorter parent directory"
        );
    }
    Ok(())
}

/// An explicit local identity provisioned as the initial tenant's operator.
pub struct InitialOwnedOperator<'a> {
    pub name: &'a str,
    pub organization: &'a str,
    /// The exact, explicit set of its initial membership. It may add Export and
    /// the approvals, which no one could delegate otherwise on native formats.
    pub capabilities: BTreeSet<crate::identity::HumanCapabilityV1>,
}

impl<'a> InitialOwnedOperator<'a> {
    /// The default initial tenant administrator.
    pub fn administrator(name: &'a str, organization: &'a str) -> Self {
        Self {
            name,
            organization,
            capabilities: crate::identity::HumanCapabilityV1::DEFAULT_INITIAL_OPERATOR.into(),
        }
    }
    pub(super) fn for_compose(name: &'a str, organization: &'a str) -> Result<Self> {
        let operator = Self::administrator(name, organization);
        operator.validate()?;
        Ok(operator)
    }
}

/// Only paths are returned. The bearer remains in the private file.
pub struct InitialOwnedOperatorFiles {
    pub credential_file: PathBuf,
    pub receipt_file: PathBuf,
    /// The committed membership's exact capabilities, in wire order.
    pub capabilities: Vec<crate::identity::HumanCapabilityV1>,
}

/// The committed private paths and revision for ordinary owned gateway startup.
pub struct FreshOwnedSqliteInstallation {
    pub registry: PathBuf,
    pub manifest: PathBuf,
    pub control_revision: u64,
    pub initial_operator: Option<InitialOwnedOperatorFiles>,
}

/// This handle exists only for the invocation that created the directory.
struct FreshDirectory(Directory, Option<String>);

struct RegisteredFreshTenant<'a> {
    directory: &'a Directory,
    tenant_id: &'a str,
    database: PathBuf,
    file: PrivateFile,
    profile: FreshTenantProfile,
}

impl FreshDirectory {
    fn create(output: &Path, operator_credential: Option<String>) -> Result<Self> {
        let parent =
            Directory::open_existing(output.parent().context("missing bootstrap parent")?)?;
        let name = output
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .context("missing bootstrap destination name")?;
        Ok(Self(parent.exclusive_child(name)?, operator_credential))
    }

    fn initial_operator_secret(&self) -> Result<String> {
        self.1
            .clone()
            .map_or_else(crate::identity::generate_local_credential, Ok)
    }

    fn register_tenant<'a>(
        &'a self,
        tenant_id: &'a str,
        profile: FreshTenantProfile,
    ) -> Result<RegisteredFreshTenant<'a>> {
        let database = self.0.path().join("events.sqlite");
        let mut tenant = json!({
            "tenant_id": tenant_id,
            "data": database,
        });
        if let FreshTenantProfile::Store16(limits) = profile {
            limits.validate()?;
            tenant["source16_egress_limits"] = serde_json::to_value(limits)?;
        }
        let file = self.0.persistent_create(
            "tenants.json",
            &serde_json::to_vec(&json!({ "version": 1, "tenants": [tenant] }))?,
        )?;
        Ok(RegisteredFreshTenant {
            directory: &self.0,
            tenant_id,
            database,
            file,
            profile,
        })
    }
}

impl RegisteredFreshTenant<'_> {
    /// Synchronize the registered configuration and create its Store at the
    /// final path. Return its durable descriptor to the publication step.
    fn prepare_store(
        &self,
        installation_id: Uuid,
        redactor: Redactor,
        max_events: u64,
        capacity: AuditCapacityPolicyV1,
    ) -> Result<HumanSourceDescriptorV1> {
        self.file.persistent_sync()?;
        self.directory.sync()?;
        let descriptor = Store::create_fresh_owned_tenant_with_profile(
            &self.database,
            self.tenant_id,
            installation_id,
            redactor,
            max_events,
            capacity,
            self.profile,
        )?;
        self.file.persistent_revalidate()?;
        ensure!(
            descriptor.installation_id == installation_id
                && descriptor.tenant_id.as_deref() == Some(self.tenant_id)
                && descriptor.kind == HumanSourceKindV1::TenantStore
                && descriptor.storage_binding == observe_human_storage_binding(&self.database)?,
            "native Store differs from the bootstrap configuration"
        );
        Ok(descriptor)
    }
}

/// Initialize one SQLite Store15 tenant under an absent absolute path below a
/// private parent. The trusted CLI supplies the ordinary gateway configuration
/// resolver for the retained registry file and supplied revision, using the
/// same event cap.
pub fn initialize_fresh_owned_sqlite(
    output: &Path,
    tenant_id: &str,
    max_events: u64,
    initial_operator: Option<InitialOwnedOperator<'_>>,
    resolve_public_digest: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<FreshOwnedSqliteInstallation> {
    initialize_fresh_owned_sqlite_with_profile(
        output,
        tenant_id,
        max_events,
        FreshTenantProfile::Store15,
        initial_operator,
        resolve_public_digest,
    )
}

/// Initialize one SQLite Store15 or Store16 tenant under an absent absolute
/// path below a private parent. No runner/viewer technical credential files or
/// envelope are created.
pub fn initialize_fresh_owned_sqlite_with_profile(
    output: &Path,
    tenant_id: &str,
    max_events: u64,
    profile: FreshTenantProfile,
    initial_operator: Option<InitialOwnedOperator<'_>>,
    resolve_public_digest: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<FreshOwnedSqliteInstallation> {
    initialize_native(
        output,
        tenant_id,
        max_events,
        profile,
        initial_operator,
        None,
        resolve_public_digest,
    )
}

pub(super) struct ComposeCredentials {
    pub installation_id: Uuid,
    pub operator: String,
}

pub(super) fn initialize_native(
    output: &Path,
    tenant_id: &str,
    max_events: u64,
    profile: FreshTenantProfile,
    initial_operator: Option<InitialOwnedOperator<'_>>,
    compose: Option<ComposeCredentials>,
    resolve_public_digest: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<FreshOwnedSqliteInstallation> {
    crate::tenancy::validate_tenant_id(tenant_id)?;
    validate_absolute_path(output)?;
    validate_sqlite_bootstrap_path(output)?;
    let capacity = AuditCapacityPolicyV1::resolved(max_events);
    capacity.validate(max_events)?;
    if let Some(operator) = &initial_operator {
        operator.validate()?;
    }
    let compose_installation = compose.is_some();
    let (installation_id, operator_credential) = match compose {
        Some(material) => (material.installation_id, Some(material.operator)),
        None => (Uuid::new_v4(), None),
    };
    let fresh = FreshDirectory::create(output, operator_credential)?;
    let root = &fresh.0;
    let registered = fresh.register_tenant(tenant_id, profile)?;
    let public_config_digest = resolve_public_digest(&registered.file, INITIAL_REVISION)?;
    let closure_id = Uuid::new_v4();
    let redactor = Redactor::new(Vec::new());
    let descriptor = registered.prepare_store(
        installation_id,
        redactor.clone(),
        max_events,
        capacity.clone(),
    )?;
    ensure!(
        descriptor.required_format == profile.format(),
        "native manifest publication format differs from requested profile"
    );
    let registry = registered.file;
    let database = registered.database;
    let mut closure = HumanAuthorityClosureV1 {
        version: 1,
        installation_id,
        closure_id,
        closure_revision: INITIAL_REVISION,
        closure_digest: String::new(),
        sources: vec![descriptor],
        configuration: HumanAuthorityConfigurationV1 {
            control_config_revision: INITIAL_REVISION,
            public_config_digest,
            oidc: None,
            files: vec![HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: observe_private_file_binding(&registry)?,
            }],
        },
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        mysql_sources: Vec::new(),
    };
    closure.closure_digest = closure.compute_digest()?;

    // Keep the final manifest absent until the configuration and real Store are
    // durable at the physical paths named by the manifest.
    let stage = root.exclusive_child(&format!("closure-stage-{closure_id}"))?;
    let manifest = stage.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
    manifest.persistent_sync()?;
    manifest.persistent_revalidate()?;
    let operator_publication = if let Some(operator) = initial_operator {
        let request = HumanOwnedStartupRequest {
            manifest: manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                closure.sources.clone(),
                closure.configuration.clone(),
                vec![(
                    HumanConfigurationFileKindV1::ControlConfiguration,
                    registry.clone(),
                )],
            )?,
            sources: [(
                closure.sources[0].source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor,
                    max_events,
                    workload: WorkloadAuditPolicyV1::resolved(max_events, &capacity),
                    capacity,
                    retention: Default::default(),
                },
            )]
            .into(),
        };
        Some(fresh.prepare_initial_operator(&stage, operator, &closure, request, profile)?)
    } else {
        None
    };
    // This native-only record makes a lost host acknowledgement recoverable
    // from a fully published closure without adopting another Store origin.
    if compose_installation {
        stage
            .persistent_create(
                super::native_compose::SOURCE_RECEIPT,
                &serde_json::to_vec(&closure.sources[0])?,
            )?
            .persistent_sync()?;
        stage.sync()?;
    }
    registry.persistent_revalidate()?;
    root.sync()?;
    ensure!(
        closure.sources[0].storage_binding == observe_human_storage_binding(&database)?,
        "native Store changed before manifest publication"
    );
    if let Some(operator) = &operator_publication {
        operator.revalidate()?;
    }
    match root.publish_child_exclusive(&stage, "closure") {
        Ok(()) => {}
        Err(PublicationFailure::NotPublished) => bail!("native manifest was not published"),
        Err(PublicationFailure::DurabilityUnknown) => {
            bail!("native manifest publication durability is unknown")
        }
    }
    let published = Directory::open_existing(&root.path().join("closure"))?;
    let final_manifest =
        published.read_private_file("manifest.json", manifest.bytes().len() as u64)?;
    ensure!(
        final_manifest.bytes() == manifest.bytes(),
        "published native manifest changed"
    );
    Ok(FreshOwnedSqliteInstallation {
        registry: registry.path().to_owned(),
        manifest: final_manifest.path().to_owned(),
        control_revision: INITIAL_REVISION,
        initial_operator: operator_publication
            .map(|operator| operator.verify_publication(&published))
            .transpose()?,
    })
}
