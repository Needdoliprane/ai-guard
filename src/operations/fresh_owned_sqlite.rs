//! Exclusive local SQLite bootstrap for one owned tenant.

use crate::{
    api::{EnvelopeExpectationsV1, TechnicalCredentialInput, TechnicalCredentialRoleV1},
    audit::{AuditCapacityPolicyV1, Store},
    control_fs::{Directory, PrivateFile, publication::PublicationFailure},
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanSourceKindV1, HumanStorageProfileV1,
        migration::operator::{observe_private_file_binding, validate_absolute_path},
        startup::observe_human_storage_binding,
    },
    redaction::Redactor,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const INITIAL_REVISION: u64 = 1;

/// The committed private paths and revision for ordinary owned gateway startup.
pub struct FreshOwnedSqliteInstallation {
    pub registry: PathBuf,
    pub manifest: PathBuf,
    pub envelope: PathBuf,
    pub control_revision: u64,
}

/// Initialize one SQLite tenant under an absent absolute path below a private
/// parent. The trusted CLI supplies the ordinary gateway configuration resolver
/// for the retained registry file and supplied revision, using the same event cap.
pub fn initialize_fresh_owned_sqlite(
    output: &Path,
    tenant_id: &str,
    max_events: u64,
    resolve_public_digest: impl FnOnce(&PrivateFile, u64) -> Result<String>,
) -> Result<FreshOwnedSqliteInstallation> {
    crate::tenancy::validate_tenant_id(tenant_id)?;
    validate_absolute_path(output)?;
    let capacity = AuditCapacityPolicyV1::resolved(max_events);
    capacity.validate(max_events)?;
    let parent = Directory::open_existing(output.parent().context("missing bootstrap parent")?)?;
    let root = parent.exclusive_child(
        output
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .context("missing bootstrap destination name")?,
    )?;

    let runner = hex::encode(crate::identity::random_bytes()?);
    let viewer = hex::encode(crate::identity::random_bytes()?);
    let runner_file = root.persistent_create("runner.token", runner.as_bytes())?;
    let viewer_file = root.persistent_create("viewer.token", viewer.as_bytes())?;
    let database = root.path().join("events.sqlite");
    let registry = root.persistent_create(
        "tenants.json",
        &serde_json::to_vec(&json!({
            "version": 1,
            "tenants": [{
                "tenant_id": tenant_id,
                "data": database,
                "runner_token_file": runner_file.path(),
                "viewer_token_file": viewer_file.path(),
            }],
        }))?,
    )?;
    let public_config_digest = resolve_public_digest(&registry, INITIAL_REVISION)?;
    let installation_id = Uuid::new_v4();
    let closure_id = Uuid::new_v4();
    let inputs = [
        (TechnicalCredentialRoleV1::Runner, runner.as_str()),
        (TechnicalCredentialRoleV1::Viewer, viewer.as_str()),
    ]
    .map(|(role, token)| TechnicalCredentialInput {
        tenant_id,
        role,
        credential_id: Uuid::new_v4(),
        generation: INITIAL_REVISION,
        token,
    });
    let expectations = EnvelopeExpectationsV1::from_configured_inputs(
        installation_id,
        closure_id,
        INITIAL_REVISION,
        public_config_digest.clone(),
        &[tenant_id.into()],
        &inputs,
    )?;
    let envelope = root.persistent_create(
        "technical-credentials.json",
        &crate::api::prepare_envelope_configuration(&expectations, &inputs)?,
    )?;
    for file in [&runner_file, &viewer_file, &registry, &envelope] {
        file.persistent_sync()?;
        file.persistent_revalidate()?;
    }
    root.sync()?;
    let descriptor = Store::create_fresh_owned_tenant(
        &database,
        tenant_id,
        installation_id,
        Redactor::new(vec![runner, viewer]),
        max_events,
        capacity,
    )?;
    ensure!(
        descriptor.installation_id == installation_id
            && descriptor.tenant_id.as_deref() == Some(tenant_id)
            && descriptor.kind == HumanSourceKindV1::TenantStore
            && descriptor.required_format == 15
            && descriptor.storage_binding == observe_human_storage_binding(&database)?,
        "native Store differs from the bootstrap configuration"
    );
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
            files: [
                (
                    HumanConfigurationFileKindV1::ControlConfiguration,
                    &registry,
                ),
                (
                    HumanConfigurationFileKindV1::TechnicalCredentials,
                    &envelope,
                ),
            ]
            .into_iter()
            .map(|(kind, file)| {
                Ok(HumanConfigurationFileV1 {
                    kind,
                    storage_binding: observe_private_file_binding(file)?,
                })
            })
            .collect::<Result<_>>()?,
        },
        supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
    };
    closure.closure_digest = closure.compute_digest()?;

    // Keep the final manifest absent until the configuration, credentials and
    // real Store are durable at the physical paths named by the manifest.
    let stage = root.exclusive_child(&format!("closure-stage-{closure_id}"))?;
    let manifest = stage.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
    manifest.persistent_sync()?;
    manifest.persistent_revalidate()?;
    for file in [&runner_file, &viewer_file, &registry, &envelope] {
        file.persistent_revalidate()?;
    }
    root.sync()?;
    ensure!(
        closure.sources[0].storage_binding == observe_human_storage_binding(&database)?,
        "native Store changed before manifest publication"
    );
    match root.publish_child_exclusive(&stage, "closure") {
        Ok(()) => {}
        Err(PublicationFailure::NotPublished) => bail!("native manifest was not published"),
        Err(PublicationFailure::DurabilityUnknown) => {
            bail!("native manifest publication durability is unknown")
        }
    }
    Ok(FreshOwnedSqliteInstallation {
        registry: registry.path().to_owned(),
        envelope: envelope.path().to_owned(),
        manifest: root.path().join("closure/manifest.json"),
        control_revision: INITIAL_REVISION,
    })
}
