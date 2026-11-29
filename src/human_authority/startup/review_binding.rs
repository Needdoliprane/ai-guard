//! Offline first Review binding. The private instruction names the installation's
//! decision. Its instruction UUID correlates that decision with the audit record.
use super::{HumanOwnedSourceOptions, HumanOwnedStartupRequest, OwnedStartupPreparation};
use crate::{
    api::TechnicalCredentialIdentityV1,
    audit::Store,
    control::review_binding::{
        ProvisionRunnerReviewBindingV1, ReviewSessionBindingPolicyV1, RunnerReviewBindingV1,
    },
    control_fs::{Directory, PrivateFile, absolute_path},
    human_authority::{
        HumanConfigurationFileKindV1, HumanSourceKindV1, OwnedHumanSources, OwnedSourceToken,
    },
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{ffi::OsStr, path::Path};
use uuid::Uuid;

const MAX_INSTRUCTION_BYTES: u64 = 56 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstBindingInstruction {
    version: u32,
    operation_id: String,
    instruction_id: String,
    installation_id: Uuid,
    authority_source_id: Uuid,
    closure_digest: String,
    binding_id: String,
    broker_id: String,
    broker_profile_id: String,
    source_id: String,
    source_policy_digest: String,
    routing_policy_id: String,
    routing_policy_revision: u64,
    routing_policy_digest: String,
    policy: ReviewSessionBindingPolicyV1,
}

impl FirstBindingInstruction {
    fn command(
        self,
        source: &OwnedSourceToken,
        runner: TechnicalCredentialIdentityV1,
    ) -> Result<ProvisionRunnerReviewBindingV1> {
        let closure = source.closure();
        let namespace = source.descriptor().durable_namespace_id.to_string();
        ensure!(
            self.version == 1
                && self.installation_id == closure.installation_id
                && self.authority_source_id == source.source_id()
                && self.closure_digest == closure.closure_digest
                && self.policy.tenant_id == runner.tenant_id
                && self.policy.control_namespace_uuid == namespace,
            "Review instruction differs from the selected installation or tenant source"
        );
        let binding = RunnerReviewBindingV1 {
            version: 1,
            binding_id: self.binding_id,
            revision: 1,
            active: true,
            credential_id: runner.credential_id.to_string(),
            credential_generation: runner.generation,
            tenant_id: runner.tenant_id,
            control_namespace_uuid: namespace,
            broker_id: self.broker_id,
            broker_profile_id: self.broker_profile_id,
            source_id: self.source_id,
            project_id: self.policy.project_id.clone(),
            source_policy_digest: self.source_policy_digest,
            routing_policy_id: self.routing_policy_id,
            routing_policy_revision: self.routing_policy_revision,
            routing_policy_digest: self.routing_policy_digest,
            session_binding_policy_id: self.policy.policy_id.clone(),
            session_binding_policy_revision: self.policy.revision,
            session_binding_policy_digest: self.policy.digest()?,
            closure_id: closure.closure_id.to_string(),
            closure_revision: closure.closure_revision,
            closure_digest: closure.closure_digest.clone(),
            control_config_public_digest: closure.configuration.public_config_digest.clone(),
        };
        let command = ProvisionRunnerReviewBindingV1 {
            version: 1,
            operation_id: self.operation_id,
            operator_delegation_id: self.instruction_id,
            expected_revision: 0,
            expected_policy_revision: 0,
            binding,
            policy: self.policy,
        };
        command.validate()?;
        Ok(command)
    }
}

fn open_instruction(path: &Path, owner: &OwnedHumanSources) -> Result<PrivateFile> {
    ensure!(
        path.is_absolute(),
        "select an absolute private Review instruction"
    );
    let path = absolute_path(path)?;
    let parent = Directory::open_existing(
        path.parent()
            .context("missing private instruction parent")?,
    )?;
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .context("invalid private instruction name")?;
    let (parent_identity, _) = parent.private_entry_same_mount_with_parent(OsStr::new(name))?;
    let mut exclusions = vec![owner.owner.manifest_identity];
    for config in &owner.owner.configuration_files {
        exclusions.push(
            config
                .parent
                .private_entry(OsStr::new(&config.binding.file_name))?
                .context("retained configuration file is absent")?,
        );
    }
    for anchor in &owner.owner.parents {
        if anchor.identity == parent_identity {
            exclusions.push(
                anchor
                    .directory
                    .private_entry(OsStr::new(crate::human_authority::OWNER_LOCK_NAME))?
                    .context("retained authority lock is absent")?,
            );
        }
    }
    for retained in owner.owner.sources.values() {
        exclusions.push(retained.identity);
        let binding = &retained.descriptor.storage_binding;
        if binding.parent_identity() == parent_identity {
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = format!("{}{suffix}", binding.file_name);
                if let Some(identity) = retained.parent.private_entry(OsStr::new(&sidecar))? {
                    exclusions.push(identity);
                }
            }
        }
    }
    let file = parent
        .persistent_read(name, MAX_INSTRUCTION_BYTES, &exclusions)?
        .context("private Review instruction is absent")?;
    ensure!(
        file.persistent_try_lock()?,
        "private Review instruction is in use"
    );
    Ok(file)
}

fn open_binding_store(
    preparation: &OwnedStartupPreparation,
    source: &OwnedSourceToken,
    check: &impl Fn() -> Result<()>,
) -> Result<Store> {
    let descriptor = source.descriptor();
    let Some(HumanOwnedSourceOptions::TenantStore {
        redactor,
        max_events,
        capacity,
        workload,
        retention,
    }) = preparation.sources.get(&source.source_id())
    else {
        anyhow::bail!("native tenant Store options are unavailable");
    };
    check()?;
    let path = descriptor.storage_binding.path();
    let tenant = descriptor
        .tenant_id
        .as_deref()
        .context("native tenant is absent")?;
    let mut opening = match preparation.preflights.get(&source.source_id()) {
        // The union preflight has just checked these contents.
        Some(preflight) => Store::open_review_startup_preflighted(
            &path,
            tenant,
            redactor.clone(),
            *max_events,
            source,
            preflight,
        )?,
        None => Store::open_review_startup_with_origin(
            &path,
            tenant,
            redactor.clone(),
            *max_events,
            source,
            true,
        )?,
    };
    opening.configure_owned_read_policies(capacity.clone(), workload.clone(), retention.clone())?;
    ensure!(
        chrono::Utc::now() >= opening.durable_wall_floor()?,
        "native tenant clock below durable floor"
    );
    let epoch = preparation.owner.try_write_epoch()?;
    let revision = opening.current_incarnation_revision(&epoch)?;
    check()?;
    opening.append_incarnation(&epoch, source, Uuid::new_v4(), revision)?;
    let store = opening.retain(&epoch, source)?;
    epoch.validate_source(source)?;
    Ok(store)
}

/// Provision the first binding under the exclusive native installation. The
/// returned JSON is the receipt of the committed SQLite event and can be
/// recovered by repeating the same private instruction after a lost response.
pub fn provision_first_native_review_binding(
    request: HumanOwnedStartupRequest,
    configured: &[(&str, &str, &str)],
    tenant_id: &str,
    instruction_path: &Path,
) -> Result<String> {
    let envelope = request
        .configuration
        .files
        .get(&HumanConfigurationFileKindV1::TechnicalCredentials)
        .context("configured technical envelope is absent")?
        .clone();
    let preparation = OwnedStartupPreparation::acquire(request, true)?;
    let closure = preparation.owner.closure();
    let descriptor = closure
        .sources
        .iter()
        .find(|entry| {
            entry.kind == HumanSourceKindV1::TenantStore
                && entry.tenant_id.as_deref() == Some(tenant_id)
        })
        .context("selected tenant is absent from the owned closure")?;
    let source = preparation.owner.source_token(descriptor.source_id)?;
    let Some(HumanOwnedSourceOptions::TenantStore { redactor, .. }) =
        preparation.sources.get(&source.source_id())
    else {
        anyhow::bail!("native tenant Store options are unavailable");
    };
    let instruction = open_instruction(instruction_path, &preparation.owner)?;
    let value = crate::json::decode_unique(instruction.bytes(), 32)
        .map_err(|_| anyhow::anyhow!("invalid private Review instruction"))?;
    ensure!(
        redactor.value(&value) == value,
        "private Review instruction contains protected material"
    );
    let selection: FirstBindingInstruction = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("invalid private Review instruction"))?;
    let runner = TechnicalCredentialIdentityV1::configured_review_runner(
        envelope.bytes(),
        closure,
        configured,
        tenant_id,
    )?;
    let command = selection.command(&source, runner.clone())?;
    let check = || -> Result<()> {
        envelope.persistent_revalidate()?;
        ensure!(
            TechnicalCredentialIdentityV1::configured_review_runner(
                envelope.bytes(),
                source.closure(),
                configured,
                tenant_id
            )? == runner,
            "configured Review runner changed"
        );
        source.revalidate_authority()?;
        instruction.persistent_revalidate()?;
        Ok(())
    };
    check()?;
    {
        let epoch = preparation.owner.try_read_epoch()?;
        if let Some(receipt) = Store::preflight_native_review_binding(&epoch, &source, &command)? {
            check()?;
            epoch.validate_source(&source)?;
            receipt.validate()?;
            return Ok(serde_json::to_string(&receipt)?);
        }
    }
    let store = open_binding_store(&preparation, &source, &check)?;
    let epoch = preparation.owner.try_write_epoch()?;
    let confirm = || -> Result<String> {
        let result = store.provision_review_binding_guarded(&epoch, &source, &command, &check)?;
        check()?;
        epoch.validate_source(&source)?;
        result.receipt.validate()?;
        Ok(serde_json::to_string(&result.receipt)?)
    };
    confirm().context("Review binding outcome is unconfirmed. Repeat the identical private instruction to recover its receipt")
}
