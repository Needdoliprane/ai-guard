use super::broker_identity::{DEFAULT_MAX_EVENTS, ExplicitOwnedSourcesArgs, technical_tokens};
use crate::gateway_config::human_sources::{load_owned_tenants, resolve_owned_sources};
use agentsandbox::{
    human_authority::startup::provision_first_native_review_binding, redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{io::Write, path::PathBuf};

#[derive(Args)]
#[command(
    long_about = "Record a first runner Review binding with the stopped native tenant owner. Supply a private JSON instruction (mode 0600 in a private directory) with version 1, operation_id, instruction_id, installation_id, authority_source_id, closure_digest, binding_id, broker_id, broker_profile_id, source_id (workspace), source_policy_digest, routing_policy_id, routing_policy_revision, routing_policy_digest and policy. The policy supplies version 1, policy_id, revision 1, active true, tenant_id, control_namespace_uuid, organization_scope, project_id, owner, owner_permissions and shares. Use named human principals and their existing Content or Content plus ApproveLaunch permissions (content, approve_launch). The installation resolves the runner identity and generation. Preserve the instruction and repeat the command to recover the same audit receipt."
)]
pub(super) struct ProvisionReviewBindingArgs {
    #[command(flatten)]
    sources: ExplicitOwnedSourcesArgs,
    /// Select the tenant whose retained native Store will record the binding.
    #[arg(long)]
    tenant_id: String,
    /// Absolute path to the installer's private first-binding instruction.
    #[arg(long)]
    instruction_file: PathBuf,
    /// Confirm that the gateway and all controls for this installation are stopped.
    #[arg(long, required = true)]
    confirm_control_stopped: bool,
}

fn provision(args: ProvisionReviewBindingArgs) -> Result<String> {
    ensure!(
        args.confirm_control_stopped,
        "confirm the stopped control for Review maintenance"
    );
    let sources = &args.sources;
    let registry = sources
        .tenants_file
        .as_deref()
        .context("select the owned tenant registry")?;
    let tenants = load_owned_tenants(registry)?;
    let resolved = resolve_owned_sources(
        sources
            .human_sources_manifest
            .as_deref()
            .context("select the owned manifest")?,
        sources
            .human_credentials_envelope
            .as_deref()
            .context("select the technical credential envelope")?,
        registry,
        sources.oidc_config.as_deref(),
        &tenants,
        sources.max_events.unwrap_or(DEFAULT_MAX_EVENTS),
        sources
            .human_control_config_revision
            .context("select the control configuration revision")?,
        sources.human_oidc_mapping_revision,
        Redactor::new(technical_tokens(&tenants)),
    )?;
    resolved.validate_for_maintenance(&tenants)?;
    let (request, _envelope) = resolved.into_startup_request()?;
    let configured = tenants
        .iter()
        .map(|tenant| {
            let technical = tenant.technical()?;
            Ok((
                tenant.tenant_id.as_str(),
                technical.runner_token.as_str(),
                technical.viewer_token.as_str(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    provision_first_native_review_binding(
        request,
        &configured,
        &args.tenant_id,
        &args.instruction_file,
    )
}

pub(super) fn run(args: ProvisionReviewBindingArgs) -> Result<()> {
    let receipt = provision(args)?;
    writeln!(std::io::stdout().lock(), "{receipt}").context(
        "Review binding receipt delivery is unconfirmed. Repeat the identical private instruction to recover its receipt",
    )
}

#[cfg(test)]
mod tests;
