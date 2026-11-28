use agentsandbox::operations::InitialOwnedOperator;
use anyhow::{Result, bail};
use clap::Args;
use serde_json::json;
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct InitializeNativeArgs {
    /// Absolute, absent destination in an existing private directory.
    #[arg(long)]
    output_dir: PathBuf,
    #[arg(long)]
    tenant_id: String,
    /// Explicit nominative operator for the initial tenant's metadata reads.
    #[arg(long, requires = "initial_operator_organization")]
    initial_operator_name: Option<String>,
    #[arg(long, requires = "initial_operator_name")]
    initial_operator_organization: Option<String>,
}

pub(super) fn run(args: InitializeNativeArgs) -> Result<()> {
    let initial_operator = match (
        args.initial_operator_name.as_deref(),
        args.initial_operator_organization.as_deref(),
    ) {
        (Some(name), Some(organization)) => Some(InitialOwnedOperator { name, organization }),
        (None, None) => None,
        _ => bail!("initial operator name and organization must be specified together"),
    };
    let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
        &args.output_dir,
        &args.tenant_id,
        initial_operator,
    )?;
    let mut report = json!({
        "version": 1,
        "state": "initialized",
        "tenant_id": args.tenant_id,
        "tenants_file": installation.registry,
        "human_sources_manifest": installation.manifest,
        "human_credentials_envelope": installation.envelope,
        "human_control_config_revision": installation.control_revision,
    });
    if let Some(operator) = installation.initial_operator {
        report["initial_operator"] = json!({
            "credential_file": operator.credential_file,
            "receipt_file": operator.receipt_file,
        });
    }
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
