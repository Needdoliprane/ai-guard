use anyhow::Result;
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
}

pub(super) fn run(args: InitializeNativeArgs) -> Result<()> {
    let installation = crate::gateway_config::human_sources::initialize_native_owned_sqlite(
        &args.output_dir,
        &args.tenant_id,
    )?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "version": 1,
            "state": "initialized",
            "tenant_id": args.tenant_id,
            "tenants_file": installation.registry,
            "human_sources_manifest": installation.manifest,
            "human_credentials_envelope": installation.envelope,
            "human_control_config_revision": installation.control_revision,
        }))?,
    );
    Ok(())
}
