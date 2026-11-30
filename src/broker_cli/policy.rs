//! Explicit operator policy requests; no broker lifecycle or network enforcement.
mod inspection;
mod storage;
#[cfg(test)]
mod tests;

use agentsandbox::{
    control::egress_policy::{EgressPolicyReceiptV1, EgressPolicyStateV1},
    control_fs::{PrivateFile, absolute_path},
    identity::HumanCapabilityV1,
    runner::AuditClient,
};
use anyhow::{Result, anyhow, ensure};
use clap::Subcommand;
use std::{io::Write, path::PathBuf};
use storage::{Loaded, Phase, Request};

#[derive(Subcommand)]
pub(super) enum PolicyCommand {
    /// Retain checked policy metadata as a new private historical report.
    Inspect {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        context: Option<String>,
        #[arg(long, required_unless_present = "session", conflicts_with = "session")]
        tenant: bool,
        #[arg(long, required_unless_present = "tenant", conflicts_with = "tenant")]
        session: Option<String>,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Prepare one immutable request in a new private directory, without network IO.
    Prepare {
        #[arg(
            long,
            required_unless_present = "inspection_dir",
            conflicts_with = "inspection_dir"
        )]
        gateway: Option<String>,
        #[arg(long, required_unless_present = "gateway", conflicts_with = "gateway")]
        inspection_dir: Option<PathBuf>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Attempt the prepared request once after authenticated nominative operator preflight.
    Apply {
        #[arg(long)]
        operation_dir: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        context: Option<String>,
    },
    /// Explicitly recover the same operation; never replace its scope or CAS.
    Resume {
        #[arg(long)]
        operation_dir: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        context: Option<String>,
    },
    /// Read local historical evidence, without contacting the control.
    Status {
        #[arg(long)]
        operation_dir: PathBuf,
    },
}

pub(super) async fn execute(command: PolicyCommand) -> Result<()> {
    match command {
        PolicyCommand::Inspect {
            gateway,
            token_file,
            context,
            tenant,
            session,
            output_dir,
        } => inspection::execute(gateway, token_file, context, tenant, session, output_dir).await,
        PolicyCommand::Prepare {
            gateway,
            inspection_dir,
            input,
            output_dir,
        } => {
            let loaded = match (gateway, inspection_dir) {
                (Some(gateway), None) => storage::prepare(&gateway, &input, &output_dir)?,
                (None, Some(report)) => {
                    storage::prepare_from_inspection(&report, &input, &output_dir)?
                }
                _ => return Err(anyhow!("egress_policy_invalid_preparation_source")),
            };
            emit(&loaded, None)
        }
        PolicyCommand::Status { operation_dir } => emit(&Loaded::open(&operation_dir)?, None),
        PolicyCommand::Apply {
            operation_dir,
            token_file,
            context,
        } => attempt(operation_dir, token_file, context, false).await,
        PolicyCommand::Resume {
            operation_dir,
            token_file,
            context,
        } => attempt(operation_dir, token_file, context, true).await,
    }
}

async fn attempt(
    path: PathBuf,
    token_path: PathBuf,
    explicit_context: Option<String>,
    resume: bool,
) -> Result<()> {
    let mut loaded = Loaded::open(&path)?;
    if resume {
        loaded.recover_pending()?;
    } else {
        ensure!(
            loaded.state.phase == Phase::Prepared && !loaded.has_pending(),
            "egress_policy_resume_required"
        );
    }
    let token_path =
        absolute_path(&token_path).map_err(|_| anyhow!("egress_policy_unsafe_token"))?;
    let token =
        PrivateFile::open(&token_path, 4096).map_err(|_| anyhow!("egress_policy_unsafe_token"))?;
    let credential = std::str::from_utf8(token.bytes())
        .map_err(|_| anyhow!("egress_policy_invalid_token"))?
        .trim();
    token
        .revalidate()
        .map_err(|_| anyhow!("egress_policy_token_changed"))?;
    loaded.revalidate()?;
    if let Some(receipt) = loaded.receipt()? {
        ensure!(resume, "egress_policy_resume_required");
        loaded.acknowledge(&receipt)?;
        token
            .revalidate()
            .map_err(|_| anyhow!("egress_policy_token_changed"))?;
        return emit(&loaded, Some(credential));
    }
    let client = AuditClient::new(&loaded.metadata.gateway, credential)
        .map_err(|_| anyhow!("egress_policy_invalid_origin_or_token"))?;
    let identity = client
        .human_identity()
        .await
        .map_err(|_| anyhow!("egress_policy_preflight_unavailable"))?;
    token
        .revalidate()
        .map_err(|_| anyhow!("egress_policy_token_changed"))?;
    loaded.revalidate()?;
    let scope = loaded.request.scope();
    let context = AuditClient::select_admin_context(
        &identity,
        Some(scope.tenant_id()),
        explicit_context.as_deref(),
        &[HumanCapabilityV1::ApproveEgress],
    )
    .map_err(|_| anyhow!("egress_policy_forbidden"))?;
    let context_id = context.id.clone();
    loaded.begin_attempt()?;
    token
        .revalidate()
        .map_err(|_| anyhow!("egress_policy_token_changed"))?;
    loaded.revalidate()?;
    let result = match &loaded.request {
        Request::Replace(request) => client.egress_replace_policy(&context_id, request).await,
        Request::Revoke(request) => client.egress_revoke_policy(&context_id, request).await,
    };
    // A refusal here may follow a remote commit: keep the durable unresolved intent.
    token
        .revalidate()
        .map_err(|_| anyhow!("egress_policy_token_changed_after_attempt"))?;
    loaded.revalidate()?;
    match result {
        Ok(receipt) => {
            loaded.acknowledge(&receipt)?;
            emit(&loaded, Some(credential))
        }
        Err(error) => {
            loaded.failed_attempt(error.code())?;
            emit(&loaded, Some(credential))?;
            Err(anyhow!(error.code()))
        }
    }
}

fn output(loaded: &Loaded) -> Result<Vec<u8>> {
    loaded.revalidate()?;
    let receipt = loaded.receipt()?.map(|receipt: EgressPolicyReceiptV1| serde_json::json!({
        "revision": receipt.revision(), "before_epoch": receipt.before_epoch(), "after_epoch": receipt.after_epoch(),
        "state": match receipt.state() { EgressPolicyStateV1::Active => "active", EgressPolicyStateV1::RevokeRequested => "revoke_requested" },
        "event_seq": receipt.event_seq(),
    }));
    let value = serde_json::json!({"version": 1, "operation_id": loaded.request.operation_id(), "action": loaded.metadata.action,
        "phase": loaded.state.phase, "attempts": loaded.state.attempts, "last_error": loaded.state.last_error,
        "receipt_present": receipt.is_some(), "pending_state": loaded.has_pending(), "receipt": receipt,
        "historical": true, "coverage": "policy_registry_only"});
    let mut bytes =
        serde_json::to_vec(&value).map_err(|_| anyhow!("egress_policy_output_unresolved"))?;
    bytes.push(b'\n');
    Ok(bytes)
}
fn emit(loaded: &Loaded, credential: Option<&str>) -> Result<()> {
    emit_to(loaded, credential, &mut std::io::stdout().lock())
}
fn emit_to(loaded: &Loaded, credential: Option<&str>, writer: &mut impl Write) -> Result<()> {
    let bytes = output(loaded)?;
    if let Some(secret) = credential.filter(|secret| !secret.is_empty()) {
        ensure!(
            !bytes
                .windows(secret.len())
                .any(|part| part == secret.as_bytes()),
            "egress_policy_output_unresolved"
        );
    }
    writer
        .write_all(&bytes)
        .map_err(|_| anyhow!("egress_policy_output_unresolved"))
}
