// SPDX-License-Identifier: Apache-2.0
//! Headless Unleash GuardPort v1.1 runner linked directly against the pinned
//! GitHub `unleash-guard-adapter` and `unleash-action-broker` crates.
//!
//! Reads TLS/mTLS/Bearer/HMAC credentials strictly from read-only mounted files
//! (never argv/env) and exercises the real `HttpGuardAdapter` (`GuardPort`)
//! inside a hardened persistent or ephemeral container managed by `ai-guard`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use secrecy::SecretString;
use serde_json::json;
use unleash_action_broker::{
    ExecutorKind, GUARD_PORT_PROTOCOL_VERSION, GuardDecisionRef, GuardEvaluateRequest,
    GuardMappingProfile, GuardPort as _, GuardSubjectActionRequest, NegotiateCapabilitiesRequest,
};
use unleash_domain::ActionId;
use unleash_guard_adapter::{
    APPROVAL_V1_PROFILE_ID, CONTRACT_VERSION_V1_1, GuardAdapterConfig, HttpGuardAdapter,
};
use uuid::Uuid;

fn approval_v1_profile() -> GuardMappingProfile {
    GuardMappingProfile::Qualified {
        profile_id: APPROVAL_V1_PROFILE_ID.to_owned(),
        version: 1,
        supported_obligations: std::collections::BTreeSet::new(),
        supports_remote_approval: true,
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "unleash-guard-runner",
    version,
    about = "Unleash GuardPort v1.1 headless runner using unleash-guard-adapter"
)]
struct Cli {
    #[command(flatten)]
    conn: GuardConnectionArgs,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Args)]
struct GuardConnectionArgs {
    /// GuardPort HTTPS endpoint (e.g. https://gateway:8443).
    #[arg(long)]
    endpoint: String,
    /// Directory containing read-only `ca.crt`, `client.pem` (cert+key), `runner.token`, `hmac.key`.
    #[arg(long, default_value = "/run/guard-creds")]
    creds_dir: PathBuf,
    /// Require strict mTLS client certificate.
    #[arg(long, default_value_t = true)]
    require_mtls: bool,
    /// Request timeout in milliseconds.
    #[arg(long, default_value_t = 4000)]
    timeout_ms: u64,
    /// Enable opt-in `unleash.guard_mapping.approval_v1` profile.
    #[arg(long, default_value_t = true)]
    approval_v1: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Probe `GET /v1/health` and `GET /v1/capabilities` (negotiating v1.1).
    Probe,
    /// Evaluate a `GuardEvaluateRequest` JSON file via `HttpGuardAdapter::evaluate_action`.
    /// If `--write-workspace-file` is set and the decision is `Allow`, atomically writes the
    /// requested state inside `/workspace` to prove persistent container state.
    Evaluate {
        #[arg(long)]
        request_file: PathBuf,
        #[arg(long)]
        write_workspace_file: Option<PathBuf>,
        #[arg(long)]
        write_content: Option<String>,
    },
    /// Fetch and verify a signed audit reference (`GET /v1/audit/{ref}`).
    Audit {
        #[arg(long)]
        action_id: Uuid,
        #[arg(long)]
        decision_ref: String,
    },
    /// Submit a live revocation (`POST /v1/revocations`) through `HttpGuardAdapter::revoke_subject`.
    Revoke {
        #[arg(long)]
        request_file: PathBuf,
    },
    /// Attempt a direct outbound HTTPS request (used as an Egress Control negative oracle).
    EgressProbe {
        #[arg(long)]
        url: String,
    },
}

fn read_trimmed_secret(path: &Path) -> Result<SecretString, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(format!("empty secret file {}", path.display()));
    }
    Ok(SecretString::from(trimmed))
}

fn build_adapter(conn: &GuardConnectionArgs) -> Result<HttpGuardAdapter, String> {
    let ca_pem = fs::read(conn.creds_dir.join("ca.crt"))
        .map_err(|e| format!("failed to read ca.crt: {e}"))?;
    let bearer = read_trimmed_secret(&conn.creds_dir.join("runner.token"))?;
    let hmac = read_trimmed_secret(&conn.creds_dir.join("hmac.key"))?;

    let mut builder = GuardAdapterConfig::builder(&conn.endpoint)
        .require_mtls(conn.require_mtls)
        .preferred_contract_version(CONTRACT_VERSION_V1_1)
        .allow_approval_v1(conn.approval_v1)
        .mapping_profile(if conn.approval_v1 {
            approval_v1_profile()
        } else {
            GuardMappingProfile::NoneAccepted
        })
        .timeout(Duration::from_millis(conn.timeout_ms))
        .bearer_token(bearer)
        .hmac_key(hmac)
        .tls_root_certs_pem(ca_pem);

    if conn.require_mtls {
        let client_pem = fs::read(conn.creds_dir.join("client.pem"))
            .map_err(|e| format!("failed to read client.pem: {e}"))?;
        builder = builder.client_identity_pem(client_pem);
    }

    let cfg = builder
        .build()
        .map_err(|e| format!("invalid GuardAdapterConfig: {e}"))?;
    HttpGuardAdapter::new(cfg).map_err(|e| format!("HttpGuardAdapter::new failed: {e}"))
}

async fn negotiate(adapter: &HttpGuardAdapter, approval_v1: bool) -> Result<serde_json::Value, String> {
    let caps = adapter
        .negotiate_capabilities(NegotiateCapabilitiesRequest {
            supported_protocol_versions: vec![GUARD_PORT_PROTOCOL_VERSION.to_owned()],
            requested_mapping_profile: if approval_v1 {
                approval_v1_profile()
            } else {
                GuardMappingProfile::NoneAccepted
            },
            requested_executor: ExecutorKind::Unleash,
        })
        .await
        .map_err(|e| format!("negotiate_capabilities failed: {e}"))?;
    serde_json::to_value(&caps).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", json!({ "error": err }));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<serde_json::Value, String> {
    if let Command::EgressProbe { url } = cli.cmd {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|e| e.to_string())?;
        return match client.get(&url).send().await {
            Ok(resp) => Ok(json!({
                "reachable": true,
                "status": resp.status().as_u16()
            })),
            Err(err) => Ok(json!({
                "reachable": false,
                "blocked_error": err.to_string()
            })),
        };
    }

    let adapter = build_adapter(&cli.conn)?;
    let caps = negotiate(&adapter, cli.conn.approval_v1).await?;

    match cli.cmd {
        Command::Probe => {
            let health = adapter
                .check_health()
                .await
                .map_err(|e| format!("check_health failed: {e}"))?;
            Ok(json!({
                "active_eval_contract": adapter.active_eval_contract_version(),
                "health": health,
                "capabilities": caps,
            }))
        }
        Command::Evaluate {
            request_file,
            write_workspace_file,
            write_content,
        } => {
            let raw = fs::read_to_string(&request_file)
                .map_err(|e| format!("read {}: {e}", request_file.display()))?;
            let req: GuardEvaluateRequest =
                serde_json::from_str(&raw).map_err(|e| format!("parse request: {e}"))?;
            let eval_id_str = req.evaluation_id.to_string();
            let resp = adapter
                .evaluate_action(&req)
                .await
                .map_err(|e| format!("evaluate_action failed: {e}"))?;
            let audit_ref = adapter.latest_audit_ref_for_evaluation(&eval_id_str);
            let resp_val = serde_json::to_value(&resp).map_err(|e| e.to_string())?;
            let is_allow = resp_val
                .get("decision")
                .and_then(|d| d.as_str())
                .is_some_and(|d| d.eq_ignore_ascii_case("allow"));

            let mut workspace_written = false;
            if is_allow
                && let (Some(target), Some(content)) = (write_workspace_file, write_content)
            {
                if !target.starts_with("/workspace") {
                    return Err("write_workspace_file must reside under /workspace".into());
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&target, content.as_bytes()).map_err(|e| e.to_string())?;
                workspace_written = true;
            }
            Ok(json!({
                "active_eval_contract": adapter.active_eval_contract_version(),
                "response": resp_val,
                "audit_ref": audit_ref,
                "workspace_written": workspace_written,
            }))
        }
        Command::Audit {
            action_id,
            decision_ref,
        } => {
            let dref = GuardDecisionRef::new(decision_ref)
                .map_err(|e| format!("invalid decision_ref: {e}"))?;
            let audit = adapter
                .read_audit_reference(ActionId::from_uuid(action_id), Some(&dref))
                .await
                .map_err(|e| format!("read_audit_reference failed: {e}"))?;
            serde_json::to_value(&audit).map_err(|e| e.to_string())
        }
        Command::Revoke { request_file } => {
            let raw = fs::read_to_string(&request_file)
                .map_err(|e| format!("read {}: {e}", request_file.display()))?;
            let req: GuardSubjectActionRequest =
                serde_json::from_str(&raw).map_err(|e| format!("parse revocation: {e}"))?;
            let receipt = adapter
                .revoke_subject(&req)
                .await
                .map_err(|e| format!("revoke_subject failed: {e}"))?;
            serde_json::to_value(&receipt).map_err(|e| e.to_string())
        }
        Command::EgressProbe { .. } => unreachable!(),
    }
}
