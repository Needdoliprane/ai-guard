// SPDX-License-Identifier: Apache-2.0
//! Headless Unleash GuardPort v1.1 runner linked directly against the pinned
//! GitHub `unleash-guard-adapter` and `unleash-action-broker` crates.
//!
//! Reads TLS/mTLS/Bearer/HMAC credentials strictly from read-only mounted files
//! (never argv/env) and exercises the real `HttpGuardAdapter` (`GuardPort`)
//! inside a hardened persistent or ephemeral container managed by `ai-guard`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Component, Path, PathBuf};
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
                let safe_target =
                    resolve_safe_workspace_target(Path::new("/workspace"), &target)?;
                fs::write(&safe_target, content.as_bytes()).map_err(|e| e.to_string())?;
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

/// Validate and prepare a target file path strictly inside `workspace_root`, rejecting
/// relative paths, lexical traversal (`..`), sibling-prefix escapes (`/workspace2/...`),
/// and symlink escapes anywhere along the directory or file path.
fn resolve_safe_workspace_target(workspace_root: &Path, target: &Path) -> Result<PathBuf, String> {
    if !target.is_absolute() {
        return Err("write_workspace_file must be an absolute path under /workspace".into());
    }
    for comp in target.components() {
        match comp {
            Component::ParentDir | Component::Prefix(_) => {
                return Err(
                    "write_workspace_file must not contain parent traversal (`..`) or path prefixes"
                        .into(),
                );
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }
    let rel = target
        .strip_prefix(workspace_root)
        .map_err(|_| "write_workspace_file must reside under /workspace".to_owned())?;
    let mut normal_parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => normal_parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("write_workspace_file contains forbidden path component".into());
            }
        }
    }
    if normal_parts.is_empty() {
        return Err("write_workspace_file must name a file inside /workspace".into());
    }

    let canonical_root = fs::canonicalize(workspace_root)
        .map_err(|e| format!("canonicalize workspace root failed: {e}"))?;
    let (file_name, dir_parts) = normal_parts
        .split_last()
        .ok_or_else(|| "write_workspace_file missing filename".to_owned())?;

    let mut current = canonical_root.clone();
    for dir_part in dir_parts {
        current.push(dir_part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("write_workspace_file refuses symlinked parent directory".into());
                }
                if !meta.file_type().is_dir() {
                    return Err("write_workspace_file parent component is not a directory".into());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .map_err(|e| format!("create workspace subdir failed: {e}"))?;
            }
            Err(err) => {
                return Err(format!("inspect workspace subdir failed: {err}"));
            }
        }
    }

    let canonical_parent = fs::canonicalize(&current)
        .map_err(|e| format!("canonicalize target parent failed: {e}"))?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err("write_workspace_file parent escaped /workspace".into());
    }

    let final_path = canonical_parent.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && (meta.file_type().is_symlink() || meta.file_type().is_dir())
    {
        return Err("write_workspace_file refuses symlink or directory target".into());
    }
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_target_allows_clean_nested_file_and_rejects_traversal_and_symlinks() {
        let base = std::env::temp_dir().join(format!("ugr-path-test-{}", Uuid::new_v4()));
        let ws = base.join("workspace");
        let outside = base.join("outside");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Valid nested file under workspace succeeds.
        let ok_target = ws.join("sub/dir/state.txt");
        let resolved = resolve_safe_workspace_target(&ws, &ok_target).unwrap();
        assert!(resolved.starts_with(fs::canonicalize(&ws).unwrap()));

        // Lexical parent traversal (`..`) rejected fail-closed.
        let trav = ws.join("..").join("outside").join("pwn.txt");
        assert!(resolve_safe_workspace_target(&ws, &trav).is_err());

        let deep_trav = ws.join("sub").join("..").join("..").join("outside").join("pwn.txt");
        assert!(resolve_safe_workspace_target(&ws, &deep_trav).is_err());

        // Relative path rejected fail-closed.
        assert!(resolve_safe_workspace_target(&ws, Path::new("relative.txt")).is_err());

        // Sibling prefix (`/workspace2/...`) rejected fail-closed.
        let sibling = base.join("workspace2").join("pwn.txt");
        assert!(resolve_safe_workspace_target(&ws, &sibling).is_err());

        // Exact workspace root rejected fail-closed.
        assert!(resolve_safe_workspace_target(&ws, &ws).is_err());

        // Symlinked directory escaping workspace rejected fail-closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("escape_link")).unwrap();
            let via_link = ws.join("escape_link").join("pwn.txt");
            assert!(resolve_safe_workspace_target(&ws, &via_link).is_err());

            let out_file = outside.join("target.txt");
            fs::write(&out_file, b"secret").unwrap();
            std::os::unix::fs::symlink(&out_file, ws.join("file_link.txt")).unwrap();
            assert!(resolve_safe_workspace_target(&ws, &ws.join("file_link.txt")).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
