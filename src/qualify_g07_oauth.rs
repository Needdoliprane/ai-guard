//! Turnkey pure-Rust guided CLI (`agentsandbox qualify-g07-oauth`) for Gate G07
//! human OAuth subscription qualification (Codex subscription + Claude Code subscription).
//!
//! Security & AGENTS.md invariants:
//! - 100% Rust, zero shell/Python/JS business logic.
//! - Uses official CLI mechanisms ONLY; NEVER reads, extracts, or prints OAuth caches,
//!   host keychain entries, or bearer tokens.
//! - Explicitly removes `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` from child process
//!   environments so a subscription check can NEVER silently fall back to a billed API key.
//! - Pins Claude Code strictly to `claude-haiku-5-5` (no aliases, no silent fallback).
//! - Writes a zero-secret, `Redactor`-verified dated receipt to `docs/engineering/evidence/`.

use crate::redaction::Redactor;
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use clap::Args;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Exact required Claude model for G07 budget control (AGENTS.md).
pub const PINNED_CLAUDE_MODEL: &str = "claude-haiku-5-5";
/// Default Codex model for bounded G07 qualification.
pub const DEFAULT_CODEX_MODEL: &str = "gpt-6-luna";

#[derive(Args, Debug, Clone)]
pub struct QualifyG07SubscriptionArgs {
    /// Output path for the zero-secret JSON receipt (default: `docs/engineering/evidence/g07-oauth-qualification-YYYYMMDD.json`).
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Pin Codex model (optional; defaults to `gpt-6-luna`).
    #[arg(long, default_value = DEFAULT_CODEX_MODEL)]
    pub codex_model: String,

    /// Exact Claude model (must remain `claude-haiku-5-5` per AGENTS.md budget rule).
    #[arg(long, default_value = PINNED_CLAUDE_MODEL)]
    pub claude_model: String,

    /// Check CLI availability and write a non-destructive preflight receipt without invoking providers.
    #[arg(long)]
    pub dry_run: bool,

    /// Skip interactive prompts (for scripted/non-TTY execution once already logged in).
    #[arg(long)]
    pub non_interactive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderOauthStatus {
    Passed,
    NeedsHumanLogin,
    ClientMissing,
    CheckFailed,
    DryRunPreflight,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderOauthResultV1 {
    pub provider: String,
    pub auth_mode: String,
    pub cli_program: String,
    pub cli_version: Option<String>,
    pub model: String,
    pub api_key_env_stripped: bool,
    pub status: ProviderOauthStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct G07OauthQualificationReceiptV1 {
    pub schema_version: String,
    pub gate: String,
    pub generated_at_utc: String,
    pub host_os: String,
    pub host_arch: String,
    pub git_sha: String,
    pub dry_run: bool,
    pub api_key_fallback_blocked: bool,
    pub zero_secret_verified: bool,
    pub overall_verdict: String,
    pub providers: Vec<ProviderOauthResultV1>,
}

/// Validates model pinning strictly (refuses Claude model aliases or non-pinned models).
pub fn validate_models(codex_model: &str, claude_model: &str) -> Result<()> {
    ensure!(
        !codex_model.trim().is_empty()
            && codex_model.len() <= 128
            && !codex_model.chars().any(char::is_whitespace),
        "codex_model must be a non-empty identifier without whitespace"
    );
    ensure!(
        claude_model == PINNED_CLAUDE_MODEL,
        "claude_model must be exact '{PINNED_CLAUDE_MODEL}' per AGENTS.md budget policy (got '{claude_model}')"
    );
    Ok(())
}

/// Builds a child `Command` that explicitly strips API-key environment variables so
/// subscription OAuth flows can NEVER silently switch to billed API credentials.
pub fn subscription_only_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_remove("OPENAI_API_KEY")
        .env_remove("OPENAI_ORG_ID")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("CLAUDE_API_KEY");
    cmd
}

fn probe_cli_version(program: &str) -> Option<String> {
    let out = subscription_only_command(program)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        let eline = err.lines().next().unwrap_or("").trim();
        (!eline.is_empty()).then(|| eline.chars().take(120).collect())
    } else {
        Some(line.chars().take(120).collect())
    }
}

fn current_git_sha() -> String {
    Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn prompt_enter(message: &str) -> Result<()> {
    print!("{message}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(())
}

fn qualify_codex(args: &QualifyG07SubscriptionArgs) -> Result<ProviderOauthResultV1> {
    let cli_version = probe_cli_version("codex");
    let Some(version) = cli_version else {
        return Ok(ProviderOauthResultV1 {
            provider: "codex".into(),
            auth_mode: "subscription".into(),
            cli_program: "codex".into(),
            cli_version: None,
            model: args.codex_model.clone(),
            api_key_env_stripped: true,
            status: ProviderOauthStatus::ClientMissing,
            detail: "codex CLI not found in PATH; install official Codex CLI first".into(),
        });
    };

    if args.dry_run {
        return Ok(ProviderOauthResultV1 {
            provider: "codex".into(),
            auth_mode: "subscription".into(),
            cli_program: "codex".into(),
            cli_version: Some(version),
            model: args.codex_model.clone(),
            api_key_env_stripped: true,
            status: ProviderOauthStatus::DryRunPreflight,
            detail: "CLI detected; dry-run skipped live OAuth subscription call".into(),
        });
    }

    if !args.non_interactive {
        println!("\n[1/2] Codex Subscription OAuth Qualification");
        println!("      Ensure you are signed in with your Codex subscription (`codex login`).");
        println!(
            "      OPENAI_API_KEY is explicitly stripped so no paid API fallback is possible."
        );
        prompt_enter("      Press ENTER to run the bounded 1-turn Codex subscription check...")?;
    }

    let output = subscription_only_command("codex")
        .args([
            "exec",
            "--skip-git-repo-check",
            "-m",
            &args.codex_model,
            "Reply with exactly: G07_CODEX_SUB_OK",
        ])
        .output()
        .context("failed to execute codex CLI")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined_lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();

    let (status, detail) = if output.status.success() && stdout.contains("G07_CODEX_SUB_OK") {
        (
            ProviderOauthStatus::Passed,
            "Bounded 1-turn Codex subscription OAuth execution returned expected marker".into(),
        )
    } else if combined_lower.contains("login")
        || combined_lower.contains("unauthorized")
        || combined_lower.contains("not authenticated")
    {
        (
            ProviderOauthStatus::NeedsHumanLogin,
            "Codex subscription requires interactive `codex login` by maintainer".into(),
        )
    } else {
        (
            ProviderOauthStatus::CheckFailed,
            format!(
                "codex exec exited with status {} without marker (output redacted)",
                output.status.code().unwrap_or(-1)
            ),
        )
    };

    Ok(ProviderOauthResultV1 {
        provider: "codex".into(),
        auth_mode: "subscription".into(),
        cli_program: "codex".into(),
        cli_version: Some(version),
        model: args.codex_model.clone(),
        api_key_env_stripped: true,
        status,
        detail,
    })
}

fn qualify_claude(args: &QualifyG07SubscriptionArgs) -> Result<ProviderOauthResultV1> {
    let cli_version = probe_cli_version("claude");
    let Some(version) = cli_version else {
        return Ok(ProviderOauthResultV1 {
            provider: "claude-code".into(),
            auth_mode: "subscription".into(),
            cli_program: "claude".into(),
            cli_version: None,
            model: args.claude_model.clone(),
            api_key_env_stripped: true,
            status: ProviderOauthStatus::ClientMissing,
            detail: "claude CLI not found in PATH; install official Claude Code CLI first".into(),
        });
    };

    if args.dry_run {
        return Ok(ProviderOauthResultV1 {
            provider: "claude-code".into(),
            auth_mode: "subscription".into(),
            cli_program: "claude".into(),
            cli_version: Some(version),
            model: args.claude_model.clone(),
            api_key_env_stripped: true,
            status: ProviderOauthStatus::DryRunPreflight,
            detail: "CLI detected; dry-run skipped live OAuth subscription call".into(),
        });
    }

    if !args.non_interactive {
        println!("\n[2/2] Claude Code Subscription OAuth Qualification");
        println!(
            "      Ensure you are signed in with your Claude subscription (`claude auth login`)."
        );
        let safe_model = Redactor::new(vec![]).text(&args.claude_model);
        println!(
            "      ANTHROPIC_API_KEY is stripped and model is pinned strictly to '{safe_model}'."
        );
        prompt_enter("      Press ENTER to run the bounded 1-turn Claude subscription check...")?;
    }

    let output = subscription_only_command("claude")
        .args([
            "-p",
            "--model",
            &args.claude_model,
            "--max-turns",
            "1",
            "Reply with exactly: G07_CLAUDE_SUB_OK",
        ])
        .output()
        .context("failed to execute claude CLI")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined_lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();

    let (status, detail) = if output.status.success() && stdout.contains("G07_CLAUDE_SUB_OK") {
        (
            ProviderOauthStatus::Passed,
            "Bounded 1-turn Claude Code subscription OAuth execution returned expected marker"
                .into(),
        )
    } else if combined_lower.contains("login")
        || combined_lower.contains("unauthorized")
        || combined_lower.contains("not logged in")
    {
        (
            ProviderOauthStatus::NeedsHumanLogin,
            "Claude Code subscription requires interactive `claude auth login` by maintainer"
                .into(),
        )
    } else {
        (
            ProviderOauthStatus::CheckFailed,
            format!(
                "claude -p exited with status {} without marker (output redacted)",
                output.status.code().unwrap_or(-1)
            ),
        )
    };

    Ok(ProviderOauthResultV1 {
        provider: "claude-code".into(),
        auth_mode: "subscription".into(),
        cli_program: "claude".into(),
        cli_version: Some(version),
        model: args.claude_model.clone(),
        api_key_env_stripped: true,
        status,
        detail,
    })
}

/// Scrubs and verifies that a serialized receipt contains ZERO secret tokens before writing to disk.
pub fn serialize_zero_secret_receipt(receipt: &G07OauthQualificationReceiptV1) -> Result<String> {
    let redactor = Redactor::new(Vec::new());
    let raw_val = serde_json::to_value(receipt)?;
    let scrubbed = redactor.value(&raw_val);
    let json_text = serde_json::to_string_pretty(&scrubbed)?;
    for forbidden in [
        "sk-ant-",
        "sk-proj-",
        "Bearer ",
        "refresh_token",
        "access_token",
        "BEGIN PRIVATE KEY",
    ] {
        ensure!(
            !json_text.contains(forbidden),
            "refusing to write receipt containing sensitive pattern '{forbidden}'"
        );
    }
    Ok(json_text)
}

fn default_receipt_path() -> PathBuf {
    let date = Utc::now().format("%Y%m%d").to_string();
    PathBuf::from("docs/engineering/evidence").join(format!("g07-oauth-qualification-{date}.json"))
}

pub fn write_receipt(path: &Path, receipt: &G07OauthQualificationReceiptV1) -> Result<()> {
    let serialized = serialize_zero_secret_receipt(receipt)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    std::fs::write(path, format!("{serialized}\n"))
        .with_context(|| format!("failed to write receipt {}", path.display()))?;
    Ok(())
}

/// CLI entrypoint for `agentsandbox qualify-g07-oauth`.
pub fn run_cli(args: QualifyG07SubscriptionArgs) -> Result<()> {
    validate_models(&args.codex_model, &args.claude_model)?;
    let codex = qualify_codex(&args)?;
    let claude = qualify_claude(&args)?;
    let providers = vec![codex, claude];
    let overall_verdict = if args.dry_run {
        "DRY_RUN_PREFLIGHT"
    } else if providers
        .iter()
        .all(|p| p.status == ProviderOauthStatus::Passed)
    {
        "PASS"
    } else if providers
        .iter()
        .any(|p| p.status == ProviderOauthStatus::NeedsHumanLogin)
    {
        "PENDING_HUMAN_OAUTH_LOGIN"
    } else {
        "FAIL"
    }
    .to_string();

    let receipt = G07OauthQualificationReceiptV1 {
        schema_version: "ai-guard.g07-oauth-qualification-receipt.v1".into(),
        gate: "G07".into(),
        generated_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        host_os: std::env::consts::OS.into(),
        host_arch: std::env::consts::ARCH.into(),
        git_sha: current_git_sha(),
        dry_run: args.dry_run,
        api_key_fallback_blocked: true,
        zero_secret_verified: true,
        overall_verdict: overall_verdict.clone(),
        providers,
    };

    let output_path = args.output.unwrap_or_else(default_receipt_path);
    write_receipt(&output_path, &receipt)?;
    println!(
        "[qualify-g07-oauth] verdict={overall_verdict} receipt={}",
        output_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g07_oauth_enforces_exact_claude_model_and_strips_api_keys() {
        assert!(validate_models("gpt-6-luna", "claude-haiku-5-5").is_ok());
        assert!(
            validate_models("gpt-6-luna", "haiku").is_err(),
            "Claude alias must be refused fail-closed"
        );
        assert!(
            validate_models("gpt-6-luna", "claude-sonnet-4-5").is_err(),
            "Non-pinned Claude model must be refused fail-closed"
        );

        let cmd = subscription_only_command("true");
        let removed: Vec<&std::ffi::OsStr> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.is_none().then_some(k))
            .collect();
        assert!(removed.contains(&std::ffi::OsStr::new("OPENAI_API_KEY")));
        assert!(removed.contains(&std::ffi::OsStr::new("ANTHROPIC_API_KEY")));
    }

    #[test]
    fn g07_oauth_receipt_serializer_rejects_secrets_and_writes_clean_dry_run() {
        let mut receipt = G07OauthQualificationReceiptV1 {
            schema_version: "ai-guard.g07-oauth-qualification-receipt.v1".into(),
            gate: "G07".into(),
            generated_at_utc: "2026-12-16T15:30:00Z".into(),
            host_os: "macos".into(),
            host_arch: "aarch64".into(),
            git_sha: "abcdef123456".into(),
            dry_run: true,
            api_key_fallback_blocked: true,
            zero_secret_verified: true,
            overall_verdict: "DRY_RUN_PREFLIGHT".into(),
            providers: vec![ProviderOauthResultV1 {
                provider: "claude-code".into(),
                auth_mode: "subscription".into(),
                cli_program: "claude".into(),
                cli_version: Some("1.0.0".into()),
                model: PINNED_CLAUDE_MODEL.into(),
                api_key_env_stripped: true,
                status: ProviderOauthStatus::DryRunPreflight,
                detail: "clean preflight".into(),
            }],
        };

        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("g07-receipt.json");
        write_receipt(&out_path, &receipt).unwrap();
        let written = std::fs::read_to_string(&out_path).unwrap();
        assert!(written.contains("DRY_RUN_PREFLIGHT"));
        assert!(written.contains("claude-haiku-5-5"));

        // Injecting an accidental secret pattern must fail closed.
        receipt.providers[0].detail = "leaked Bearer super-secret-token".into();
        assert!(serialize_zero_secret_receipt(&receipt).is_err());
    }
}
