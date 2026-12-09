//! `Hector Local Pro` (`AIFM-032` / `HCT-098`..`100`) non-interactive local confinement profile.
//!
//! Strictly opt-in: `Mode 1 Standalone` (Apache-2.0) does not depend on this module.
//! Exposes the `agentsandbox local-pro {validate,plan,run}` CLI subcommand and Rust library API.

pub mod bubblewrap;
pub mod config;
pub mod confinement;
pub mod egress;
pub mod seatbelt;

use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub use bubblewrap::{
    BubblewrapPlanV1, LinuxSeccompArch, SeccompBpfFilterV1, build_seccomp_bpf_filter,
    check_bubblewrap_availability, generate_bubblewrap_plan,
};
pub use config::{
    BubblewrapBackendOptionsV1, ContainerBackendOptionsV1, HECTOR_LOCAL_PRO_SCHEMA_VERSION,
    HectorLocalProConfigV1, HectorMtlsChannelV1, LocalInferenceConfigV1, LocalInferenceRuntimeV1,
    LocalProBackendV1, ResourceLimitsV1, ValidatedLocalProConfig, WorkerIdentityBindingV1,
    load_config_file,
};
pub use confinement::{
    BackendAvailabilityV1, ConfinementBackendPlanV1, ConfinementPlanV1, ContainerConfinementPlanV1,
    LocalProRunOutcomeV1, check_backend_availability, plan_confined_execution,
    plan_confined_execution_with_ambient_keys, run_confined_execution, validate_command,
};
pub use egress::{
    EgressVerdictV1, ExternalLlmBlockReason, FORBIDDEN_EXTERNAL_LLM_HOSTS,
    FORBIDDEN_SECRET_ENV_KEYS, ParsedHectorEndpoint, ParsedLocalInferenceEndpoint,
    TwoChannelEgressSummaryV1, ZeroSecretEnvironment, build_zero_secret_environment,
    evaluate_outbound_target, is_forbidden_external_llm_host, is_forbidden_secret_env_key,
    is_strict_loopback_host, summarize_egress, validate_extra_env_zero_secret,
    validate_hector_https_endpoint, validate_local_inference_endpoint,
};
pub use seatbelt::{SeatbeltProfileV1, check_seatbelt_availability, generate_seatbelt_profile};

/// CLI arguments for `agentsandbox local-pro`.
#[derive(Args, Debug)]
pub struct LocalProArgs {
    #[command(subcommand)]
    pub command: LocalProCommand,
}

#[derive(Subcommand, Debug)]
pub enum LocalProCommand {
    /// Validate a Hector Local Pro config fail-closed and print a secret-free JSON verdict.
    Validate {
        /// Path to the closed `HectorLocalProConfigV1` JSON configuration file.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Fail closed (non-zero exit) when the selected confinement backend is not available on this host.
        #[arg(long)]
        require_available: bool,
    },
    /// Output the exact confined execution plan (Seatbelt SBPL / bwrap argv / container args) without mutating anything.
    Plan {
        /// Path to the closed `HectorLocalProConfigV1` JSON configuration file.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Command and arguments to execute inside confinement (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Execute a command non-interactively under the configured confinement backend (fail-closed if unavailable).
    Run {
        /// Path to the closed `HectorLocalProConfigV1` JSON configuration file.
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        /// Command and arguments to execute inside confinement (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

/// Secret-free JSON verdict printed by `agentsandbox local-pro validate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationVerdictV1 {
    pub schema_version: u32,
    pub profile: String,
    pub valid: bool,
    pub allow_external: bool,
    pub non_interactive: bool,
    pub inbound_ports_opened: u16,
    pub worker_identity: WorkerIdentityBindingV1,
    pub ca_bundle_sha256: String,
    pub client_cert_sha256: String,
    pub client_key_permissions_verified: bool,
    pub egress: TwoChannelEgressSummaryV1,
    pub backend_availability: BackendAvailabilityV1,
    pub workspace_root: String,
    pub private_temp_dir: String,
}

/// Build the secret-free validation verdict from a validated config.
pub fn build_validation_verdict(validated: &ValidatedLocalProConfig) -> ValidationVerdictV1 {
    ValidationVerdictV1 {
        schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
        profile: "hector_local_pro_v1".to_owned(),
        valid: true,
        allow_external: false,
        non_interactive: true,
        inbound_ports_opened: 0,
        worker_identity: validated.config.worker_identity.clone(),
        ca_bundle_sha256: validated.ca_bundle_sha256.clone(),
        client_cert_sha256: validated.client_cert_sha256.clone(),
        client_key_permissions_verified: true,
        egress: summarize_egress(validated),
        backend_availability: check_backend_availability(validated),
        workspace_root: validated.workspace_root.to_string_lossy().into_owned(),
        private_temp_dir: validated.private_temp_dir.to_string_lossy().into_owned(),
    }
}

/// Structured secret-free JSON error envelope emitted on `agentsandbox local-pro` failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProErrorEnvelopeV1 {
    pub schema_version: u32,
    pub profile: String,
    pub valid: bool,
    pub error_code: String,
    pub message: String,
}

impl LocalProErrorEnvelopeV1 {
    pub fn new(error_code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            schema_version: HECTOR_LOCAL_PRO_SCHEMA_VERSION,
            profile: "hector_local_pro_v1".to_owned(),
            valid: false,
            error_code: error_code.into(),
            message: message.into(),
        }
    }
}

fn emit_structured_error(error_code: &str, err: &anyhow::Error) {
    let envelope = LocalProErrorEnvelopeV1::new(error_code, format!("{err:#}"));
    if let Ok(json) = serde_json::to_string_pretty(&envelope) {
        eprintln!("{json}");
    }
}

/// Execute `agentsandbox local-pro {validate,plan,run}`.
pub async fn execute(args: LocalProArgs) -> Result<()> {
    match args.command {
        LocalProCommand::Validate {
            config,
            require_available,
        } => {
            let loaded = match load_config_file(&config) {
                Ok(loaded) => loaded,
                Err(err) => {
                    emit_structured_error("config_load_failed", &err);
                    return Err(err);
                }
            };
            let validated = match loaded.validate() {
                Ok(validated) => validated,
                Err(err) => {
                    emit_structured_error("config_validation_failed", &err);
                    return Err(err);
                }
            };
            let verdict = build_validation_verdict(&validated);
            let json =
                serde_json::to_string_pretty(&verdict).context("serialize validation verdict")?;
            println!("{json}");
            if require_available && !verdict.backend_availability.available {
                let err = anyhow::anyhow!(
                    "confinement backend '{}' is unavailable on this host: {}",
                    verdict.backend_availability.backend.as_str(),
                    verdict.backend_availability.detail
                );
                emit_structured_error("backend_unavailable", &err);
                return Err(err);
            }
            Ok(())
        }
        LocalProCommand::Plan { config, command } => {
            let loaded = match load_config_file(&config) {
                Ok(loaded) => loaded,
                Err(err) => {
                    emit_structured_error("config_load_failed", &err);
                    return Err(err);
                }
            };
            let validated = match loaded.validate() {
                Ok(validated) => validated,
                Err(err) => {
                    emit_structured_error("config_validation_failed", &err);
                    return Err(err);
                }
            };
            let plan = match plan_confined_execution(&validated, &command) {
                Ok(plan) => plan,
                Err(err) => {
                    emit_structured_error("plan_failed", &err);
                    return Err(err);
                }
            };
            let json = serde_json::to_string_pretty(&plan).context("serialize confinement plan")?;
            println!("{json}");
            Ok(())
        }
        LocalProCommand::Run { config, command } => {
            let loaded = match load_config_file(&config) {
                Ok(loaded) => loaded,
                Err(err) => {
                    emit_structured_error("config_load_failed", &err);
                    return Err(err);
                }
            };
            let validated = match loaded.validate() {
                Ok(validated) => validated,
                Err(err) => {
                    emit_structured_error("config_validation_failed", &err);
                    return Err(err);
                }
            };
            let outcome = match run_confined_execution(&validated, &command).await {
                Ok(outcome) => outcome,
                Err(err) => {
                    emit_structured_error("execution_failed", &err);
                    return Err(err);
                }
            };
            let json = serde_json::to_string_pretty(&outcome)
                .context("serialize confined execution outcome")?;
            println!("{json}");
            ensure!(
                !outcome.timed_out,
                "confined execution timed out after {}s",
                validated.config.limits.timeout_seconds
            );
            ensure!(
                outcome.exit_code == Some(0),
                "confined execution exited with status {:?}",
                outcome.exit_code
            );
            Ok(())
        }
    }
}
