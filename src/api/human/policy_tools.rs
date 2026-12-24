//! Wave 2 Human API routes for adaptive capabilities, dry-run policy simulation,
//! and opt-in safe AI policy explanation & fix proposals:
//! - `GET  /api/v1/human/capabilities`
//! - `POST /api/v1/human/policy/simulate`
//! - `POST /api/v1/human/policy/explain`
//!
//! Security invariants:
//! - Nominative human authentication + active `X-Aiguard-Context` + forbidden-header `400`.
//! - Closed DTOs (`#[serde(deny_unknown_fields)]`) + duplicate-key rejection (`decode_unique`).
//! - Pre-body authorization check, 10s read timeout, 64 KiB body bound.
//! - Durable `control.identity.access` read receipt on every request; ZERO policy mutations.
//! - Zero-Secret gate (`400 secret_rejected`) before any AI call or analysis.
//! - Zero silent auto-apply (`auto_applied: false`) and mandatory server-side re-validation
//!   by the real Rust egress/SSRF validator on every candidate proposal.

use super::*;
use crate::{
    api::ai_assistant::AiProposedDestination,
    audit::human::policy_tools::{
        PolicyContextSnapshotQuery, PolicyToolStoreContextV1, StoredEgressPolicySnapshotV1,
    },
    build_identity::DeploymentMode,
    egress::{Authority, AuthorityError, EgressTransport},
    guard_v1::{
        kill_switch::{KillSwitchRecord, KillSwitchScope},
        policy::{
            GuardV1PolicyRules, NormalizedEvaluateInput, evaluate_static, is_ssrf_sensitive_host,
        },
        wire::{WireGuardDecision, check_no_sensitive_text},
    },
    model::Outcome,
    policy::Policy,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::IpAddr,
    time::Duration,
};

pub(super) const CAPABILITIES_ROUTE: &str = "/human/capabilities";
pub(super) const POLICY_SIMULATE_ROUTE: &str = "/human/policy/simulate";
pub(super) const POLICY_EXPLAIN_ROUTE: &str = "/human/policy/explain";

pub(crate) const POLICY_TOOL_BODY_MAX_BYTES: usize = 64 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_POLICY_DESTINATIONS: usize = 128;
const MAX_TTL_HOURS: u32 = 8_760;
const LONG_TTL_WARNING_HOURS: u32 = 168;
const MAX_TARGET_LEN: usize = 1_024;
const MAX_ERROR_MESSAGE_LEN: usize = 1_024;

pub(in crate::api) fn invalid_policy_tool_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the policy tool request fields, then try again.",
        "retry",
    )
}

fn secret_rejected_response() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "secret_rejected",
        "Secret or credential material was detected and refused before analysis.",
        "remove_secrets",
    )
}

fn request_timeout_response() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::REQUEST_TIMEOUT,
        "request_timeout",
        "Request body timed out.",
        "retry",
    )
}

fn payload_too_large_response() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        "Request body exceeds the 64 KiB limit.",
        "retry",
    )
}

fn protocol_for_port(port: u16) -> &'static str {
    match port {
        443 => "https",
        80 => "http",
        _ => "tcp",
    }
}

// ============================================================================
// Closed Wire DTOs — GET /api/v1/human/capabilities
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub(super) struct HumanCapabilitiesResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub deployment_mode: DeploymentMode,
    pub caller_role: &'static str,
    pub caller_capabilities: Vec<HumanCapabilityV1>,
    pub features: CapabilitiesFeaturesV1,
    pub decision_engine: DecisionEngineDescriptorV1,
    pub catalog: CapabilitiesCatalogV1,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CapabilitiesFeaturesV1 {
    pub guard_v1_enabled: bool,
    pub aifm_mode2_enabled: bool,
    pub persistent_sessions_enabled: bool,
    pub multi_tenant_enabled: bool,
    pub kubernetes_enabled: bool,
    pub ai_assistant_enabled: bool,
    pub ai_assistant_provider_label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DecisionEngineDescriptorV1 {
    pub kind: &'static str,
    pub label: &'static str,
    pub selection_source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CapabilitiesCatalogV1 {
    pub security_presets: Vec<CatalogSecurityPresetV1>,
    pub known_hosts: Vec<CatalogKnownHostV1>,
    pub worker_images: Vec<CatalogWorkerImageV1>,
    pub ai_providers: Vec<CatalogAiProviderV1>,
    pub action_kinds: Vec<CatalogActionKindV1>,
    pub tenants: Vec<CatalogTenantV1>,
    pub roles: Vec<CatalogRoleV1>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyDestinationDtoV1 {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_https_protocol")]
    pub protocol: String,
}

fn default_https_protocol() -> String {
    "https".to_owned()
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogSecurityPresetV1 {
    pub id: &'static str,
    pub label_fr: &'static str,
    pub label_en: &'static str,
    pub description_fr: &'static str,
    pub description_en: &'static str,
    pub ttl_hours: u32,
    pub destinations: Vec<PolicyDestinationDtoV1>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogKnownHostV1 {
    pub host: &'static str,
    pub port: u16,
    pub protocol: &'static str,
    pub category: &'static str,
    pub label_fr: &'static str,
    pub label_en: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogWorkerImageV1 {
    pub image: String,
    pub label: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogAiProviderV1 {
    pub id: &'static str,
    pub client: &'static str,
    pub auth_mode: &'static str,
    pub label_fr: &'static str,
    pub label_en: &'static str,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogActionKindV1 {
    pub id: &'static str,
    pub aliases: Vec<&'static str>,
    pub label_fr: &'static str,
    pub label_en: &'static str,
    pub target_kind: &'static str,
    pub example_target: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogTenantV1 {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct CatalogRoleV1 {
    pub id: &'static str,
    pub label_fr: &'static str,
    pub label_en: &'static str,
}

// ============================================================================
// Closed Wire DTOs — POST /api/v1/human/policy/simulate
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulateActionRequestV1 {
    version: u8,
    kind: String,
    action_kind: String,
    target: String,
    #[serde(default)]
    verb: Option<String>,
    #[serde(default)]
    isolation_mode: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    subject_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulateEgressPreviewRequestV1 {
    version: u8,
    kind: String,
    selector: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    ttl_hours: Option<u32>,
    #[serde(default)]
    not_before_ms: Option<u64>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    destinations: Vec<PolicyDestinationDtoV1>,
}

enum ParsedSimulateRequestV1 {
    Action(SimulateActionRequestV1),
    EgressPreview(SimulateEgressPreviewRequestV1),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ConflictSeverityV1 {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct PolicyConflictV1 {
    pub code: String,
    pub severity: ConflictSeverityV1,
    pub field: String,
    pub message_fr: String,
    pub message_en: String,
    pub suggested_fix: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct PolicySimulationCheckV1 {
    pub layer: &'static str,
    pub outcome: &'static str,
    pub code: String,
    pub message_fr: String,
    pub message_en: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct PolicySimulateResponseV1 {
    pub version: u8,
    pub kind: &'static str,
    pub dry_run: bool,
    pub valid: bool,
    pub evaluated_at: String,
    pub verdict: &'static str,
    pub reason_code: String,
    pub summary_fr: String,
    pub summary_en: String,
    pub checks: Vec<PolicySimulationCheckV1>,
    pub conflicts: Vec<PolicyConflictV1>,
    pub normalized_destinations: Vec<PolicyDestinationDtoV1>,
    pub read_receipt: HumanReadReceiptV1,
}

// ============================================================================
// Closed Wire DTOs — POST /api/v1/human/policy/explain
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyExplainRequestV1 {
    version: u8,
    #[serde(default)]
    locale: Option<String>,
    mode: String,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error_message: Option<String>,
    #[serde(default)]
    action_kind: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    destinations: Option<Vec<PolicyDestinationDtoV1>>,
    #[serde(default)]
    ttl_hours: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ExplainRootCauseV1 {
    pub code: String,
    pub message_fr: String,
    pub message_en: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ExplainProposedPatchV1 {
    pub remove_hosts: Vec<String>,
    pub add_destinations: Vec<PolicyDestinationDtoV1>,
    pub recommended_ttl_hours: Option<u32>,
    pub summary_fr: String,
    pub summary_en: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct ServerValidationReportV1 {
    pub valid: bool,
    pub errors: Vec<PolicyConflictV1>,
    pub warnings: Vec<PolicyConflictV1>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct PolicyExplainResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub source: &'static str,
    pub provider_label: Option<String>,
    pub auto_applied: bool,
    pub explanation_fr: String,
    pub explanation_en: String,
    pub root_causes: Vec<ExplainRootCauseV1>,
    pub proposed_destinations: Vec<PolicyDestinationDtoV1>,
    pub proposed_patch: ExplainProposedPatchV1,
    pub server_validation: ServerValidationReportV1,
    pub read_receipt: HumanReadReceiptV1,
}

// ============================================================================
// Shared Body Reading, Redaction, & Secret Gate Helpers
// ============================================================================

async fn read_bounded_json_value(parts: Parts, body: Body) -> ApiResult<Value> {
    let raw = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, POLICY_TOOL_BODY_MAX_BYTES),
    )
    .await
    .map_err(|_| request_timeout_response())?
    .map_err(|_| payload_too_large_response())?;

    if parts.headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
        return Err(invalid_policy_tool_request());
    }
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/json") {
        return Err(invalid_policy_tool_request());
    }
    if raw.iter().copied().find(|byte| !byte.is_ascii_whitespace()) != Some(b'{') {
        return Err(invalid_policy_tool_request());
    }
    crate::json::decode_unique(&raw, 16).map_err(|_| invalid_policy_tool_request())
}

fn check_secret_free_str(text: &str, redactor: &Redactor) -> ApiResult<()> {
    if !redactor.preserves_session_message(text) {
        return Err(secret_rejected_response());
    }
    match check_no_sensitive_text(text, redactor) {
        Ok(()) => Ok(()),
        Err(crate::guard_v1::wire::WireValidationError::SecretRejected(_)) => {
            Err(secret_rejected_response())
        }
        Err(_) => Err(invalid_policy_tool_request()),
    }
}

fn check_secret_free_opt(opt: Option<&str>, redactor: &Redactor) -> ApiResult<()> {
    if let Some(value) = opt {
        check_secret_free_str(value, redactor)?;
    }
    Ok(())
}

fn check_secret_free_destinations(
    destinations: &[PolicyDestinationDtoV1],
    redactor: &Redactor,
) -> ApiResult<()> {
    for dest in destinations {
        check_secret_free_str(&dest.host, redactor)?;
        check_secret_free_str(&dest.protocol, redactor)?;
    }
    Ok(())
}

fn validate_optional_session_id(raw: Option<&str>) -> ApiResult<Option<String>> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let parsed = crate::control::session_control::canonical_uuid(value)
                .map_err(|_| invalid_policy_tool_request())?;
            if parsed.is_nil() {
                return Err(invalid_policy_tool_request());
            }
            Ok(Some(parsed.to_string()))
        }
    }
}

async fn preflight_human_context(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
) -> ApiResult<Redactor> {
    let preflight_selected = headers.clone();
    let preflight_headers = headers.clone();
    run_human(
        state,
        proof,
        Some(&preflight_selected),
        move |state, proof| {
            let (_, tenant, _) = selected_context(&state, &proof, &preflight_headers)?;
            let redactor = match tenant.store.sqlite() {
                Ok(store) => store.redactor_union(&proof.redactor),
                Err(_) => state.redactor.union(&proof.redactor),
            };
            Ok(redactor)
        },
    )
    .await
}

fn ensure_redacted_json<T: Serialize>(redactor: &Redactor, body: &T) -> ApiResult<()> {
    let value = serde_json::to_value(body).map_err(|_| invalid_policy_tool_request())?;
    if redactor.value(&value) != value {
        return Err(store_failure(anyhow::anyhow!(
            "policy tool response requires redaction"
        )));
    }
    Ok(())
}

// ============================================================================
// Handler 1 — GET /api/v1/human/capabilities
// ============================================================================

fn build_decision_engine_descriptor(state: &GatewayState) -> DecisionEngineDescriptorV1 {
    match &state.jev {
        Some(backend) => {
            let (engine, source) = backend.describe();
            let (kind, label) = match engine {
                "jev_typesafe" => ("typesafe_jev", "TypeSafe Jev (jev-latest)"),
                "rust_rules" => ("rust_rules", "Moteur déterministe Rust (rust-rules)"),
                "local_model" => ("local_openai", "Modèle local Jev-like (OpenAI-compatible)"),
                _ => ("rust_policy_only", "Politique Rust locale"),
            };
            let selection_source = match source {
                "cli" => "cli",
                "environment" => "env",
                _ => "default",
            };
            DecisionEngineDescriptorV1 {
                kind,
                label,
                selection_source,
            }
        }
        None => DecisionEngineDescriptorV1 {
            kind: "rust_policy_only",
            label: "Politique déterministe Rust uniquement",
            selection_source: "default",
        },
    }
}

fn build_security_presets() -> Vec<CatalogSecurityPresetV1> {
    vec![
        CatalogSecurityPresetV1 {
            id: "strict",
            label_fr: "Strict",
            label_en: "Strict",
            description_fr: "Tout bloquer par défaut, aucune destination externe autorisée.",
            description_en: "Deny all by default, zero external destinations allowed.",
            ttl_hours: 1,
            destinations: Vec::new(),
        },
        CatalogSecurityPresetV1 {
            id: "balanced",
            label_fr: "Équilibré",
            label_en: "Balanced",
            description_fr: "Accès limité à GitHub et aux registres de paquets courants (24 h).",
            description_en: "Scoped access to GitHub API and standard package registries (24h).",
            ttl_hours: 24,
            destinations: vec![
                PolicyDestinationDtoV1 {
                    host: "api.github.com".into(),
                    port: 443,
                    protocol: "https".into(),
                },
                PolicyDestinationDtoV1 {
                    host: "crates.io".into(),
                    port: 443,
                    protocol: "https".into(),
                },
                PolicyDestinationDtoV1 {
                    host: "registry.npmjs.org".into(),
                    port: 443,
                    protocol: "https".into(),
                },
            ],
        },
        CatalogSecurityPresetV1 {
            id: "local_only",
            label_fr: "Local uniquement",
            label_en: "Local only",
            description_fr: "Aucune sortie Internet ; inférence et services locaux uniquement.",
            description_en: "Zero external egress; local and internal inference only.",
            ttl_hours: 24,
            destinations: Vec::new(),
        },
    ]
}

fn build_known_hosts() -> Vec<CatalogKnownHostV1> {
    vec![
        CatalogKnownHostV1 {
            host: "api.github.com",
            port: 443,
            protocol: "https",
            category: "code",
            label_fr: "API GitHub",
            label_en: "GitHub API",
        },
        CatalogKnownHostV1 {
            host: "crates.io",
            port: 443,
            protocol: "https",
            category: "packages",
            label_fr: "Registre Rust (crates.io)",
            label_en: "Rust Registry (crates.io)",
        },
        CatalogKnownHostV1 {
            host: "index.crates.io",
            port: 443,
            protocol: "https",
            category: "packages",
            label_fr: "Index sparse Rust (index.crates.io)",
            label_en: "Rust Sparse Index (index.crates.io)",
        },
        CatalogKnownHostV1 {
            host: "registry.npmjs.org",
            port: 443,
            protocol: "https",
            category: "packages",
            label_fr: "Registre npm",
            label_en: "npm Registry",
        },
        CatalogKnownHostV1 {
            host: "pypi.org",
            port: 443,
            protocol: "https",
            category: "packages",
            label_fr: "Registre Python (PyPI)",
            label_en: "Python Registry (PyPI)",
        },
        CatalogKnownHostV1 {
            host: "hub.docker.com",
            port: 443,
            protocol: "https",
            category: "containers",
            label_fr: "Docker Hub",
            label_en: "Docker Hub",
        },
        CatalogKnownHostV1 {
            host: "docs.rs",
            port: 443,
            protocol: "https",
            category: "code",
            label_fr: "Documentation Rust (docs.rs)",
            label_en: "Rust Documentation (docs.rs)",
        },
        CatalogKnownHostV1 {
            host: "api.openai.com",
            port: 443,
            protocol: "https",
            category: "ai",
            label_fr: "API OpenAI",
            label_en: "OpenAI API",
        },
        CatalogKnownHostV1 {
            host: "api.anthropic.com",
            port: 443,
            protocol: "https",
            category: "ai",
            label_fr: "API Anthropic",
            label_en: "Anthropic API",
        },
    ]
}

fn build_worker_images(configured: &[String]) -> Vec<CatalogWorkerImageV1> {
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for image in configured {
        let trimmed = image.trim();
        if !trimmed.is_empty() && trimmed.len() <= 256 && seen.insert(trimmed.to_owned()) {
            items.push(CatalogWorkerImageV1 {
                image: trimmed.to_owned(),
                label: format!("Image configurée ({trimmed})"),
                source: "configured",
            });
        }
    }
    for (image, label) in [
        (
            "agentsandbox-unleash-worker:307c3350",
            "Worker Unleash épinglé",
        ),
        ("agentsandbox-worker:local", "Worker local par défaut"),
    ] {
        if seen.insert(image.to_owned()) {
            items.push(CatalogWorkerImageV1 {
                image: image.to_owned(),
                label: label.to_owned(),
                source: "default",
            });
        }
    }
    items
}

fn build_ai_providers(state: &GatewayState) -> Vec<CatalogAiProviderV1> {
    let mut local_models = Vec::new();
    if let Some(assistant) = &state.ai_assistant {
        local_models.push(assistant.model().to_owned());
    }
    if let Some(model) = state
        .jev
        .as_ref()
        .and_then(|backend| backend.local_model_name())
        && !local_models.iter().any(|existing| existing == model)
    {
        local_models.push(model.to_owned());
    }
    if local_models.is_empty() {
        local_models.push("qwen2.5-coder:3b".into());
    }
    vec![
        CatalogAiProviderV1 {
            id: "claude_code_subscription",
            client: "claude_code",
            auth_mode: "subscription",
            label_fr: "Claude Code (abonnement)",
            label_en: "Claude Code (subscription)",
            models: vec!["claude-haiku-5-5".into(), "claude-sonnet-4-5".into()],
        },
        CatalogAiProviderV1 {
            id: "claude_code_api",
            client: "claude_code",
            auth_mode: "api_key",
            label_fr: "Claude Code (clé API)",
            label_en: "Claude Code (API key)",
            models: vec!["claude-haiku-5-5".into(), "claude-sonnet-4-5".into()],
        },
        CatalogAiProviderV1 {
            id: "codex_subscription",
            client: "codex",
            auth_mode: "subscription",
            label_fr: "Codex CLI (abonnement)",
            label_en: "Codex CLI (subscription)",
            models: vec!["gpt-5-codex".into(), "o4-mini".into()],
        },
        CatalogAiProviderV1 {
            id: "codex_api",
            client: "codex",
            auth_mode: "api_key",
            label_fr: "Codex CLI (clé API)",
            label_en: "Codex CLI (API key)",
            models: vec!["gpt-5-codex".into(), "o4-mini".into()],
        },
        CatalogAiProviderV1 {
            id: "local_openai",
            client: "internal_inference",
            auth_mode: "local",
            label_fr: "Inférence interne / locale (OpenAI-compatible)",
            label_en: "Internal / local inference (OpenAI-compatible)",
            models: local_models,
        },
    ]
}

fn build_action_kinds() -> Vec<CatalogActionKindV1> {
    vec![
        CatalogActionKindV1 {
            id: "local_read",
            aliases: vec!["file_read"],
            label_fr: "Lecture de fichier",
            label_en: "File read",
            target_kind: "path",
            example_target: "/workspace/README.md",
        },
        CatalogActionKindV1 {
            id: "local_write",
            aliases: vec!["file_write"],
            label_fr: "Écriture de fichier",
            label_en: "File write",
            target_kind: "path",
            example_target: "/workspace/src/main.rs",
        },
        CatalogActionKindV1 {
            id: "process_exec",
            aliases: vec!["shell_exec"],
            label_fr: "Exécution de commande",
            label_en: "Shell / process execution",
            target_kind: "command",
            example_target: "cargo test",
        },
        CatalogActionKindV1 {
            id: "network_connect",
            aliases: vec!["network_egress"],
            label_fr: "Connexion réseau sortante",
            label_en: "Outbound network connection",
            target_kind: "host_port",
            example_target: "api.github.com:443",
        },
        CatalogActionKindV1 {
            id: "git_local_write",
            aliases: vec![],
            label_fr: "Écriture Git locale",
            label_en: "Local Git write",
            target_kind: "git_ref",
            example_target: "/workspace:refs/heads/feature",
        },
        CatalogActionKindV1 {
            id: "git_remote",
            aliases: vec!["git_push"],
            label_fr: "Action Git distante (push / fetch)",
            label_en: "Remote Git action (push / fetch)",
            target_kind: "git_ref",
            example_target: "/workspace:refs/heads/main",
        },
        CatalogActionKindV1 {
            id: "terminal_input",
            aliases: vec![],
            label_fr: "Saisie dans le terminal",
            label_en: "Terminal input",
            target_kind: "terminal",
            example_target: "terminal:session-demo",
        },
        CatalogActionKindV1 {
            id: "connector_read",
            aliases: vec![],
            label_fr: "Lecture via connecteur",
            label_en: "Connector read",
            target_kind: "connector",
            example_target: "connector:github:issues",
        },
        CatalogActionKindV1 {
            id: "connector_write",
            aliases: vec![],
            label_fr: "Écriture via connecteur",
            label_en: "Connector write",
            target_kind: "connector",
            example_target: "connector:github:pr",
        },
        CatalogActionKindV1 {
            id: "browser_action",
            aliases: vec![],
            label_fr: "Navigation web",
            label_en: "Browser action",
            target_kind: "host_port",
            example_target: "docs.rs:443",
        },
        CatalogActionKindV1 {
            id: "model_dispatch",
            aliases: vec![],
            label_fr: "Appel d'un modèle IA",
            label_en: "AI model dispatch",
            target_kind: "model",
            example_target: "model:local-server:qwen2.5:local_only",
        },
        CatalogActionKindV1 {
            id: "secret_access",
            aliases: vec![],
            label_fr: "Accès à un fichier sensible / secret",
            label_en: "Sensitive file / secret access",
            target_kind: "path",
            example_target: "/workspace/.env",
        },
    ]
}

pub(super) async fn capabilities(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanCapabilitiesResponseV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let (is_admin, caller_capabilities, tenant_id, tenant_label, read_receipt, redactor) =
            match tenant.store.sqlite_api() {
                Ok(store) => {
                    let snapshot =
                        owned.human_capabilities_snapshot(index, store, &scope, &proof.redactor)?;
                    (
                        snapshot.is_admin,
                        snapshot.capabilities,
                        snapshot.tenant_id,
                        snapshot.tenant_label,
                        snapshot.read_receipt,
                        store.redactor_union(&proof.redactor),
                    )
                }
                Err(err) => {
                    #[cfg(feature = "mysql-storage")]
                    {
                        let _ = err;
                        let frame = crate::audit::HumanSummaryFrameV1::new(
                            &context.id,
                            &context.authorization_version,
                        )
                        .map_err(store_failure)?;
                        let summary = owned.summary_tenant(
                            index,
                            &tenant.store,
                            &scope,
                            &frame,
                            crate::identity::SummaryWindowV1::Day,
                            &tenant.worker_quota,
                            &proof.redactor,
                        )?;
                        let is_admin = scope.mode() == ContextModeV1::Administration;
                        let caps = HumanCapabilityV1::ALL
                            .iter()
                            .copied()
                            .filter(|c| scope.has_capability(*c))
                            .collect();
                        (
                            is_admin,
                            caps,
                            tenant.tenant_id.clone(),
                            crate::identity::format_tenant_display_name(&tenant.tenant_id),
                            summary.read_receipt,
                            proof.redactor.clone(),
                        )
                    }
                    #[cfg(not(feature = "mysql-storage"))]
                    {
                        return Err(err);
                    }
                }
            };

        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        current.ensure_valid().map_err(state_failure)?;

        let caller_role = if is_admin { "admin" } else { "user" };
        let mut roles = vec![CatalogRoleV1 {
            id: "user",
            label_fr: "Utilisateur",
            label_en: "Standard user",
        }];
        if is_admin {
            roles.push(CatalogRoleV1 {
                id: "admin",
                label_fr: "Administrateur",
                label_en: "Administrator",
            });
        }
        let body = HumanCapabilitiesResponseV1 {
            version: 1,
            evaluated_at: Utc::now().to_rfc3339(),
            deployment_mode: state.effective_deployment_mode(),
            caller_role,
            caller_capabilities,
            features: CapabilitiesFeaturesV1 {
                guard_v1_enabled: state.guard_v1.explicit_enabled(),
                aifm_mode2_enabled: state.aifm.is_some(),
                persistent_sessions_enabled: state.persistent_sessions.is_some(),
                multi_tenant_enabled: state.tenants.len() > 1,
                kubernetes_enabled: state.kubernetes_enabled(),
                ai_assistant_enabled: state.ai_assistant.is_some(),
                ai_assistant_provider_label: state
                    .ai_assistant
                    .as_ref()
                    .map(|client| client.provider_label()),
            },
            decision_engine: build_decision_engine_descriptor(&state),
            catalog: CapabilitiesCatalogV1 {
                security_presets: build_security_presets(),
                known_hosts: build_known_hosts(),
                worker_images: build_worker_images(&state.configured_worker_images),
                ai_providers: build_ai_providers(&state),
                action_kinds: build_action_kinds(),
                // Strictly scoped to the caller's verified active tenant only!
                tenants: vec![CatalogTenantV1 {
                    id: tenant_id,
                    label: tenant_label,
                }],
                roles,
            },
            read_receipt,
        };
        ensure_redacted_json(&redactor, &body)?;
        Ok(Json(body))
    })
    .await
}

// ============================================================================
// Core Shared Egress Policy Validator (Real Rust Authority + SSRF 2000::/3)
// ============================================================================

struct EgressPreviewValidationOutput {
    valid: bool,
    checks: Vec<PolicySimulationCheckV1>,
    conflicts: Vec<PolicyConflictV1>,
    normalized_destinations: Vec<PolicyDestinationDtoV1>,
}

fn extract_host_and_port_candidate(raw: &str, default_port: u16) -> (String, u16, bool) {
    let trimmed = raw.trim();
    if let Some(scheme_pos) = trimmed.find("://") {
        let after = &trimmed[scheme_pos + 3..];
        let authority = after.split(['/', '?', '#']).next().unwrap_or(after);
        let (host, port) = split_host_port_loose(authority, default_port);
        return (host, port, true);
    }
    let (host, port) = split_host_port_loose(trimmed, default_port);
    (host, port, false)
}

fn split_host_port_loose(raw: &str, default_port: u16) -> (String, u16) {
    if let Some(bracketed) = raw.strip_prefix('[')
        && let Some((inside, rest)) = bracketed.split_once(']')
    {
        if let Some(port_str) = rest.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (inside.to_owned(), port);
        }
        return (inside.to_owned(), default_port);
    }
    if raw.parse::<IpAddr>().is_ok() {
        return (raw.to_owned(), default_port);
    }
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_owned(), port);
    }
    (raw.to_owned(), default_port)
}

struct EgressPreviewInput<'a> {
    selector: &'a str,
    destinations: &'a [PolicyDestinationDtoV1],
    ttl_hours: Option<u32>,
    not_before_ms: Option<u64>,
    expires_at_ms: Option<u64>,
    now_ms: u64,
    tenant_policy: Option<&'a StoredEgressPolicySnapshotV1>,
    active_session_destinations: &'a [(
        String,
        Vec<crate::audit::human::policy_tools::StoredEgressDestinationV1>,
    )],
}

fn validate_egress_preview(input: EgressPreviewInput<'_>) -> EgressPreviewValidationOutput {
    let EgressPreviewInput {
        selector,
        destinations,
        ttl_hours,
        not_before_ms,
        expires_at_ms,
        now_ms,
        tenant_policy,
        active_session_destinations,
    } = input;
    let mut checks = Vec::new();
    let mut conflicts = Vec::new();
    let mut normalized = Vec::new();
    let mut seen: BTreeSet<(String, u16)> = BTreeSet::new();

    // 1. Validate validity window / TTL
    let eff_not_before = not_before_ms.unwrap_or(now_ms);
    let eff_expires = match (expires_at_ms, ttl_hours) {
        (Some(exp), _) => exp,
        (None, Some(hours)) => {
            if hours == 0 || hours > MAX_TTL_HOURS {
                conflicts.push(PolicyConflictV1 {
                    code: "INVALID_TTL".into(),
                    severity: ConflictSeverityV1::Error,
                    field: "ttl_hours".into(),
                    message_fr: format!(
                        "La durée de validité doit être comprise entre 1 et {MAX_TTL_HOURS} heures."
                    ),
                    message_en: format!(
                        "Validity duration must be between 1 and {MAX_TTL_HOURS} hours."
                    ),
                    suggested_fix: "Utiliser une durée bornée, par exemple 24 heures.".into(),
                });
                eff_not_before
            } else {
                eff_not_before.saturating_add(u64::from(hours).saturating_mul(3_600_000))
            }
        }
        (None, None) => eff_not_before.saturating_add(24u64 * 3_600_000),
    };

    if eff_not_before >= eff_expires || eff_expires <= now_ms {
        if !conflicts.iter().any(|c| c.code == "INVALID_TTL") {
            conflicts.push(PolicyConflictV1 {
                code: "INVALID_TTL".into(),
                severity: ConflictSeverityV1::Error,
                field: "ttl_hours".into(),
                message_fr: "La fenêtre de validité est vide ou déjà expirée.".into(),
                message_en: "The validity window is empty or already expired.".into(),
                suggested_fix: "Définir une date d'expiration future (ex. +24 heures).".into(),
            });
        }
    } else {
        let span_hours = eff_expires.saturating_sub(eff_not_before) / 3_600_000;
        if span_hours > u64::from(LONG_TTL_WARNING_HOURS) {
            conflicts.push(PolicyConflictV1 {
                code: "LONG_TTL_WARNING".into(),
                severity: ConflictSeverityV1::Warning,
                field: "ttl_hours".into(),
                message_fr: format!(
                    "Durée d'autorisation longue ({span_hours} h) ; une durée bornée à 24–168 h est recommandée."
                ),
                message_en: format!(
                    "Long authorization duration ({span_hours}h); a bounded window of 24–168h is recommended."
                ),
                suggested_fix: "Réduire la durée de validité à 24 heures.".into(),
            });
        }
    }

    // 2. Destination count ceiling
    if destinations.len() > MAX_POLICY_DESTINATIONS {
        conflicts.push(PolicyConflictV1 {
            code: "TOO_MANY_DESTINATIONS".into(),
            severity: ConflictSeverityV1::Error,
            field: "destinations".into(),
            message_fr: format!(
                "La limite maximale est de {MAX_POLICY_DESTINATIONS} destinations par politique."
            ),
            message_en: format!(
                "Maximum allowed limit is {MAX_POLICY_DESTINATIONS} destinations per policy."
            ),
            suggested_fix: format!(
                "Réduire la liste à {MAX_POLICY_DESTINATIONS} destinations maximum."
            ),
        });
    }

    // 3. Validate each destination against SSRF 2000::/3 + exact Authority rules
    let mut ssrf_blocked = false;
    for (idx, dest) in destinations
        .iter()
        .take(MAX_POLICY_DESTINATIONS)
        .enumerate()
    {
        let host_field = format!("destinations[{idx}].host");
        let port_field = format!("destinations[{idx}].port");
        let raw_host = dest.host.trim();

        if dest.port == 0 {
            conflicts.push(PolicyConflictV1 {
                code: "INVALID_PORT".into(),
                severity: ConflictSeverityV1::Error,
                field: port_field,
                message_fr: "Le port doit être compris entre 1 et 65535.".into(),
                message_en: "Port must be between 1 and 65535.".into(),
                suggested_fix: "Utiliser le port 443 pour HTTPS.".into(),
            });
        }

        let proto_lower = dest.protocol.trim().to_ascii_lowercase();
        if !matches!(
            proto_lower.as_str(),
            "https" | "http" | "tcp" | "connect_tcp_opaque"
        ) {
            conflicts.push(PolicyConflictV1 {
                code: "INVALID_PROTOCOL".into(),
                severity: ConflictSeverityV1::Error,
                field: format!("destinations[{idx}].protocol"),
                message_fr: "Protocole non pris en charge (attendu : https, http ou tcp).".into(),
                message_en: "Unsupported protocol (expected: https, http, or tcp).".into(),
                suggested_fix: "Utiliser \"https\".".into(),
            });
        } else if proto_lower == "http" || dest.port == 80 {
            conflicts.push(PolicyConflictV1 {
                code: "PLAINTEXT_HTTP_WARNING".into(),
                severity: ConflictSeverityV1::Warning,
                field: format!("destinations[{idx}].port"),
                message_fr:
                    "Trafic HTTP en clair détecté ; HTTPS (port 443) est fortement recommandé."
                        .into(),
                message_en: "Plaintext HTTP detected; HTTPS (port 443) is strongly recommended."
                    .into(),
                suggested_fix: "Basculer vers le port 443 en HTTPS si la destination le supporte."
                    .into(),
            });
        }

        if raw_host.is_empty() {
            conflicts.push(PolicyConflictV1 {
                code: "INVALID_HOST".into(),
                severity: ConflictSeverityV1::Error,
                field: host_field,
                message_fr: "Le nom de domaine ne peut pas être vide.".into(),
                message_en: "Destination hostname cannot be empty.".into(),
                suggested_fix: "Sélectionner un nom de domaine exact (ex. api.github.com).".into(),
            });
            continue;
        }

        if raw_host.contains("://") || raw_host.contains('/') || raw_host.contains('?') {
            let (extracted, _, _) = extract_host_and_port_candidate(raw_host, dest.port.max(443));
            let suggestion = if Authority::new(&extracted, 443, EgressTransport::ConnectTcpOpaque)
                .is_ok()
                && !is_ssrf_sensitive_host(&extracted)
            {
                format!("Remplacer par le nom de domaine exact : {extracted}")
            } else {
                "Saisir uniquement un nom de domaine public exact, sans schéma ni chemin (ex. api.github.com).".into()
            };
            conflicts.push(PolicyConflictV1 {
                code: "INVALID_HOST".into(),
                severity: ConflictSeverityV1::Error,
                field: host_field,
                message_fr: "Saisir un nom de domaine exact sans « https:// » ni chemin URL."
                    .into(),
                message_en: "Provide an exact DNS hostname without scheme or URL path.".into(),
                suggested_fix: suggestion,
            });
            continue;
        }

        if raw_host.contains('*') {
            conflicts.push(PolicyConflictV1 {
                code: "WILDCARD_FORBIDDEN".into(),
                severity: ConflictSeverityV1::Error,
                field: host_field,
                message_fr:
                    "Les jokers (« * ») sont interdits ; chaque domaine autorisé doit être exact."
                        .into(),
                message_en: "Wildcards ('*') are forbidden; every allowed domain must be exact."
                    .into(),
                suggested_fix: format!(
                    "Indiquer un sous-domaine exact (ex. {}).",
                    raw_host.trim_start_matches("*.")
                ),
            });
            continue;
        }

        let bare = raw_host.trim_matches(['[', ']']);
        if is_ssrf_sensitive_host(bare) {
            ssrf_blocked = true;
            conflicts.push(PolicyConflictV1 {
                code: "SSRF_FORBIDDEN_HOST".into(),
                severity: ConflictSeverityV1::Error,
                field: host_field,
                message_fr: format!(
                    "Destination bloquée par la protection anti-SSRF ({bare} : adresse locale, privée, métadonnées cloud ou plage IPv6 non globale)."
                ),
                message_en: format!(
                    "Destination blocked by anti-SSRF guard ({bare}: loopback, private, cloud metadata, or non-global IPv6 space)."
                ),
                suggested_fix: "Retirer cette destination interne et utiliser uniquement des noms de domaine publics autorisés.".into(),
            });
            continue;
        }

        if bare.parse::<IpAddr>().is_ok() {
            conflicts.push(PolicyConflictV1 {
                code: "IP_LITERAL_FORBIDDEN".into(),
                severity: ConflictSeverityV1::Error,
                field: host_field,
                message_fr: "Les adresses IP directes sont interdites ; utiliser un nom de domaine DNS exact."
                    .into(),
                message_en: "Direct IP literals are forbidden; specify an exact DNS hostname."
                    .into(),
                suggested_fix: "Remplacer l'adresse IP par son nom de domaine exact.".into(),
            });
            continue;
        }

        let effective_port = if dest.port == 0 { 443 } else { dest.port };
        match Authority::new(raw_host, effective_port, EgressTransport::ConnectTcpOpaque) {
            Ok(authority) => {
                if dest.port != 0 {
                    let key = (authority.name().to_owned(), authority.port());
                    if !seen.insert(key) {
                        conflicts.push(PolicyConflictV1 {
                            code: "DUPLICATE_DESTINATION".into(),
                            severity: ConflictSeverityV1::Error,
                            field: host_field,
                            message_fr: format!(
                                "Destination en double : {}:{}.",
                                authority.name(),
                                authority.port()
                            ),
                            message_en: format!(
                                "Duplicate destination: {}:{}.",
                                authority.name(),
                                authority.port()
                            ),
                            suggested_fix: "Supprimer l'entrée en double.".into(),
                        });
                    } else {
                        normalized.push(PolicyDestinationDtoV1 {
                            host: authority.name().to_owned(),
                            port: authority.port(),
                            protocol: protocol_for_port(authority.port()).to_owned(),
                        });
                    }
                }
            }
            Err(AuthorityError::TooLong) => {
                conflicts.push(PolicyConflictV1 {
                    code: "INVALID_HOST".into(),
                    severity: ConflictSeverityV1::Error,
                    field: host_field,
                    message_fr:
                        "Le nom de domaine dépasse la longueur maximale autorisée (253 caractères)."
                            .into(),
                    message_en: "Hostname exceeds the maximum allowed length (253 characters)."
                        .into(),
                    suggested_fix: "Vérifier et raccourcir le nom de domaine.".into(),
                });
            }
            Err(AuthorityError::InvalidPort) => {
                conflicts.push(PolicyConflictV1 {
                    code: "INVALID_PORT".into(),
                    severity: ConflictSeverityV1::Error,
                    field: format!("destinations[{idx}].port"),
                    message_fr: "Numéro de port invalide.".into(),
                    message_en: "Invalid port number.".into(),
                    suggested_fix: "Utiliser un port valide (ex. 443).".into(),
                });
            }
            Err(AuthorityError::InvalidHost | AuthorityError::InvalidAuthority) => {
                conflicts.push(PolicyConflictV1 {
                    code: "INVALID_HOST".into(),
                    severity: ConflictSeverityV1::Error,
                    field: host_field,
                    message_fr: "Nom de domaine DNS invalide (un nom complet avec au moins deux étiquettes ASCII est requis)."
                        .into(),
                    message_en: "Invalid DNS hostname (an exact ASCII FQDN with at least two labels is required)."
                        .into(),
                    suggested_fix: "Utiliser un nom de domaine valide (ex. api.github.com).".into(),
                });
            }
        }
    }

    checks.push(PolicySimulationCheckV1 {
        layer: "ssrf",
        outcome: if ssrf_blocked { "deny" } else { "pass" },
        code: if ssrf_blocked {
            "SSRF_FORBIDDEN_HOST".into()
        } else {
            "SSRF_CLEAN".into()
        },
        message_fr: if ssrf_blocked {
            "Une ou plusieurs destinations ciblent un réseau interne, local ou des métadonnées cloud."
                .into()
        } else {
            "Aucune adresse SSRF, privée ou non globale détectée.".into()
        },
        message_en: if ssrf_blocked {
            "One or more destinations target loopback, private, or cloud metadata networks.".into()
        } else {
            "No SSRF, private, or non-global destination detected.".into()
        },
    });

    // 4. Cross-check selector against active tenant ceiling / active sessions
    if selector == "session" {
        match tenant_policy {
            Some(ceiling) if ceiling.is_active_at(now_ms) => {
                let mut exceeded = 0usize;
                for (idx, dest) in normalized.iter().enumerate() {
                    if !ceiling.allows(&dest.host, dest.port) {
                        exceeded += 1;
                        conflicts.push(PolicyConflictV1 {
                            code: "EXCEEDS_TENANT_CEILING".into(),
                            severity: ConflictSeverityV1::Error,
                            field: format!("destinations[{idx}]"),
                            message_fr: format!(
                                "La destination {}:{} n'est pas autorisée par le plafond d'organisation actif.",
                                dest.host, dest.port
                            ),
                            message_en: format!(
                                "Destination {}:{} is not permitted by the active organization ceiling.",
                                dest.host, dest.port
                            ),
                            suggested_fix: format!(
                                "Retirer {}:{} ou l'ajouter d'abord à la politique d'organisation.",
                                dest.host, dest.port
                            ),
                        });
                    }
                }
                if eff_expires > ceiling.expires_at_ms {
                    conflicts.push(PolicyConflictV1 {
                        code: "EXPIRES_AFTER_TENANT_CEILING".into(),
                        severity: ConflictSeverityV1::Warning,
                        field: "ttl_hours".into(),
                        message_fr: "Cette politique de session expire après le plafond d'organisation ; l'accès s'arrêtera automatiquement à l'échéance du plafond.".into(),
                        message_en: "This session policy expires after the organization ceiling; access will stop automatically when the ceiling expires.".into(),
                        suggested_fix: "Aligner la durée de la session sur celle du plafond d'organisation.".into(),
                    });
                }
                checks.push(PolicySimulationCheckV1 {
                    layer: "egress_tenant",
                    outcome: if exceeded == 0 { "pass" } else { "deny" },
                    code: if exceeded == 0 {
                        "WITHIN_TENANT_CEILING".into()
                    } else {
                        "EXCEEDS_TENANT_CEILING".into()
                    },
                    message_fr: if exceeded == 0 {
                        "Toutes les destinations respectent le plafond d'organisation actif.".into()
                    } else {
                        format!(
                            "{exceeded} destination(s) dépassent le plafond d'organisation actif."
                        )
                    },
                    message_en: if exceeded == 0 {
                        "All destinations are within the active organization ceiling.".into()
                    } else {
                        format!("{exceeded} destination(s) exceed the active organization ceiling.")
                    },
                });
            }
            _ => {
                conflicts.push(PolicyConflictV1 {
                    code: "TENANT_CEILING_INACTIVE".into(),
                    severity: ConflictSeverityV1::Error,
                    field: "selector".into(),
                    message_fr: "Aucune politique d'organisation active : une politique de session ne peut pas autoriser de destinations sans plafond actif.".into(),
                    message_en: "No active organization ceiling: a session policy cannot allow destinations without an active ceiling.".into(),
                    suggested_fix: "Activer d'abord une politique d'organisation avant d'ajouter des règles de session.".into(),
                });
                checks.push(PolicySimulationCheckV1 {
                    layer: "egress_tenant",
                    outcome: "deny",
                    code: "TENANT_CEILING_INACTIVE".into(),
                    message_fr: "Plafond d'organisation absent, expiré ou révoqué.".into(),
                    message_en: "Organization ceiling is missing, expired, or revoked.".into(),
                });
            }
        }
    } else {
        // Tenant selector: check if tightening removes hosts currently used by active sessions
        let new_set: HashSet<(String, u16)> = normalized
            .iter()
            .map(|d| (d.host.clone(), d.port))
            .collect();
        let mut shadowed_count = 0usize;
        for (_, session_dests) in active_session_destinations {
            for sd in session_dests {
                if !new_set.contains(&(sd.host.to_ascii_lowercase(), sd.port)) {
                    shadowed_count += 1;
                }
            }
        }
        if shadowed_count > 0 {
            conflicts.push(PolicyConflictV1 {
                code: "SHADOWS_ACTIVE_SESSION".into(),
                severity: ConflictSeverityV1::Warning,
                field: "destinations".into(),
                message_fr: format!(
                    "Ce nouveau plafond bloque {shadowed_count} accès réseau actuellement déclarés dans des sessions actives."
                ),
                message_en: format!(
                    "This tighter ceiling will block {shadowed_count} destination(s) currently declared in active session policies."
                ),
                suggested_fix: "Vérifier que l'interruption de ces accès de session est bien voulue."
                    .into(),
            });
        }
        checks.push(PolicySimulationCheckV1 {
            layer: "egress_tenant",
            outcome: if normalized.is_empty() && destinations.is_empty() {
                "pass"
            } else if conflicts
                .iter()
                .any(|c| c.severity == ConflictSeverityV1::Error)
            {
                "deny"
            } else {
                "pass"
            },
            code: if destinations.is_empty() {
                "STRICT_DENY_ALL".into()
            } else {
                "TENANT_POLICY_CHECKED".into()
            },
            message_fr: if destinations.is_empty() {
                "Politique stricte (aucune destination externe autorisée).".into()
            } else {
                format!(
                    "{} destination(s) normalisée(s) vérifiée(s).",
                    normalized.len()
                )
            },
            message_en: if destinations.is_empty() {
                "Strict deny-all policy (zero external destinations allowed).".into()
            } else {
                format!("{} normalized destination(s) verified.", normalized.len())
            },
        });
    }

    let valid = !conflicts
        .iter()
        .any(|c| c.severity == ConflictSeverityV1::Error);
    EgressPreviewValidationOutput {
        valid,
        checks,
        conflicts,
        normalized_destinations: normalized,
    }
}

// ============================================================================
// Core Dry-Run Action Simulator (Real GuardPort + Policy + Egress + KillSwitch)
// ============================================================================

struct ActionSimulationOutput {
    verdict: &'static str,
    reason_code: String,
    summary_fr: String,
    summary_en: String,
    checks: Vec<PolicySimulationCheckV1>,
    conflicts: Vec<PolicyConflictV1>,
    normalized_destinations: Vec<PolicyDestinationDtoV1>,
}

fn canonical_action_kind(raw: &str) -> Option<(&'static str, &'static str, bool)> {
    match raw {
        "local_read" | "file_read" => Some(("local_read", "file.read", false)),
        "local_write" | "file_write" => Some(("local_write", "file.write", false)),
        "secret_access" => Some(("local_read", "secret.access", true)),
        "process_exec" | "shell_exec" => Some(("process_exec", "process.exec", false)),
        "network_egress" | "network_connect" => Some(("network_egress", "network.connect", false)),
        "git_local_write" => Some(("git_local_write", "git.commit", false)),
        "git_remote" | "git_push" => Some(("git_remote", "git.push", false)),
        "terminal_input" => Some(("terminal_input", "terminal.input", false)),
        "connector_read" => Some(("connector_read", "connector.read", false)),
        "connector_write" => Some(("connector_write", "connector.write", false)),
        "browser_action" => Some(("browser_action", "browser.navigate", false)),
        "model_dispatch" => Some(("model_dispatch", "model.dispatch", false)),
        _ => None,
    }
}

fn matches_kill_switch(
    record: &KillSwitchRecord,
    tenant_id: &str,
    session_id: Option<&str>,
    subject_key: Option<&str>,
    is_admin: bool,
) -> bool {
    match &record.scope {
        KillSwitchScope::Tenant { tenant_id: t } => t == tenant_id,
        KillSwitchScope::WorkerEgress {
            tenant_id: t,
            session_id: s,
            ..
        } => t == tenant_id && session_id.is_some_and(|sid| sid == s),
        KillSwitchScope::Subject {
            tenant_id: t,
            subject_key: sk,
            ..
        }
        | KillSwitchScope::ProjectSubject {
            tenant_id: t,
            subject_key: sk,
            ..
        } => is_admin && t == tenant_id && subject_key.is_some_and(|req_sk| req_sk == sk),
        KillSwitchScope::Mission {
            tenant_id: t,
            mission_id,
        } => {
            is_admin
                && t == tenant_id
                && subject_key.is_some_and(|req_sk| req_sk == format!("mission:{mission_id}"))
        }
        KillSwitchScope::DataWorkspace {
            tenant_id: t,
            data_workspace_id,
        } => {
            is_admin
                && t == tenant_id
                && subject_key
                    .is_some_and(|req_sk| req_sk == format!("data_workspace:{data_workspace_id}"))
        }
    }
}

/// CLD-058: the free-text reason of a kill-switch is only echoed when the scope is visible to
/// the caller (same predicate as `/human/guard/telemetry`, CLD-047): tenant-wide, or a data
/// workspace of the caller's M54 set. Missions, subjects and sessions stay opaque when bounded.
fn kill_switch_reason_visible(
    record: &KillSwitchRecord,
    allowed: Option<&crate::api::oidc::AuthorizedDataWorkspacesV1>,
) -> bool {
    let Some(allowed) = allowed else {
        return true;
    };
    match &record.scope {
        KillSwitchScope::Tenant { .. } => true,
        KillSwitchScope::DataWorkspace {
            data_workspace_id, ..
        } => allowed.allows_workspace_id(*data_workspace_id),
        _ => false,
    }
}

fn looks_like_sensitive_secret_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(".env")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.contains("/.ssh")
        || lower.contains("/.aws")
        || lower.contains("/etc/shadow")
}

#[allow(clippy::too_many_arguments)]
fn evaluate_action_dry_run(
    action_kind_raw: &str,
    target_raw: &str,
    verb_opt: Option<&str>,
    isolation_mode: &str,
    session_id: Option<&str>,
    subject_key: Option<&str>,
    tenant_id: &str,
    guard_rules: &GuardV1PolicyRules,
    base_policy: &Policy,
    jev_backend: Option<&JevBackend>,
    live_kill_switches: &[KillSwitchRecord],
    store_ctx: &PolicyToolStoreContextV1,
    allowed_workspaces: Option<&crate::api::oidc::AuthorizedDataWorkspacesV1>,
) -> Option<ActionSimulationOutput> {
    let (guard_kind, default_verb, is_secret_access) = canonical_action_kind(action_kind_raw)?;
    let verb = verb_opt
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(default_verb);
    let target = target_raw.trim();
    let now_ms_i64 = Utc::now().timestamp_millis();
    let now_ms = u64::try_from(now_ms_i64.max(0)).unwrap_or(0);

    let mut checks = Vec::new();
    let mut conflicts = Vec::new();
    let mut normalized_destinations = Vec::new();

    // Layer 1: Active Kill-Switches (in-memory + durable SQLite)
    let mut all_kill_switches: Vec<&KillSwitchRecord> = live_kill_switches.iter().collect();
    for ks in &store_ctx.durable_kill_switches {
        if !all_kill_switches
            .iter()
            .any(|existing| existing.revocation_id == ks.revocation_id)
        {
            all_kill_switches.push(ks);
        }
    }
    if let Some(active_ks) = all_kill_switches
        .into_iter()
        .find(|ks| matches_kill_switch(ks, tenant_id, session_id, subject_key, store_ctx.is_admin))
    {
        checks.push(PolicySimulationCheckV1 {
            layer: "kill_switch",
            outcome: "deny",
            code: "KILL_SWITCH_ACTIVE".into(),
            message_fr: "Un arrêt d'urgence actif bloque immédiatement cette action.".into(),
            message_en: "An active emergency stop immediately blocks this action.".into(),
        });
        let (summary_fr, summary_en) = if store_ctx.is_admin
            && !active_ks.reason.trim().is_empty()
            && kill_switch_reason_visible(active_ks, allowed_workspaces)
        {
            (
                format!(
                    "Action refusée : un arrêt d'urgence actif bloque le périmètre ({}).",
                    active_ks.reason
                ),
                format!(
                    "Action denied: an active emergency stop blocks this scope ({}).",
                    active_ks.reason
                ),
            )
        } else {
            (
                "Action refusée : un arrêt d'urgence actif bloque ce périmètre.".into(),
                "Action denied: an active emergency stop blocks this scope.".into(),
            )
        };
        return Some(ActionSimulationOutput {
            verdict: "deny",
            reason_code: "KILL_SWITCH_ACTIVE".into(),
            summary_fr,
            summary_en,
            checks,
            conflicts,
            normalized_destinations,
        });
    }
    checks.push(PolicySimulationCheckV1 {
        layer: "kill_switch",
        outcome: "pass",
        code: "NO_ACTIVE_KILL_SWITCH".into(),
        message_fr: "Aucun arrêt d'urgence actif sur ce périmètre.".into(),
        message_en: "No active emergency stop on this scope.".into(),
    });

    // Build normalized GuardPort resources & attributes
    let mut resources = Vec::new();
    let mut attributes = BTreeMap::new();
    let mut parsed_network: Option<(String, u16)> = None;
    let mut exec_argv: Vec<String> = Vec::new();

    match guard_kind {
        "local_read" | "local_write" => {
            let p = target.strip_prefix("path:").unwrap_or(target);
            resources.push(format!("path:{p}"));
        }
        "process_exec" => {
            exec_argv = target.split_whitespace().map(str::to_owned).collect();
            if let Some(first) = exec_argv.first() {
                attributes.insert("executable".into(), first.clone());
            }
            for token in exec_argv.iter().skip(1) {
                if token.starts_with('/') || token.contains(".env") || token.contains("..") {
                    resources.push(format!("path:{token}"));
                }
            }
        }
        "network_egress" | "browser_action" => {
            let cleaned = target.strip_prefix("net:").unwrap_or(target);
            let (host, port, _) = extract_host_and_port_candidate(cleaned, 443);
            let endpoint = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            resources.push(format!("net:{endpoint}"));
            parsed_network = Some((host, port));
        }
        "git_local_write" | "git_remote" => {
            let g = target.strip_prefix("git:").unwrap_or(target);
            if g.contains(':') {
                resources.push(format!("git:{g}"));
            } else {
                resources.push(format!("git:/workspace:{g}"));
            }
        }
        "terminal_input" => {
            let t = target.strip_prefix("terminal:").unwrap_or(target);
            resources.push(format!("terminal:{t}"));
        }
        "connector_read" | "connector_write" => {
            let c = target.strip_prefix("connector:").unwrap_or(target);
            resources.push(format!("connector:{c}"));
        }
        "model_dispatch" => {
            let m = target.strip_prefix("model:").unwrap_or(target);
            resources.push(format!("model:{m}"));
        }
        _ => {}
    }

    // Layer 2: Explicit Anti-SSRF 2000::/3 check for network/browser actions
    let mut ssrf_denied = false;
    if let Some((host, port)) = &parsed_network {
        let bare = host.trim_matches(['[', ']']);
        if is_ssrf_sensitive_host(bare) {
            ssrf_denied = true;
            checks.push(PolicySimulationCheckV1 {
                layer: "ssrf",
                outcome: "deny",
                code: "SSRF_DENIED".into(),
                message_fr: format!(
                    "Destination bloquée par la protection anti-SSRF ({bare} : adresse locale, privée, métadonnées ou plage IPv6 non globale)."
                ),
                message_en: format!(
                    "Destination blocked by anti-SSRF guard ({bare}: loopback, private, metadata, or non-global IPv6 space)."
                ),
            });
            conflicts.push(PolicyConflictV1 {
                code: "SSRF_FORBIDDEN_HOST".into(),
                severity: ConflictSeverityV1::Error,
                field: "target".into(),
                message_fr: format!("L'hôte {bare} appartient à une plage interne ou réservée."),
                message_en: format!("Host {bare} belongs to a private or reserved network range."),
                suggested_fix: "Cibler uniquement un nom de domaine public autorisé.".into(),
            });
        } else if bare.parse::<IpAddr>().is_ok() {
            ssrf_denied = true;
            checks.push(PolicySimulationCheckV1 {
                layer: "ssrf",
                outcome: "deny",
                code: "IP_LITERAL_FORBIDDEN".into(),
                message_fr: "Les connexions par adresse IP directe sont refusées ; un nom de domaine exact est requis.".into(),
                message_en: "Direct IP literal connections are denied; an exact DNS hostname is required.".into(),
            });
        } else if let Ok(authority) = Authority::new(host, *port, EgressTransport::ConnectTcpOpaque)
        {
            normalized_destinations.push(PolicyDestinationDtoV1 {
                host: authority.name().to_owned(),
                port: authority.port(),
                protocol: protocol_for_port(authority.port()).to_owned(),
            });
            checks.push(PolicySimulationCheckV1 {
                layer: "ssrf",
                outcome: "pass",
                code: "SSRF_CLEAN".into(),
                message_fr: "Destination DNS publique syntaxiquement valide et hors plages SSRF."
                    .into(),
                message_en:
                    "Public DNS destination is syntactically valid and outside SSRF ranges.".into(),
            });
        } else {
            ssrf_denied = true;
            checks.push(PolicySimulationCheckV1 {
                layer: "ssrf",
                outcome: "deny",
                code: "INVALID_HOST".into(),
                message_fr: "Destination réseau invalide ou ambiguë.".into(),
                message_en: "Network destination is invalid or ambiguous.".into(),
            });
        }
    }

    // Layer 3: Real GuardPort static policy evaluation
    let normalized_input = NormalizedEvaluateInput {
        request_id: "dry-run-sim".into(),
        authorization_evaluation_id: "dry-run-sim".into(),
        action_id: "dry-run-sim".into(),
        action_kind: guard_kind.to_owned(),
        verb: verb.to_owned(),
        subject_kind: "invocation".into(),
        principal_id: "simulator".into(),
        cause_ref: "invocation:dry-run-sim".into(),
        invocation_id: Some("dry-run-sim".into()),
        attempt_id: None,
        replay_worker_id: None,
        agent_id: None,
        mission_id: None,
        role_id: None,
        role_version: None,
        skill_id: None,
        skill_version: None,
        target_scope: "global".into(),
        project_id: None,
        data_workspace_id: None,
        data_workspace_slug: None,
        resource_count: resources.len() as u64,
        resources,
        policy_digest: "dry-run".into(),
        intent_digest: "dry-run".into(),
        action_deadline_ms: now_ms_i64.saturating_add(60_000),
        isolation_mode: isolation_mode.to_owned(),
        require_process_confinement: isolation_mode == "strict",
        required_capabilities: Vec::new(),
        approval_resolution: None,
        attributes,
        canonical_request_hash: "dry-run".into(),
    };
    let static_outcome = evaluate_static(&normalized_input, guard_rules, base_policy, now_ms_i64);
    let mut guard_decision = static_outcome.decision;
    let mut guard_reason_code = static_outcome.reason_code.to_owned();
    let mut guard_msg_fr = static_outcome.reason_message.clone();
    let mut guard_msg_en = match static_outcome.decision {
        WireGuardDecision::Allow => "Allowed by the active security policy.".to_owned(),
        WireGuardDecision::Deny => "Denied by the active security policy.".to_owned(),
        WireGuardDecision::RequireApproval => {
            "Requires human approval under the active security policy.".to_owned()
        }
    };

    if is_secret_access && guard_decision != WireGuardDecision::Deny {
        let p = target.strip_prefix("path:").unwrap_or(target);
        if looks_like_sensitive_secret_path(p) {
            guard_decision = WireGuardDecision::Deny;
            guard_reason_code = "POLICY_DENY_SECRET_ACCESS".into();
            guard_msg_fr =
                "Accès direct à un fichier sensible ou secret interdit par défaut.".into();
            guard_msg_en =
                "Direct access to a sensitive or secret file is denied by default.".into();
        } else {
            guard_decision = WireGuardDecision::RequireApproval;
            guard_reason_code = "POLICY_APPROVAL_REQUIRED".into();
            guard_msg_fr =
                "Un accès déclaré de type secret requiert une validation humaine.".into();
            guard_msg_en = "A declared secret access requires explicit human approval.".into();
        }
    }

    checks.push(PolicySimulationCheckV1 {
        layer: "guard_policy",
        outcome: match guard_decision {
            WireGuardDecision::Allow => "pass",
            WireGuardDecision::Deny => "deny",
            WireGuardDecision::RequireApproval => "require_approval",
        },
        code: guard_reason_code.clone(),
        message_fr: guard_msg_fr.clone(),
        message_en: guard_msg_en.clone(),
    });

    // Layer 4: Active durable Egress Policy (Tenant ceiling & Session policy)
    let mut egress_verdict: Option<(WireGuardDecision, String, String, String)> = None;
    if let Some((host, port)) = &parsed_network
        && !ssrf_denied
    {
        let tenant_allows = match &store_ctx.tenant_policy {
            Some(tp) if tp.is_active_at(now_ms) => {
                if tp.allows(host, *port) {
                    checks.push(PolicySimulationCheckV1 {
                        layer: "egress_tenant",
                        outcome: "pass",
                        code: "EGRESS_TENANT_ALLOWED".into(),
                        message_fr: format!(
                            "La destination {host}:{port} figure dans la politique réseau active de l'organisation."
                        ),
                        message_en: format!(
                            "Destination {host}:{port} is listed in the active organization egress policy."
                        ),
                    });
                    true
                } else {
                    checks.push(PolicySimulationCheckV1 {
                        layer: "egress_tenant",
                        outcome: "deny",
                        code: "DESTINATION_NOT_ALLOWED_BY_TENANT".into(),
                        message_fr: format!(
                            "La destination {host}:{port} n'est pas autorisée par la politique réseau active de l'organisation."
                        ),
                        message_en: format!(
                            "Destination {host}:{port} is not allowed by the active organization egress policy."
                        ),
                    });
                    egress_verdict = Some((
                        WireGuardDecision::Deny,
                        "DESTINATION_NOT_ALLOWED_BY_TENANT".into(),
                        format!(
                            "Sortie réseau refusée par défaut : {host}:{port} n'est pas dans la liste autorisée."
                        ),
                        format!(
                            "Outbound connection denied by default: {host}:{port} is not in the allowlist."
                        ),
                    ));
                    false
                }
            }
            _ => {
                checks.push(PolicySimulationCheckV1 {
                    layer: "egress_tenant",
                    outcome: "deny",
                    code: "TENANT_EGRESS_POLICY_INACTIVE".into(),
                    message_fr: "Aucune politique réseau active (refus par défaut de toute sortie Internet).".into(),
                    message_en: "No active organization egress policy (default-deny blocks all outbound connections).".into(),
                });
                egress_verdict = Some((
                    WireGuardDecision::Deny,
                    "TENANT_EGRESS_POLICY_INACTIVE".into(),
                    "Sortie réseau refusée : aucune règle réseau active n'autorise cette destination.".into(),
                    "Outbound connection denied: no active egress rule permits this destination.".into(),
                ));
                false
            }
        };

        if tenant_allows {
            if session_id.is_some() {
                match &store_ctx.session_policy {
                    Some(sp) if sp.is_active_at(now_ms) && sp.allows(host, *port) => {
                        checks.push(PolicySimulationCheckV1 {
                            layer: "egress_session",
                            outcome: "pass",
                            code: "EGRESS_SESSION_ALLOWED".into(),
                            message_fr: format!(
                                "La destination {host}:{port} est également autorisée par la politique de la session."
                            ),
                            message_en: format!(
                                "Destination {host}:{port} is also allowed by the session egress policy."
                            ),
                        });
                        egress_verdict = Some((
                            WireGuardDecision::Allow,
                            "EGRESS_POLICY_ALLOW".into(),
                            format!(
                                "Connexion vers {host}:{port} autorisée par la politique réseau active."
                            ),
                            format!(
                                "Connection to {host}:{port} allowed by the active egress policy."
                            ),
                        ));
                    }
                    Some(sp) if sp.is_active_at(now_ms) => {
                        checks.push(PolicySimulationCheckV1 {
                            layer: "egress_session",
                            outcome: "deny",
                            code: "DESTINATION_NOT_ALLOWED_BY_SESSION".into(),
                            message_fr: format!(
                                "La destination {host}:{port} n'est pas autorisée par la politique de cette session."
                            ),
                            message_en: format!(
                                "Destination {host}:{port} is not allowed by this session's egress policy."
                            ),
                        });
                        egress_verdict = Some((
                            WireGuardDecision::Deny,
                            "DESTINATION_NOT_ALLOWED_BY_SESSION".into(),
                            format!(
                                "Connexion vers {host}:{port} refusée par le périmètre de la session."
                            ),
                            format!(
                                "Connection to {host}:{port} denied by the session egress scope."
                            ),
                        ));
                    }
                    _ => {
                        checks.push(PolicySimulationCheckV1 {
                            layer: "egress_session",
                            outcome: "deny",
                            code: "SESSION_EGRESS_POLICY_INACTIVE".into(),
                            message_fr: "Aucune politique réseau active sur cette session.".into(),
                            message_en: "No active egress policy on this session.".into(),
                        });
                        egress_verdict = Some((
                            WireGuardDecision::Deny,
                            "SESSION_EGRESS_POLICY_INACTIVE".into(),
                            "Connexion refusée : la session ne dispose pas d'une règle réseau active.".into(),
                            "Connection denied: the session has no active egress policy.".into(),
                        ));
                    }
                }
            } else {
                egress_verdict = Some((
                    WireGuardDecision::Allow,
                    "EGRESS_POLICY_ALLOW".into(),
                    format!(
                        "Connexion vers {host}:{port} autorisée par le plafond réseau actif de l'organisation."
                    ),
                    format!(
                        "Connection to {host}:{port} allowed by the active organization egress ceiling."
                    ),
                ));
            }
        }
    }

    // Layer 5: Jev Engine dry-run observation (zero external network calls)
    let mut jev_veto_deny = false;
    if let Some(backend) = jev_backend {
        if guard_kind == "process_exec"
            && let Some(Ok((outcome, reason))) = backend.evaluate_rust_rules_dry_run(&exec_argv)
        {
            let outcome_str = match outcome {
                Outcome::Allow => "pass",
                Outcome::Deny => {
                    jev_veto_deny = true;
                    "deny"
                }
                Outcome::Review => "warn",
            };
            checks.push(PolicySimulationCheckV1 {
                layer: "jev_engine",
                outcome: outcome_str,
                code: format!("RUST_RULES_{}", reason.to_ascii_uppercase()),
                message_fr: match outcome {
                    Outcome::Allow => "Catalogue déterministe Rust : commande exacte autorisée.".into(),
                    Outcome::Deny => "Catalogue déterministe Rust : commande exacte interdite.".into(),
                    Outcome::Review => "Catalogue déterministe Rust : commande hors liste exacte (validation requise en exécution directe).".into(),
                },
                message_en: match outcome {
                    Outcome::Allow => "Rust deterministic catalogue: exact command allowed.".into(),
                    Outcome::Deny => "Rust deterministic catalogue: exact command denied.".into(),
                    Outcome::Review => "Rust deterministic catalogue: command outside exact allowlist (review required on direct run).".into(),
                },
            });
        } else {
            let (engine_kind, _) = backend.describe();
            checks.push(PolicySimulationCheckV1 {
                layer: "jev_engine",
                outcome: "not_applicable",
                code: format!("ENGINE_{}", engine_kind.to_ascii_uppercase()),
                message_fr: "Simulation hors ligne : le moteur de décision configuré peut appliquer un veto supplémentaire à l'exécution réelle.".into(),
                message_en: "Offline dry-run: the configured decision engine may apply an additional veto at live execution time.".into(),
            });
        }
    }

    // Combine layers strictly fail-closed
    let (final_decision, reason_code, summary_fr, summary_en) = if ssrf_denied {
        (
            WireGuardDecision::Deny,
            "SSRF_DENIED".to_owned(),
            "Action refusée : destination bloquée par la protection anti-SSRF ou invalide.".into(),
            "Action denied: destination blocked by anti-SSRF protection or invalid.".into(),
        )
    } else if jev_veto_deny {
        (
            WireGuardDecision::Deny,
            "JEV_RULES_DENY".to_owned(),
            "Action refusée par le catalogue déterministe de sécurité.".into(),
            "Action denied by the deterministic security catalogue.".into(),
        )
    } else if guard_decision == WireGuardDecision::Deny {
        (
            WireGuardDecision::Deny,
            guard_reason_code,
            guard_msg_fr,
            guard_msg_en,
        )
    } else if let Some((egress_dec, egress_code, egress_fr, egress_en)) = egress_verdict {
        match egress_dec {
            WireGuardDecision::Deny => (WireGuardDecision::Deny, egress_code, egress_fr, egress_en),
            WireGuardDecision::Allow => {
                // Active durable egress policy permits this public host:port when GuardPort
                // only deferred because static allowed_egress_hosts was empty.
                if guard_decision == WireGuardDecision::RequireApproval
                    && guard_reason_code == "POLICY_APPROVAL_REQUIRED"
                    && matches!(guard_kind, "network_egress" | "browser_action")
                    && !verb.to_ascii_lowercase().contains("submit")
                    && !verb.to_ascii_lowercase().contains("auth")
                    && !verb.to_ascii_lowercase().contains("login")
                {
                    (WireGuardDecision::Allow, egress_code, egress_fr, egress_en)
                } else {
                    (
                        guard_decision,
                        guard_reason_code,
                        guard_msg_fr,
                        guard_msg_en,
                    )
                }
            }
            WireGuardDecision::RequireApproval => (
                WireGuardDecision::RequireApproval,
                egress_code,
                egress_fr,
                egress_en,
            ),
        }
    } else {
        (
            guard_decision,
            guard_reason_code,
            guard_msg_fr,
            guard_msg_en,
        )
    };

    Some(ActionSimulationOutput {
        verdict: final_decision.as_str(),
        reason_code,
        summary_fr,
        summary_en,
        checks,
        conflicts,
        normalized_destinations,
    })
}

// ============================================================================
// Handler 2 — POST /api/v1/human/policy/simulate
// ============================================================================

fn parse_simulate_request(value: Value) -> ApiResult<ParsedSimulateRequestV1> {
    let kind = value
        .as_object()
        .and_then(|obj| obj.get("kind"))
        .and_then(Value::as_str)
        .ok_or_else(invalid_policy_tool_request)?;
    match kind {
        "action" => {
            let req: SimulateActionRequestV1 =
                serde_json::from_value(value).map_err(|_| invalid_policy_tool_request())?;
            if req.version != 1
                || req.kind != "action"
                || req.target.trim().is_empty()
                || req.target.len() > MAX_TARGET_LEN
                || req.action_kind.len() > 64
                || canonical_action_kind(&req.action_kind).is_none()
                || req
                    .isolation_mode
                    .as_deref()
                    .is_some_and(|m| !matches!(m, "strict" | "standard"))
                || req.verb.as_deref().is_some_and(|v| v.len() > 128)
                || req.subject_key.as_deref().is_some_and(|s| s.len() > 256)
            {
                return Err(invalid_policy_tool_request());
            }
            Ok(ParsedSimulateRequestV1::Action(req))
        }
        "egress_policy_preview" => {
            let req: SimulateEgressPreviewRequestV1 =
                serde_json::from_value(value).map_err(|_| invalid_policy_tool_request())?;
            if req.version != 1
                || req.kind != "egress_policy_preview"
                || !matches!(req.selector.as_str(), "tenant" | "session")
                || (req.selector == "session" && req.session_id.is_none())
                || (req.selector == "tenant" && req.session_id.is_some())
                || req.destinations.len() > MAX_POLICY_DESTINATIONS + 16
            {
                return Err(invalid_policy_tool_request());
            }
            Ok(ParsedSimulateRequestV1::EgressPreview(req))
        }
        _ => Err(invalid_policy_tool_request()),
    }
}

pub(super) async fn simulate(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<PolicySimulateResponseV1>> {
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts(&mut parts, &state).await?;
    let headers = parts.headers.clone();

    // Pre-body authorization check: missing/revoked context fails closed before polling body.
    let preflight_redactor = preflight_human_context(&state, &proof, &headers).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_policy_tool_request());
    }

    let raw_value = read_bounded_json_value(parts, body).await?;
    let parsed = parse_simulate_request(raw_value)?;

    // Zero-secret scan on all user-supplied text fields.
    let (
        session_id,
        require_tenant_admin_egress,
        include_active_sessions,
        require_admin_subject_lookup,
    ) = match &parsed {
        ParsedSimulateRequestV1::Action(req) => {
            check_secret_free_str(&req.action_kind, &preflight_redactor)?;
            check_secret_free_str(&req.target, &preflight_redactor)?;
            check_secret_free_opt(req.verb.as_deref(), &preflight_redactor)?;
            check_secret_free_opt(req.subject_key.as_deref(), &preflight_redactor)?;
            // CLD-058: a workspace-bounded OIDC admin cannot probe another data workspace.
            if let (Some(raw), Some(allowed)) = (
                req.subject_key
                    .as_deref()
                    .and_then(|k| k.trim().strip_prefix("data_workspace:")),
                proof.authorized_data_workspaces(),
            ) && !uuid::Uuid::parse_str(raw).is_ok_and(|id| allowed.allows_workspace_id(id))
            {
                return Err(failure(
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    "You are not authorized to simulate actions for this workspace.",
                    "review_permissions",
                ));
            }
            let sid = validate_optional_session_id(req.session_id.as_deref())?;
            (sid, false, false, req.subject_key.is_some())
        }
        ParsedSimulateRequestV1::EgressPreview(req) => {
            check_secret_free_destinations(&req.destinations, &preflight_redactor)?;
            let sid = validate_optional_session_id(req.session_id.as_deref())?;
            let is_tenant = req.selector == "tenant";
            (sid, is_tenant, is_tenant, false)
        }
    };

    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let store_ctx = owned.human_policy_context_snapshot(
            index,
            store,
            &scope,
            PolicyContextSnapshotQuery {
                session_id: session_id.as_deref(),
                require_tenant_admin_egress,
                include_active_sessions,
                require_admin_subject_lookup,
            },
            &proof.redactor,
        )?;

        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        current.ensure_valid().map_err(state_failure)?;

        let evaluated_at = Utc::now();
        let now_ms = u64::try_from(evaluated_at.timestamp_millis().max(0)).unwrap_or(0);

        let response = match parsed {
            ParsedSimulateRequestV1::Action(req) => {
                let guard_rules = state.guard_v1.rules_for_tenant(&tenant.tenant_id);
                let base_policy = state.policy.current_policy();
                let live_ks = state
                    .guard_v1
                    .kill_switch()
                    .active_records(Some(&tenant.tenant_id));
                let isolation = req.isolation_mode.as_deref().unwrap_or("strict");
                let outcome = evaluate_action_dry_run(
                    &req.action_kind,
                    &req.target,
                    req.verb.as_deref(),
                    isolation,
                    session_id.as_deref(),
                    req.subject_key.as_deref(),
                    &tenant.tenant_id,
                    &guard_rules,
                    &base_policy,
                    state.jev.as_deref(),
                    &live_ks,
                    &store_ctx,
                    proof.authorized_data_workspaces(),
                )
                .ok_or_else(invalid_policy_tool_request)?;
                PolicySimulateResponseV1 {
                    version: 1,
                    kind: "action",
                    dry_run: true,
                    valid: outcome.verdict != "deny",
                    evaluated_at: evaluated_at.to_rfc3339(),
                    verdict: outcome.verdict,
                    reason_code: outcome.reason_code,
                    summary_fr: outcome.summary_fr,
                    summary_en: outcome.summary_en,
                    checks: outcome.checks,
                    conflicts: outcome.conflicts,
                    normalized_destinations: outcome.normalized_destinations,
                    read_receipt: store_ctx.read_receipt,
                }
            }
            ParsedSimulateRequestV1::EgressPreview(req) => {
                let preview = validate_egress_preview(EgressPreviewInput {
                    selector: &req.selector,
                    destinations: &req.destinations,
                    ttl_hours: req.ttl_hours,
                    not_before_ms: req.not_before_ms,
                    expires_at_ms: req.expires_at_ms,
                    now_ms,
                    tenant_policy: store_ctx.tenant_policy.as_ref(),
                    active_session_destinations: &store_ctx.active_session_destinations,
                });
                let err_count = preview
                    .conflicts
                    .iter()
                    .filter(|c| c.severity == ConflictSeverityV1::Error)
                    .count();
                let warn_count = preview
                    .conflicts
                    .iter()
                    .filter(|c| c.severity == ConflictSeverityV1::Warning)
                    .count();
                let (verdict, reason_code, summary_fr, summary_en) = if preview.valid {
                    let msg_fr = if warn_count > 0 {
                        format!("Politique réseau valide avec {warn_count} avertissement(s). Aucun changement n'a été appliqué.")
                    } else {
                        "Politique réseau valide et prête à être activée. Aucun changement n'a été appliqué.".into()
                    };
                    let msg_en = if warn_count > 0 {
                        format!("Egress policy valid with {warn_count} warning(s). No changes were applied.")
                    } else {
                        "Egress policy is valid and ready to activate. No changes were applied.".into()
                    };
                    ("allow", "EGRESS_POLICY_VALID".to_owned(), msg_fr, msg_en)
                } else {
                    (
                        "deny",
                        "EGRESS_POLICY_CONFLICTS".to_owned(),
                        format!("{err_count} erreur(s) bloquante(s) détectée(s) avant activation."),
                        format!("{err_count} blocking error(s) detected before activation."),
                    )
                };
                PolicySimulateResponseV1 {
                    version: 1,
                    kind: "egress_policy_preview",
                    dry_run: true,
                    valid: preview.valid,
                    evaluated_at: evaluated_at.to_rfc3339(),
                    verdict,
                    reason_code,
                    summary_fr,
                    summary_en,
                    checks: preview.checks,
                    conflicts: preview.conflicts,
                    normalized_destinations: preview.normalized_destinations,
                    read_receipt: store_ctx.read_receipt,
                }
            }
        };
        let redactor = store.redactor_union(&proof.redactor);
        ensure_redacted_json(&redactor, &response)?;
        Ok(Json(response))
    })
    .await
}

// ============================================================================
// Deterministic Analyzer & Candidate Builder for POST /api/v1/human/policy/explain
// ============================================================================

struct DeterministicAnalysis {
    explanation_fr: String,
    explanation_en: String,
    root_causes: Vec<ExplainRootCauseV1>,
    proposed_destinations: Vec<PolicyDestinationDtoV1>,
    recommended_ttl_hours: Option<u32>,
}

fn deterministic_explain(
    req: &PolicyExplainRequestV1,
    selector: &str,
    now_ms: u64,
    is_admin: bool,
    tenant_policy: Option<&StoredEgressPolicySnapshotV1>,
    active_session_destinations: &[(
        String,
        Vec<crate::audit::human::policy_tools::StoredEgressDestinationV1>,
    )],
) -> DeterministicAnalysis {
    let mut root_causes = Vec::new();
    let mut proposed_destinations = Vec::new();
    let mut seen: BTreeSet<(String, u16)> = BTreeSet::new();

    match req.mode.as_str() {
        "egress_policy" => {
            let input_dests = req.destinations.as_deref().unwrap_or(&[]);
            let preview = validate_egress_preview(EgressPreviewInput {
                selector,
                destinations: input_dests,
                ttl_hours: req.ttl_hours,
                not_before_ms: None,
                expires_at_ms: None,
                now_ms,
                tenant_policy,
                active_session_destinations,
            });

            for conflict in &preview.conflicts {
                root_causes.push(ExplainRootCauseV1 {
                    code: conflict.code.clone(),
                    message_fr: conflict.message_fr.clone(),
                    message_en: conflict.message_en.clone(),
                });
            }

            // Build a clean candidate list: salvage bare public hostnames from URLs,
            // drop SSRF/private/wildcard/IP literals and duplicates, fix port 0 -> 443.
            for dest in input_dests.iter().take(MAX_POLICY_DESTINATIONS) {
                let raw_host = dest.host.trim();
                let (candidate_host, extracted_port, _) = extract_host_and_port_candidate(
                    raw_host,
                    if dest.port == 0 { 443 } else { dest.port },
                );
                let bare = candidate_host.trim_matches(['[', ']']);
                if bare.is_empty()
                    || bare.contains('*')
                    || is_ssrf_sensitive_host(bare)
                    || bare.parse::<IpAddr>().is_ok()
                {
                    continue;
                }
                let port = if dest.port == 0 {
                    extracted_port.max(1)
                } else {
                    dest.port
                };
                if let Ok(authority) =
                    Authority::new(&candidate_host, port, EgressTransport::ConnectTcpOpaque)
                {
                    let allowed_by_ceiling = selector != "session"
                        || tenant_policy.is_some_and(|tp| {
                            tp.is_active_at(now_ms) && tp.allows(authority.name(), authority.port())
                        });
                    if !allowed_by_ceiling {
                        continue;
                    }
                    if seen.insert((authority.name().to_owned(), authority.port())) {
                        proposed_destinations.push(PolicyDestinationDtoV1 {
                            host: authority.name().to_owned(),
                            port: authority.port(),
                            protocol: protocol_for_port(authority.port()).to_owned(),
                        });
                    }
                }
            }

            let recommended_ttl = Some(
                req.ttl_hours
                    .filter(|h| (1..=LONG_TTL_WARNING_HOURS).contains(h))
                    .unwrap_or(24),
            );
            let (explanation_fr, explanation_en) = if preview.valid && preview.conflicts.is_empty()
            {
                (
                    "Votre brouillon de politique réseau ne présente aucun conflit bloquant ; vous pouvez l'activer tel quel.".into(),
                    "Your draft egress policy has no blocking conflicts and can be activated as is.".into(),
                )
            } else {
                let err_count = preview
                    .conflicts
                    .iter()
                    .filter(|c| c.severity == ConflictSeverityV1::Error)
                    .count();
                (
                    format!(
                        "L'analyse déterministe a identifié {err_count} problème(s) bloquant(s) dans les règles réseau (hôtes internes/SSRF, jokers, doublons, format URL ou plafond d'organisation). Une proposition nettoyée et revalidée par le serveur est prête pour votre vérification explicite."
                    ),
                    format!(
                        "The deterministic analyzer identified {err_count} blocking issue(s) in the egress rules (internal/SSRF hosts, wildcards, duplicates, URL syntax, or organization ceiling). A cleaned, server-validated candidate proposal is ready for your explicit review."
                    ),
                )
            };
            DeterministicAnalysis {
                explanation_fr,
                explanation_en,
                root_causes,
                proposed_destinations,
                recommended_ttl_hours: recommended_ttl,
            }
        }
        "action_denial" => {
            let code = req
                .error_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("POLICY_DENY")
                .to_owned();
            let target = req.target.as_deref().unwrap_or("").trim();
            let action_kind = req.action_kind.as_deref().unwrap_or("");
            let is_network = matches!(
                action_kind,
                "network_egress" | "network_connect" | "browser_action"
            ) || matches!(
                code.as_str(),
                "DESTINATION_NOT_ALLOWED_BY_TENANT"
                    | "TENANT_EGRESS_POLICY_INACTIVE"
                    | "DESTINATION_NOT_ALLOWED_BY_SESSION"
                    | "SESSION_EGRESS_POLICY_INACTIVE"
                    | "POLICY_DENY_NETWORK"
                    | "SSRF_DENIED"
            );

            let (explanation_fr, explanation_en, cause_fr, cause_en) = match code.as_str() {
                "SSRF_DENIED" | "SSRF_FORBIDDEN_HOST" => (
                    "Cette destination cible une adresse interne, locale, privée ou des métadonnées cloud. Elle reste strictement bloquée par la protection anti-SSRF et ne doit pas être ajoutée à la liste blanche.".into(),
                    "This destination targets a loopback, private, or cloud metadata address. It remains strictly blocked by anti-SSRF protection and must not be allowlisted.".into(),
                    "Protection anti-SSRF (adresses locales, RFC1918, métadonnées et IPv6 non globales interdites).".into(),
                    "Anti-SSRF guard (loopback, RFC1918, cloud metadata, and non-global IPv6 addresses are forbidden).".into(),
                ),
                "KILL_SWITCH_ACTIVE" => (
                    "Un arrêt d'urgence actif bloque toute exécution sur ce périmètre jusqu'à levée explicite par un administrateur.".into(),
                    "An active emergency stop blocks all execution on this scope until explicitly cleared by an administrator.".into(),
                    "Arrêt d'urgence actif sur le périmètre.".into(),
                    "Emergency stop is currently active on this scope.".into(),
                ),
                "POLICY_DENY_RESOURCE" | "POLICY_DENY_SECRET_ACCESS" => (
                    "Le chemin ciblé fait partie des fichiers sensibles protégés (clés SSH, fichiers .env, système) ou contient une traversée de répertoire.".into(),
                    "The target path matches a protected sensitive location (SSH keys, .env files, system directories) or contains path traversal.".into(),
                    "Accès interdit à un chemin protégé ou hors périmètre de travail.".into(),
                    "Forbidden access to a protected path or outside the workspace boundary.".into(),
                ),
                "POLICY_DENY_EXECUTABLE" | "JEV_RULES_DENY" => (
                    "Cette commande utilise un exécutable interdit par la politique de sécurité (élévation de privilèges, gestion de conteneurs ou outil réseau brut).".into(),
                    "This command uses an executable denied by the security policy (privilege escalation, container tool, or raw network utility).".into(),
                    "Exécutable explicitement interdit par la politique active.".into(),
                    "Executable explicitly denied by the active security policy.".into(),
                ),
                "DESTINATION_NOT_ALLOWED_BY_TENANT" | "TENANT_EGRESS_POLICY_INACTIVE" => (
                    "Toutes les sorties réseau sont bloquées par défaut. Si ce domaine public est légitime pour votre équipe, vous pouvez l'ajouter explicitement dans la politique réseau de l'organisation.".into(),
                    "All outbound network connections are denied by default. If this public domain is legitimate for your workflow, you can explicitly add it to the organization egress policy.".into(),
                    "Domaine absent de la liste blanche réseau active.".into(),
                    "Domain is not in the active egress allowlist.".into(),
                ),
                "POLICY_APPROVAL_REQUIRED" => (
                    "Cette action n'est pas interdite mais nécessite une validation humaine avant exécution.".into(),
                    "This action is not permanently denied, but it requires explicit human approval before execution.".into(),
                    "Validation humaine requise par le profil de sécurité.".into(),
                    "Human approval required by the active security profile.".into(),
                ),
                _ => (
                    "L'action a été bloquée par la politique de sécurité active (principe de refus par défaut). Vérifiez la cible et le niveau d'isolation demandé.".into(),
                    "The action was blocked by the active security policy (fail-closed default). Check the target and requested isolation level.".into(),
                    "Refus par défaut de la politique active.".into(),
                    "Fail-closed denial by the active policy.".into(),
                ),
            };
            root_causes.push(ExplainRootCauseV1 {
                code: code.clone(),
                message_fr: cause_fr,
                message_en: cause_en,
            });

            // Only propose adding a destination if it is a clean, exact public DNS domain
            // that was merely missing from the egress allowlist (NEVER SSRF/IP/wildcard!).
            if is_network
                && !target.is_empty()
                && code != "SSRF_DENIED"
                && code != "SSRF_FORBIDDEN_HOST"
            {
                let (host, port, _) = extract_host_and_port_candidate(target, 443);
                let bare = host.trim_matches(['[', ']']);
                if !bare.is_empty()
                    && !bare.contains('*')
                    && !is_ssrf_sensitive_host(bare)
                    && bare.parse::<IpAddr>().is_err()
                    && let Ok(authority) =
                        Authority::new(&host, port, EgressTransport::ConnectTcpOpaque)
                {
                    let candidate = PolicyDestinationDtoV1 {
                        host: authority.name().to_owned(),
                        port: authority.port(),
                        protocol: protocol_for_port(authority.port()).to_owned(),
                    };
                    // Include existing active tenant destinations ONLY for authorized admins
                    // editing the tenant ceiling (never leak tenant allowlists to standard users).
                    if is_admin
                        && let Some(tp) = tenant_policy
                        && tp.is_active_at(now_ms)
                        && selector == "tenant"
                    {
                        for d in &tp.destinations {
                            if seen.insert((d.host.to_ascii_lowercase(), d.port)) {
                                proposed_destinations.push(PolicyDestinationDtoV1 {
                                    host: d.host.to_ascii_lowercase(),
                                    port: d.port,
                                    protocol: protocol_for_port(d.port).to_owned(),
                                });
                            }
                        }
                    }
                    if seen.insert((candidate.host.clone(), candidate.port)) {
                        proposed_destinations.push(candidate);
                    }
                }
            }

            let recommended_ttl_hours = if proposed_destinations.is_empty() {
                None
            } else {
                Some(24)
            };
            DeterministicAnalysis {
                explanation_fr,
                explanation_en,
                root_causes,
                proposed_destinations,
                recommended_ttl_hours,
            }
        }
        _ => {
            let code = req
                .error_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("GENERAL_POLICY_ERROR")
                .to_owned();
            root_causes.push(ExplainRootCauseV1 {
                code,
                message_fr: "Vérification requise des paramètres de configuration saisis.".into(),
                message_en: "Review of the supplied configuration parameters is required.".into(),
            });
            DeterministicAnalysis {
                explanation_fr: "Vérifiez les champs en erreur, les noms de domaine exacts (sans préfixe URL ni joker) et vos autorisations de contexte actives.".into(),
                explanation_en: "Review the highlighted fields, ensure exact DNS hostnames (without URL schemes or wildcards), and verify your active context permissions.".into(),
                root_causes,
                proposed_destinations,
                recommended_ttl_hours: None,
            }
        }
    }
}

// ============================================================================
// Handler 3 — POST /api/v1/human/policy/explain (Opt-In, Zero-Secret, Re-Validated)
// ============================================================================

const MAX_EXPLAIN_RECOMMENDED_TTL_HOURS: u32 = 720;

fn build_proposed_patch_from_diff(
    mode: &str,
    baseline: &[PolicyDestinationDtoV1],
    final_destinations: &[PolicyDestinationDtoV1],
    recommended_ttl_hours: Option<u32>,
    server_valid: bool,
) -> ExplainProposedPatchV1 {
    if !server_valid {
        return ExplainProposedPatchV1 {
            remove_hosts: Vec::new(),
            add_destinations: Vec::new(),
            recommended_ttl_hours,
            summary_fr: "Proposition rejetée par la validation serveur : aucune modification ne peut être appliquée.".into(),
            summary_en: "Proposal rejected by server-side validation: no changes can be applied.".into(),
        };
    }

    let final_set: BTreeSet<(String, u16)> = final_destinations
        .iter()
        .map(|d| (d.host.clone(), d.port))
        .collect();
    let mut valid_baseline_kept: BTreeSet<(String, u16)> = BTreeSet::new();
    let mut remove_hosts: Vec<String> = Vec::new();

    for orig in baseline.iter().take(MAX_POLICY_DESTINATIONS) {
        let raw_host = orig.host.trim();
        let exact_valid_kept = !raw_host.is_empty()
            && orig.port != 0
            && !raw_host.contains("://")
            && !raw_host.contains('/')
            && !raw_host.contains('?')
            && !raw_host.contains('*')
            && !is_ssrf_sensitive_host(raw_host.trim_matches(['[', ']']))
            && raw_host.trim_matches(['[', ']']).parse::<IpAddr>().is_err()
            && Authority::new(raw_host, orig.port, EgressTransport::ConnectTcpOpaque)
                .ok()
                .is_some_and(|auth| {
                    let key = (auth.name().to_owned(), auth.port());
                    final_set.contains(&key) && valid_baseline_kept.insert(key)
                });
        if !exact_valid_kept
            && !raw_host.is_empty()
            && raw_host.len() <= 253
            && !remove_hosts.iter().any(|h| h == raw_host)
        {
            remove_hosts.push(raw_host.to_owned());
        }
    }

    let mut add_destinations: Vec<PolicyDestinationDtoV1> = Vec::new();
    for dest in final_destinations {
        if !valid_baseline_kept.contains(&(dest.host.clone(), dest.port)) {
            add_destinations.push(dest.clone());
        }
    }

    let (summary_fr, summary_en) = if remove_hosts.is_empty() && add_destinations.is_empty() {
        match mode {
            "action_denial" => (
                "Aucune modification de politique proposée : ce blocage doit être conservé.".into(),
                "No policy patch proposed: this block should remain enforced.".into(),
            ),
            "general_error" => (
                "Aucune modification automatique proposée.".into(),
                "No automatic policy change proposed.".into(),
            ),
            _ => (
                "Aucune modification de destination nécessaire.".into(),
                "No destination modifications required.".into(),
            ),
        }
    } else if remove_hosts.is_empty() && add_destinations.len() == 1 {
        (
            format!(
                "Ajouter explicitement {}:{} (revalidé côté serveur) si cette destination est approuvée.",
                add_destinations[0].host, add_destinations[0].port
            ),
            format!(
                "Explicitly add {}:{} (server-validated) if this destination is approved.",
                add_destinations[0].host, add_destinations[0].port
            ),
        )
    } else {
        (
            format!(
                "Retirer {} entrée(s) et appliquer {} destination(s) ajoutée(s) ({} destination(s) validée(s) au total).",
                remove_hosts.len(),
                add_destinations.len(),
                final_destinations.len()
            ),
            format!(
                "Remove {} entr(ies) and add {} destination(s) ({} verified destination(s) total).",
                remove_hosts.len(),
                add_destinations.len(),
                final_destinations.len()
            ),
        )
    };

    ExplainProposedPatchV1 {
        remove_hosts,
        add_destinations,
        recommended_ttl_hours,
        summary_fr,
        summary_en,
    }
}

pub(super) async fn explain(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<PolicyExplainResponseV1>> {
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts(&mut parts, &state).await?;
    let headers = parts.headers.clone();

    // Pre-body authorization check before polling the body or rejecting malformed queries.
    let preflight_redactor = preflight_human_context(&state, &proof, &headers).await?;
    if parts.uri.query().is_some() {
        return Err(invalid_policy_tool_request());
    }

    let raw_value = read_bounded_json_value(parts, body).await?;
    let req: PolicyExplainRequestV1 =
        serde_json::from_value(raw_value).map_err(|_| invalid_policy_tool_request())?;
    if req.version != 1
        || !matches!(
            req.mode.as_str(),
            "egress_policy" | "action_denial" | "general_error"
        )
        || req
            .locale
            .as_deref()
            .is_some_and(|l| !matches!(l, "fr" | "en"))
        || req
            .selector
            .as_deref()
            .is_some_and(|s| !matches!(s, "tenant" | "session"))
        || req.error_code.as_deref().is_some_and(|s| s.len() > 128)
        || req
            .error_message
            .as_deref()
            .is_some_and(|s| s.len() > MAX_ERROR_MESSAGE_LEN)
        || req.action_kind.as_deref().is_some_and(|s| s.len() > 64)
        || req
            .target
            .as_deref()
            .is_some_and(|s| s.len() > MAX_TARGET_LEN)
        || req
            .destinations
            .as_ref()
            .is_some_and(|d| d.len() > MAX_POLICY_DESTINATIONS + 16)
    {
        return Err(invalid_policy_tool_request());
    }

    let selector = req.selector.as_deref().unwrap_or("tenant").to_owned();
    let session_id = validate_optional_session_id(req.session_id.as_deref())?;
    if req.mode == "egress_policy"
        && ((selector == "session" && session_id.is_none())
            || (selector == "tenant" && session_id.is_some()))
    {
        return Err(invalid_policy_tool_request());
    }

    // ZERO-SECRET STRICT GATE: reject any secret/token/key/password BEFORE analysis or AI call!
    check_secret_free_opt(req.error_code.as_deref(), &preflight_redactor)?;
    check_secret_free_opt(req.error_message.as_deref(), &preflight_redactor)?;
    check_secret_free_opt(req.action_kind.as_deref(), &preflight_redactor)?;
    check_secret_free_opt(req.target.as_deref(), &preflight_redactor)?;
    if let Some(dests) = &req.destinations {
        check_secret_free_destinations(dests, &preflight_redactor)?;
    }

    let require_tenant_admin_egress = req.mode == "egress_policy" && selector == "tenant";
    let include_active_sessions = require_tenant_admin_egress;

    // Step 1: Load audited, RBAC-scoped policy context snapshot & record durable read receipt.
    let selected = headers.clone();
    let headers_for_read = headers.clone();
    let sid_for_read = session_id.clone();
    let (context_id, context_version, store_ctx, store_redactor) =
        run_human(&state, &proof, Some(&selected), move |state, proof| {
            let (context, tenant, scope) = selected_context(&state, &proof, &headers_for_read)?;
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(human_sources::unavailable)?;
            let index = owned_context_source(&state, &proof, &tenant)?;
            let store = tenant.store.sqlite_api()?;
            let ctx = owned.human_policy_context_snapshot(
                index,
                store,
                &scope,
                PolicyContextSnapshotQuery {
                    session_id: sid_for_read.as_deref(),
                    require_tenant_admin_egress,
                    include_active_sessions,
                    require_admin_subject_lookup: false,
                },
                &proof.redactor,
            )?;
            let redactor = store.redactor_union(&proof.redactor);
            Ok((
                context.id.clone(),
                context.authorization_version.clone(),
                ctx,
                redactor,
            ))
        })
        .await?;

    let evaluated_at = Utc::now();
    let now_ms = u64::try_from(evaluated_at.timestamp_millis().max(0)).unwrap_or(0);

    // Step 2: Run deterministic policy analyzer (always available, 100% offline-safe).
    let det = deterministic_explain(
        &req,
        &selector,
        now_ms,
        store_ctx.is_admin,
        store_ctx.tenant_policy.as_ref(),
        &store_ctx.active_session_destinations,
    );

    let mut source: &'static str = "deterministic_analyzer";
    let mut provider_label: Option<String> = None;
    let mut explanation_fr = det.explanation_fr;
    let mut explanation_en = det.explanation_en;
    let mut candidate_destinations = det.proposed_destinations;
    let mut candidate_ttl_hours = det.recommended_ttl_hours;
    let mut extra_warnings: Vec<PolicyConflictV1> = Vec::new();

    // Step 3: If an opt-in AI assistant is explicitly configured, invoke it with
    // strictly redacted, secret-free context (outside any SQLite transaction!).
    if let Some(assistant) = &state.ai_assistant {
        let safe_context = json!({
            "mode": req.mode,
            "locale": req.locale.as_deref().unwrap_or("fr"),
            "selector": selector,
            "error_code": req.error_code,
            "error_message": req.error_message,
            "action_kind": req.action_kind,
            "target": req.target,
            "destinations": req.destinations,
            "ttl_hours": req.ttl_hours,
            "detected_root_causes": det.root_causes,
        });
        match assistant
            .explain_policy(&safe_context, &store_redactor)
            .await
        {
            Ok(ai_proposal) => {
                source = "ai_assistant";
                provider_label = Some(assistant.provider_label());
                explanation_fr = ai_proposal.explanation_fr;
                explanation_en = ai_proposal.explanation_en;
                candidate_destinations = ai_proposal
                    .proposed_destinations
                    .into_iter()
                    .map(|d: AiProposedDestination| PolicyDestinationDtoV1 {
                        host: d.host,
                        port: d.port,
                        protocol: d.protocol,
                    })
                    .collect();
                if let Some(ttl) = ai_proposal.recommended_ttl_hours {
                    candidate_ttl_hours = Some(ttl);
                }
            }
            Err(_) => {
                // Honest graceful fallback to deterministic analyzer when AI provider fails.
                extra_warnings.push(PolicyConflictV1 {
                    code: "AI_ASSISTANT_UNAVAILABLE_FALLBACK".into(),
                    severity: ConflictSeverityV1::Warning,
                    field: "source".into(),
                    message_fr: "L'assistant IA configuré était indisponible ou sa réponse a été rejetée ; l'analyse déterministe Rust a pris le relais.".into(),
                    message_en: "The configured AI assistant was unavailable or its response was rejected; the deterministic Rust analyzer handled this request.".into(),
                    suggested_fix: "Vérifier la disponibilité du service d'inférence local ou appliquer la correction déterministe validée.".into(),
                });
            }
        }
    }

    // Step 4: MANDATORY SERVER-SIDE RE-VALIDATION on EVERY candidate proposal
    // (whether produced by AI assistant or deterministic analyzer!).
    let mut errors = Vec::new();
    let mut warnings = extra_warnings;
    let mut validated_normalized: Vec<PolicyDestinationDtoV1> = Vec::new();
    if req.mode == "egress_policy"
        || !candidate_destinations.is_empty()
        || candidate_ttl_hours.is_some()
    {
        let revalidation = validate_egress_preview(EgressPreviewInput {
            selector: &selector,
            destinations: &candidate_destinations,
            ttl_hours: candidate_ttl_hours,
            not_before_ms: None,
            expires_at_ms: None,
            now_ms,
            tenant_policy: store_ctx.tenant_policy.as_ref(),
            active_session_destinations: &store_ctx.active_session_destinations,
        });
        for conflict in revalidation.conflicts {
            match conflict.severity {
                ConflictSeverityV1::Error => errors.push(conflict),
                ConflictSeverityV1::Warning => warnings.push(conflict),
            }
        }
        validated_normalized = revalidation.normalized_destinations;
    }
    let server_valid = errors.is_empty();
    let server_validation = ServerValidationReportV1 {
        valid: server_valid,
        errors,
        warnings,
    };

    // Never forward raw/unnormalized AI destinations (empty host, port 0, unknown protocol)
    // or out-of-range TTLs into the closed wire DTO; emit only validated normalized entries.
    let final_proposed_destinations = if server_valid {
        validated_normalized
    } else {
        Vec::new()
    };
    let final_recommended_ttl_hours =
        candidate_ttl_hours.filter(|hours| (1..=MAX_EXPLAIN_RECOMMENDED_TTL_HOURS).contains(hours));

    let baseline_destinations: Vec<PolicyDestinationDtoV1> = match req.mode.as_str() {
        "egress_policy" => req.destinations.clone().unwrap_or_default(),
        "action_denial"
            if !final_proposed_destinations.is_empty()
                && store_ctx.is_admin
                && selector == "tenant" =>
        {
            store_ctx
                .tenant_policy
                .as_ref()
                .filter(|tp| tp.is_active_at(now_ms))
                .map(|tp| {
                    tp.destinations
                        .iter()
                        .map(|d| PolicyDestinationDtoV1 {
                            host: d.host.to_ascii_lowercase(),
                            port: d.port,
                            protocol: protocol_for_port(d.port).to_owned(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };
    let proposed_patch = build_proposed_patch_from_diff(
        &req.mode,
        &baseline_destinations,
        &final_proposed_destinations,
        final_recommended_ttl_hours,
        server_valid,
    );

    // Step 5: Post-call reauthentication & context version verification before publishing.
    let selected_after = headers.clone();
    let headers_after = headers.clone();
    run_human(
        &state,
        &proof,
        Some(&selected_after),
        move |state, proof| {
            reauthenticate(&state, &proof)?;
            let (current, _, _) = selected_context(&state, &proof, &headers_after)?;
            if current.id != context_id || current.authorization_version != context_version {
                return Err(context_failure("context_revoked"));
            }
            current.ensure_valid().map_err(state_failure)?;
            Ok(())
        },
    )
    .await?;

    let response = PolicyExplainResponseV1 {
        version: 1,
        evaluated_at: evaluated_at.to_rfc3339(),
        source,
        provider_label,
        auto_applied: false,
        explanation_fr,
        explanation_en,
        root_causes: det.root_causes,
        proposed_destinations: final_proposed_destinations,
        proposed_patch,
        server_validation,
        read_receipt: store_ctx.read_receipt,
    };

    ensure_redacted_json(&store_redactor, &response)?;
    Ok(Json(response))
}
