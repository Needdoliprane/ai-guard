//! Multi-effect GuardPort v1 policy engine and per-tenant configuration.
//!
//! Evaluates all 10 `EffectsClass` categories (`local_write`, `process_exec`,
//! `terminal_input`, `git_local_write`, `git_remote`, `connector_read`,
//! `connector_write`, `browser_action`, `model_dispatch`, `network_egress`)
//! plus `local_read`, with anti-SSRF network checks, strict path scoping,
//! model locality enforcement, and deterministic JCS policy digests.

use crate::guard_v1::{
    DOMAIN_POLICY_DIGEST_V1, MIN_HMAC_KEY_BYTES, jcs,
    wire::{
        ApprovalResolutionV1_1, GuardEvaluateRequestV1, GuardEvaluateRequestV1_1, ReasonEntryV1_1,
        WireGuardDecision, WireValidationError, check_no_sensitive_text, is_valid_action_kind,
        validate_attributes, validate_non_empty_wire_field,
    },
};
use crate::policy::Policy;
use crate::redaction::Redactor;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
};

pub const DEFAULT_SERVER_BUDGET_MS: u64 = 1_800;
pub const DEFAULT_JEV_MAX_TIMEOUT_MS: u64 = 4_500;
pub const DEFAULT_ALLOW_TTL_MS: u64 = 60_000;
pub const MAX_ALLOW_TTL_MS: u64 = 300_000;
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 300_000;
pub const DEFAULT_RATE_LIMIT_PER_SEC: u32 = 200;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardProfileMode {
    #[default]
    Strict,
    Review,
    Permissive,
}

impl GuardProfileMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Review => "review",
            Self::Permissive => "permissive",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JevFailurePolicy {
    #[default]
    Unavailable,
    RequireApproval,
}

/// Multi-effect policy rules for one tenant on `/v1/*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardV1PolicyRules {
    #[serde(default = "default_policy_revision")]
    pub policy_revision: u64,
    #[serde(default)]
    pub profile: GuardProfileMode,
    #[serde(default = "default_workspace_roots")]
    pub allowed_workspace_roots: Vec<String>,
    #[serde(default = "default_denied_paths")]
    pub denied_paths: Vec<String>,
    #[serde(default = "default_allowed_executables")]
    pub allowed_executables: Vec<String>,
    #[serde(default = "default_denied_executables")]
    pub denied_executables: Vec<String>,
    #[serde(default)]
    pub allowed_connectors: Vec<String>,
    #[serde(default)]
    pub denied_connectors: Vec<String>,
    #[serde(default)]
    pub allowed_egress_hosts: Vec<String>,
    #[serde(default)]
    pub denied_egress_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_model_providers: Vec<String>,
    #[serde(default)]
    pub model_local_only: bool,
    #[serde(default = "default_allow_ttl_ms")]
    pub default_allow_ttl_ms: u64,
    #[serde(default = "default_approval_ttl_ms")]
    pub default_approval_ttl_ms: u64,
    #[serde(default = "default_server_budget_ms")]
    pub default_server_budget_ms: u64,
    #[serde(default = "default_jev_max_timeout_ms")]
    pub jev_max_timeout_ms: u64,
    #[serde(default)]
    pub jev_fail_mode: JevFailurePolicy,
    #[serde(default = "default_rate_limit")]
    pub max_requests_per_second: u32,
    #[serde(default)]
    pub external_admin_url: Option<String>,
}

const fn default_policy_revision() -> u64 {
    1
}
const fn default_allow_ttl_ms() -> u64 {
    DEFAULT_ALLOW_TTL_MS
}
const fn default_approval_ttl_ms() -> u64 {
    DEFAULT_APPROVAL_TTL_MS
}
const fn default_server_budget_ms() -> u64 {
    DEFAULT_SERVER_BUDGET_MS
}
const fn default_jev_max_timeout_ms() -> u64 {
    DEFAULT_JEV_MAX_TIMEOUT_MS
}
const fn default_rate_limit() -> u32 {
    DEFAULT_RATE_LIMIT_PER_SEC
}

fn default_workspace_roots() -> Vec<String> {
    vec!["/workspace".into()]
}

fn default_denied_paths() -> Vec<String> {
    [
        "/.ssh",
        "/.aws",
        "/.gnupg",
        "/.kube",
        "/.docker/config.json",
        ".env",
        ".envrc",
        "/etc",
        "/proc",
        "/sys",
        "/root",
        "/var/run/docker.sock",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_allowed_executables() -> Vec<String> {
    [
        "cargo", "rustc", "rustfmt", "git", "rg", "ls", "cat", "pwd", "id", "echo", "printf",
        "grep", "wc", "sort", "uniq", "head", "tail", "diff", "npm", "npx", "node", "pytest",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_denied_executables() -> Vec<String> {
    [
        "sudo", "su", "doas", "chmod", "chown", "mkfs", "dd", "mount", "umount", "nsenter",
        "unshare", "chroot", "docker", "podman", "kubectl", "reboot", "shutdown", "nc", "ncat",
        "socat",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

impl Default for GuardV1PolicyRules {
    fn default() -> Self {
        Self {
            policy_revision: default_policy_revision(),
            profile: GuardProfileMode::Strict,
            allowed_workspace_roots: default_workspace_roots(),
            denied_paths: default_denied_paths(),
            allowed_executables: default_allowed_executables(),
            denied_executables: default_denied_executables(),
            allowed_connectors: Vec::new(),
            denied_connectors: Vec::new(),
            allowed_egress_hosts: Vec::new(),
            denied_egress_hosts: Vec::new(),
            allowed_model_providers: Vec::new(),
            model_local_only: false,
            default_allow_ttl_ms: default_allow_ttl_ms(),
            default_approval_ttl_ms: default_approval_ttl_ms(),
            default_server_budget_ms: default_server_budget_ms(),
            jev_max_timeout_ms: default_jev_max_timeout_ms(),
            jev_fail_mode: JevFailurePolicy::Unavailable,
            max_requests_per_second: default_rate_limit(),
            external_admin_url: None,
        }
    }
}

impl GuardV1PolicyRules {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=jcs::MAX_SAFE_INTEGER).contains(&self.policy_revision),
            "policy_revision must be a positive, exact JCS integer"
        );
        ensure!(
            self.default_allow_ttl_ms > 0 && self.default_allow_ttl_ms <= MAX_ALLOW_TTL_MS,
            "default_allow_ttl_ms must be in 1..={MAX_ALLOW_TTL_MS}"
        );
        ensure!(
            (1..=jcs::MAX_SAFE_INTEGER).contains(&self.default_approval_ttl_ms),
            "default_approval_ttl_ms must be a positive, exact JCS integer"
        );
        ensure!(
            (100..=60_000).contains(&self.default_server_budget_ms),
            "default_server_budget_ms must be in 100..=60000"
        );
        ensure!(
            (200..=60_000).contains(&self.jev_max_timeout_ms),
            "jev_max_timeout_ms must be in 200..=60000"
        );
        ensure!(
            self.max_requests_per_second >= 1,
            "max_requests_per_second must be >= 1"
        );
        if let Some(url) = &self.external_admin_url {
            let parsed = reqwest::Url::parse(url).context("invalid external_admin_url")?;
            ensure!(
                parsed.scheme() == "https"
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none(),
                "external_admin_url must be clean https:// without userinfo, query, or fragment"
            );
        }
        Ok(())
    }

    pub fn policy_digest(&self) -> Result<String> {
        jcs::domain_jcs_sha256_prefixed(DOMAIN_POLICY_DIGEST_V1, self)
    }
}

/// Per-tenant GuardPort v1 runtime configuration (HMAC key, optional machine tokens,
/// mTLS binding, policy rules).
#[derive(Clone, Default)]
pub struct GuardV1TenantConfig {
    pub hmac_key: Option<Vec<u8>>,
    /// Optional explicit GuardPort v1 machine tokens (used when gateway runs in
    /// `owned_sources` mode without legacy shared tokens).
    pub runner_token: Option<String>,
    pub viewer_token: Option<String>,
    /// Allowed client certificate identities when mTLS is active:
    /// exact DNS SAN, URI SAN, Subject CN, or `sha256:<64hex>` leaf cert digest.
    pub mtls_allowed_identities: Vec<String>,
    pub rules: GuardV1PolicyRules,
}

impl GuardV1TenantConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(key) = &self.hmac_key {
            ensure!(
                key.len() >= MIN_HMAC_KEY_BYTES,
                "GuardPort v1 HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes"
            );
        }
        for tok in [&self.runner_token, &self.viewer_token]
            .into_iter()
            .flatten()
        {
            ensure!(
                !tok.is_empty() && tok.len() <= 4096 && !tok.chars().any(char::is_whitespace),
                "invalid GuardPort v1 machine token"
            );
        }
        if let (Some(r), Some(v)) = (&self.runner_token, &self.viewer_token) {
            ensure!(r != v, "runner_token and viewer_token must be distinct");
        }
        for id in &self.mtls_allowed_identities {
            ensure!(
                !id.trim().is_empty() && !id.chars().any(char::is_control),
                "invalid mTLS identity binding"
            );
        }
        self.rules.validate()
    }
}

/// Gateway-wide GuardPort v1 configuration.
#[derive(Clone, Default)]
pub struct GuardV1Config {
    pub default_tenant: GuardV1TenantConfig,
    pub tenants: BTreeMap<String, GuardV1TenantConfig>,
    pub path_prefix: Option<String>,
}

impl GuardV1Config {
    pub fn for_tenant(&self, tenant_id: &str) -> &GuardV1TenantConfig {
        self.tenants.get(tenant_id).unwrap_or(&self.default_tenant)
    }

    pub fn with_tenant(mut self, tenant_id: impl Into<String>, cfg: GuardV1TenantConfig) -> Self {
        self.tenants.insert(tenant_id.into(), cfg);
        self
    }

    pub fn with_default_hmac_key(mut self, key: Vec<u8>) -> Result<Self> {
        ensure!(
            key.len() >= MIN_HMAC_KEY_BYTES,
            "HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes"
        );
        self.default_tenant.hmac_key = Some(key);
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        self.default_tenant.validate()?;
        for (tenant, cfg) in &self.tenants {
            crate::tenancy::validate_tenant_id(tenant)?;
            cfg.validate()?;
        }
        if let Some(prefix) = &self.path_prefix {
            ensure!(
                prefix.starts_with('/')
                    && !prefix.ends_with('/')
                    && prefix.len() > 1
                    && prefix.len() <= 128
                    && !prefix.contains("..")
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_')),
                "invalid guard_v1 path_prefix"
            );
        }
        Ok(())
    }

    /// Collect all configured HMAC keys and machine tokens for redaction.
    pub fn redaction_secrets(&self) -> Vec<String> {
        let mut secrets = Vec::new();
        let mut push_tenant = |cfg: &GuardV1TenantConfig| {
            if let Some(bytes) = &cfg.hmac_key
                && let Ok(text) = std::str::from_utf8(bytes)
                && text.len() >= 4
            {
                secrets.push(text.to_owned());
            }
            if let Some(t) = &cfg.runner_token {
                secrets.push(t.clone());
            }
            if let Some(t) = &cfg.viewer_token {
                secrets.push(t.clone());
            }
        };
        push_tenant(&self.default_tenant);
        for cfg in self.tenants.values() {
            push_tenant(cfg);
        }
        secrets
    }

    /// Load configuration from a private JSON file (`--guard-v1-config`).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let bytes = crate::control_fs::read_trusted_projected_file(path, 256 * 1024)
            .with_context(|| format!("cannot read guard_v1 config {}", path.display()))?;
        let val = crate::json::decode_unique(&bytes, 16)
            .context("guard_v1 config JSON invalid or contains duplicate keys")?;
        let wire: GuardV1ConfigFile =
            serde_json::from_value(val).context("guard_v1 config schema invalid")?;
        let mut cfg = Self {
            default_tenant: wire.default_tenant.into_runtime()?,
            tenants: BTreeMap::new(),
            path_prefix: wire.path_prefix,
        };
        for (tenant_id, t_wire) in wire.tenants {
            cfg.tenants.insert(tenant_id, t_wire.into_runtime()?);
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardV1ConfigFile {
    #[serde(default)]
    path_prefix: Option<String>,
    #[serde(default)]
    default_tenant: GuardV1TenantConfigFile,
    #[serde(default)]
    tenants: BTreeMap<String, GuardV1TenantConfigFile>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardV1TenantConfigFile {
    #[serde(default)]
    hmac_key_file: Option<std::path::PathBuf>,
    #[serde(default)]
    runner_token_file: Option<std::path::PathBuf>,
    #[serde(default)]
    viewer_token_file: Option<std::path::PathBuf>,
    #[serde(default)]
    mtls_allowed_identities: Vec<String>,
    #[serde(default)]
    rules: GuardV1PolicyRules,
}

impl GuardV1TenantConfigFile {
    fn read_token_file(path: &Path) -> Result<String> {
        let raw = crate::control_fs::read_trusted_projected_file(path, 4096)
            .with_context(|| format!("cannot read GuardPort v1 token file {}", path.display()))?;
        let text = std::str::from_utf8(&raw)
            .context("GuardPort v1 token file must be UTF-8")?
            .trim()
            .to_owned();
        ensure!(!text.is_empty(), "GuardPort v1 token file is empty");
        Ok(text)
    }

    fn into_runtime(self) -> Result<GuardV1TenantConfig> {
        let hmac_key = match self.hmac_key_file {
            Some(path) => {
                let raw = crate::control_fs::read_trusted_projected_file(&path, 4096)
                    .with_context(|| format!("cannot read HMAC key file {}", path.display()))?;
                let trimmed = std::str::from_utf8(&raw)
                    .map(|s| s.trim_end_matches(['\r', '\n']).as_bytes().to_vec())
                    .unwrap_or(raw);
                Some(trimmed)
            }
            None => None,
        };
        let runner_token = self
            .runner_token_file
            .as_deref()
            .map(Self::read_token_file)
            .transpose()?;
        let viewer_token = self
            .viewer_token_file
            .as_deref()
            .map(Self::read_token_file)
            .transpose()?;
        let cfg = GuardV1TenantConfig {
            hmac_key,
            runner_token,
            viewer_token,
            mtls_allowed_identities: self.mtls_allowed_identities,
            rules: self.rules,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Normalized evaluation input shared by both `unleash.guard.v1` and `unleash.guard.v1.1`.
#[derive(Clone, Debug)]
pub struct NormalizedEvaluateInput {
    pub request_id: String,
    pub authorization_evaluation_id: String,
    pub action_id: String,
    pub action_kind: String,
    pub verb: String,
    pub subject_kind: String,
    pub principal_id: String,
    pub cause_ref: String,
    pub invocation_id: Option<String>,
    pub replay_worker_id: Option<String>,
    pub agent_id: Option<String>,
    pub mission_id: Option<String>,
    pub role_id: Option<String>,
    pub role_version: Option<u64>,
    pub skill_id: Option<String>,
    pub skill_version: Option<u64>,
    pub target_scope: String,
    pub project_id: Option<String>,
    pub resources: Vec<String>,
    pub resource_count: u64,
    pub policy_digest: String,
    pub intent_digest: String,
    pub action_deadline_ms: i64,
    pub isolation_mode: String,
    pub require_process_confinement: bool,
    pub required_capabilities: Vec<String>,
    pub approval_resolution: Option<ApprovalResolutionV1_1>,
    pub attributes: BTreeMap<String, String>,
    pub canonical_request_hash: String,
}

impl NormalizedEvaluateInput {
    pub fn from_v1(
        req: &GuardEvaluateRequestV1,
        redactor: &Redactor,
    ) -> Result<Self, WireValidationError> {
        validate_non_empty_wire_field(&req.schema_version, 512)?;
        validate_non_empty_wire_field(&req.request_id, 512)?;
        validate_non_empty_wire_field(&req.action_id, 512)?;
        validate_non_empty_wire_field(&req.action_kind, 512)?;
        validate_non_empty_wire_field(&req.target_scope, 4_096)?;
        validate_non_empty_wire_field(&req.policy_digest, 512)?;
        validate_non_empty_wire_field(&req.intent_digest, 512)?;
        if !is_valid_action_kind(&req.action_kind) {
            return Err(WireValidationError::InvalidRequest(
                "unknown or unsupported action_kind",
            ));
        }
        check_no_sensitive_text(&req.action_kind, redactor)?;
        check_no_sensitive_text(&req.target_scope, redactor)?;
        check_no_sensitive_text(&req.policy_digest, redactor)?;
        check_no_sensitive_text(&req.intent_digest, redactor)?;
        validate_attributes(&req.attributes, redactor)?;

        let eval_id = req
            .attributes
            .get("evaluation_id")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .ok_or(WireValidationError::InvalidRequest(
                "missing required attribute evaluation_id",
            ))?;
        let verb = req
            .attributes
            .get("verb")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .ok_or(WireValidationError::InvalidRequest(
                "missing required attribute verb",
            ))?;
        let subject_kind = req
            .attributes
            .get("subject_kind")
            .cloned()
            .filter(|s| matches!(s.as_str(), "invocation" | "replay" | "control_plane"))
            .ok_or(WireValidationError::InvalidRequest(
                "missing or invalid attribute subject_kind",
            ))?;
        let principal_id = req
            .attributes
            .get("principal_id")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .ok_or(WireValidationError::InvalidRequest(
                "missing required attribute principal_id",
            ))?;
        let cause_ref = req
            .attributes
            .get("cause_ref")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .ok_or(WireValidationError::InvalidRequest(
                "missing required attribute cause_ref",
            ))?;
        let action_deadline_ms = req
            .attributes
            .get("action_deadline_ms")
            .ok_or(WireValidationError::InvalidDeadline(
                "missing action_deadline_ms attribute",
            ))?
            .parse::<i64>()
            .map_err(|_| WireValidationError::InvalidDeadline("invalid action_deadline_ms"))?;
        if action_deadline_ms <= 0 {
            return Err(WireValidationError::InvalidDeadline(
                "action_deadline_ms must be > 0",
            ));
        }
        let isolation_mode = req
            .attributes
            .get("isolation_mode")
            .cloned()
            .filter(|s| matches!(s.as_str(), "standard" | "strict"))
            .ok_or(WireValidationError::InvalidRequest(
                "missing or invalid attribute isolation_mode",
            ))?;
        let resource_count = req
            .attributes
            .get("resource_count")
            .ok_or(WireValidationError::InvalidRequest(
                "missing required attribute resource_count",
            ))?
            .parse::<u64>()
            .map_err(|_| WireValidationError::InvalidRequest("invalid resource_count"))?;

        let agent_id = req.attributes.get("agent_id").cloned();
        if matches!(subject_kind.as_str(), "replay" | "control_plane") && agent_id.is_some() {
            return Err(WireValidationError::InvalidRequest(
                "agent_id is forbidden for replay or control_plane subjects",
            ));
        }
        let mission_id = req.attributes.get("mission_id").cloned();
        let role_id = req.attributes.get("role_id").cloned();
        let role_version = match req.attributes.get("role_version") {
            Some(v) => Some(
                v.parse::<u64>()
                    .map_err(|_| WireValidationError::InvalidRequest("invalid role_version"))?,
            ),
            None => None,
        };
        let skill_id = req.attributes.get("skill_id").cloned();
        let skill_version = match req.attributes.get("skill_version") {
            Some(v) => Some(
                v.parse::<u64>()
                    .map_err(|_| WireValidationError::InvalidRequest("invalid skill_version"))?,
            ),
            None => None,
        };
        let invocation_id = req
            .attributes
            .get("invocation_id")
            .cloned()
            .or_else(|| cause_ref.strip_prefix("invocation:").map(str::to_owned));
        let replay_worker_id = req
            .attributes
            .get("replay_worker_id")
            .cloned()
            .or_else(|| cause_ref.strip_prefix("replay_worker:").map(str::to_owned));

        // Collect resource_ref_0..N in deterministic numeric order.
        let mut numbered: Vec<(usize, String)> = Vec::new();
        for (k, v) in &req.attributes {
            if let Some(idx_str) = k.strip_prefix("resource_ref_")
                && let Ok(idx) = idx_str.parse::<usize>()
            {
                numbered.push((idx, v.clone()));
            }
        }
        numbered.sort_by_key(|(idx, _)| *idx);
        let resources: Vec<String> = numbered.into_iter().map(|(_, v)| v).collect();

        // Optional Phase 2 approval fields encoded in v1 attributes.
        let approval_resolution = parse_v1_approval_attributes(&req.attributes)?;

        let semantic = serde_json::json!({
            "action_id": req.action_id,
            "action_kind": req.action_kind,
            "target_scope": req.target_scope,
            "policy_digest": req.policy_digest,
            "intent_digest": req.intent_digest,
            "attributes": req.attributes,
        });
        let canonical_request_hash = jcs::domain_jcs_sha256_prefixed(
            crate::guard_v1::DOMAIN_CANONICAL_REQUEST_V1,
            &semantic,
        )
        .map_err(|_| WireValidationError::InvalidRequest("canonical request hashing failed"))?;

        Ok(Self {
            request_id: req.request_id.clone(),
            authorization_evaluation_id: eval_id,
            action_id: req.action_id.clone(),
            action_kind: req.action_kind.clone(),
            verb,
            subject_kind,
            principal_id,
            cause_ref,
            invocation_id,
            replay_worker_id,
            agent_id,
            mission_id,
            role_id,
            role_version,
            skill_id,
            skill_version,
            project_id: parse_project_from_target_scope(&req.target_scope),
            target_scope: req.target_scope.clone(),
            resources,
            resource_count,
            policy_digest: req.policy_digest.clone(),
            intent_digest: req.intent_digest.clone(),
            action_deadline_ms,
            isolation_mode: isolation_mode.clone(),
            require_process_confinement: isolation_mode == "strict",
            required_capabilities: Vec::new(),
            approval_resolution,
            attributes: req.attributes.clone(),
            canonical_request_hash,
        })
    }

    pub fn from_v1_1(
        req: &GuardEvaluateRequestV1_1,
        redactor: &Redactor,
    ) -> Result<Self, WireValidationError> {
        validate_non_empty_wire_field(&req.schema_version, 512)?;
        validate_non_empty_wire_field(&req.request_id, 512)?;
        validate_non_empty_wire_field(&req.authorization_evaluation_id, 512)?;
        validate_non_empty_wire_field(&req.action_id, 512)?;
        validate_non_empty_wire_field(&req.action_kind, 512)?;
        validate_non_empty_wire_field(&req.verb, 128)?;
        validate_non_empty_wire_field(&req.target_scope, 4_096)?;
        validate_non_empty_wire_field(&req.policy_digest, 512)?;
        validate_non_empty_wire_field(&req.intent_digest, 512)?;
        validate_non_empty_wire_field(&req.subject.principal_id, 512)?;
        validate_non_empty_wire_field(&req.subject.cause_ref, 512)?;
        if !is_valid_action_kind(&req.action_kind) {
            return Err(WireValidationError::InvalidRequest(
                "unknown or unsupported action_kind",
            ));
        }
        if !matches!(
            req.subject.kind.as_str(),
            "invocation" | "replay" | "control_plane"
        ) {
            return Err(WireValidationError::InvalidRequest("invalid subject.kind"));
        }
        if matches!(req.subject.kind.as_str(), "replay" | "control_plane")
            && req.subject.agent_id.is_some()
        {
            return Err(WireValidationError::InvalidRequest(
                "agent_id is forbidden for replay or control_plane subjects",
            ));
        }
        if req.action_deadline_ms <= 0 {
            return Err(WireValidationError::InvalidDeadline(
                "action_deadline_ms must be > 0",
            ));
        }
        if !matches!(
            req.isolation_requirements.mode.as_str(),
            "standard" | "strict"
        ) {
            return Err(WireValidationError::InvalidRequest(
                "invalid isolation_requirements.mode",
            ));
        }
        if req.resources.len() > 64 {
            return Err(WireValidationError::InvalidRequest(
                "resources array exceeds limit (64)",
            ));
        }
        check_no_sensitive_text(&req.verb, redactor)?;
        check_no_sensitive_text(&req.target_scope, redactor)?;
        check_no_sensitive_text(&req.subject.principal_id, redactor)?;
        check_no_sensitive_text(&req.subject.cause_ref, redactor)?;
        check_no_sensitive_text(&req.subject.canonical_key, redactor)?;
        for r in &req.resources {
            check_no_sensitive_text(r, redactor)?;
        }
        validate_attributes(&req.attributes, redactor)?;
        if let Some(approval) = &req.approval_resolution {
            validate_approval_resolution(approval, redactor)?;
        }

        let semantic = serde_json::json!({
            "authorization_evaluation_id": req.authorization_evaluation_id,
            "action_id": req.action_id,
            "action_kind": req.action_kind,
            "verb": req.verb,
            "subject": req.subject,
            "target_scope": req.target_scope,
            "resources": req.resources,
            "resource_count": req.resource_count,
            "policy_digest": req.policy_digest,
            "intent_digest": req.intent_digest,
            "action_deadline_ms": req.action_deadline_ms,
            "isolation_requirements": req.isolation_requirements,
            "approval_resolution": req.approval_resolution,
            "attributes": req.attributes,
        });
        let canonical_request_hash = jcs::domain_jcs_sha256_prefixed(
            crate::guard_v1::DOMAIN_CANONICAL_REQUEST_V1,
            &semantic,
        )
        .map_err(|_| WireValidationError::InvalidRequest("canonical request hashing failed"))?;

        Ok(Self {
            request_id: req.request_id.clone(),
            authorization_evaluation_id: req.authorization_evaluation_id.clone(),
            action_id: req.action_id.clone(),
            action_kind: req.action_kind.clone(),
            verb: req.verb.clone(),
            subject_kind: req.subject.kind.clone(),
            principal_id: req.subject.principal_id.clone(),
            cause_ref: req.subject.cause_ref.clone(),
            invocation_id: req.subject.invocation_id.clone().or_else(|| {
                req.subject
                    .cause_ref
                    .strip_prefix("invocation:")
                    .map(str::to_owned)
            }),
            replay_worker_id: req.subject.replay_worker_id.clone().or_else(|| {
                req.subject
                    .cause_ref
                    .strip_prefix("replay_worker:")
                    .map(str::to_owned)
            }),
            agent_id: req.subject.agent_id.clone(),
            mission_id: req.subject.mission_id.clone(),
            role_id: req.subject.role_id.clone(),
            role_version: req.subject.role_version,
            skill_id: req.attributes.get("skill_id").cloned(),
            skill_version: req
                .attributes
                .get("skill_version")
                .and_then(|s| s.parse::<u64>().ok()),
            project_id: parse_project_from_target_scope(&req.target_scope),
            target_scope: req.target_scope.clone(),
            resources: req.resources.clone(),
            resource_count: req.resource_count,
            policy_digest: req.policy_digest.clone(),
            intent_digest: req.intent_digest.clone(),
            action_deadline_ms: req.action_deadline_ms,
            isolation_mode: req.isolation_requirements.mode.clone(),
            require_process_confinement: req.isolation_requirements.require_process_confinement,
            required_capabilities: req.isolation_requirements.required_capabilities.clone(),
            approval_resolution: req.approval_resolution.clone(),
            attributes: req.attributes.clone(),
            canonical_request_hash,
        })
    }

    /// Collect all canonical subject keys (`agent:...`, `principal:...`, `invocation:...`,
    /// `replay_worker:...`, `role:<id>@<ver>`, `skill:<id>@<ver>`) for revocation checks.
    pub fn subject_keys_for_revocation(&self) -> Vec<String> {
        let mut keys = BTreeSet::new();
        keys.insert(format!("principal:{}", self.principal_id));
        if let Some(agent) = &self.agent_id {
            keys.insert(format!("agent:{agent}"));
        }
        if self.subject_kind == "invocation"
            && let Some(inv) = &self.invocation_id
        {
            keys.insert(format!("invocation:{inv}"));
        }
        if self.subject_kind == "replay"
            && let Some(rw) = &self.replay_worker_id
        {
            keys.insert(format!("replay_worker:{rw}"));
        }
        if self.cause_ref.starts_with("invocation:")
            || self.cause_ref.starts_with("replay_worker:")
            || self.cause_ref.starts_with("control_plane:")
        {
            keys.insert(self.cause_ref.clone());
        }
        if let (Some(role_id), Some(role_ver)) = (&self.role_id, self.role_version) {
            keys.insert(format!("role:{role_id}@{role_ver}"));
        }
        if let (Some(skill_id), Some(skill_ver)) = (&self.skill_id, self.skill_version) {
            keys.insert(format!("skill:{skill_id}@{skill_ver}"));
        }
        keys.into_iter().collect()
    }
}

fn validate_approval_resolution(
    approval: &ApprovalResolutionV1_1,
    redactor: &Redactor,
) -> Result<(), WireValidationError> {
    validate_non_empty_wire_field(&approval.approval_id, 512)?;
    validate_non_empty_wire_field(&approval.previous_evaluation_id, 512)?;
    validate_non_empty_wire_field(&approval.actor_id, 512)?;
    validate_non_empty_wire_field(&approval.approval_digest, 512)?;
    if !matches!(approval.decision.as_str(), "approved" | "denied") {
        return Err(WireValidationError::InvalidRequest(
            "approval_resolution.decision must be approved or denied",
        ));
    }
    if approval.decided_at_ms <= 0 {
        return Err(WireValidationError::InvalidRequest(
            "approval_resolution.decided_at_ms must be > 0",
        ));
    }
    check_no_sensitive_text(&approval.actor_id, redactor)?;
    if let Some(note) = &approval.note {
        check_no_sensitive_text(note, redactor)?;
    }
    Ok(())
}

fn parse_v1_approval_attributes(
    attrs: &BTreeMap<String, String>,
) -> Result<Option<ApprovalResolutionV1_1>, WireValidationError> {
    let any = attrs.contains_key("previous_evaluation_id")
        || attrs.contains_key("approval_id")
        || attrs.contains_key("approval_decision")
        || attrs.contains_key("approval_actor_id")
        || attrs.contains_key("approval_digest");
    if !any {
        return Ok(None);
    }
    let previous_evaluation_id = attrs
        .get("previous_evaluation_id")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .ok_or(WireValidationError::InvalidRequest(
            "missing previous_evaluation_id for phase 2 approval",
        ))?;
    let approval_id = attrs
        .get("approval_id")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .ok_or(WireValidationError::InvalidRequest(
            "missing approval_id for phase 2 approval",
        ))?;
    let decision = attrs
        .get("approval_decision")
        .cloned()
        .filter(|s| matches!(s.as_str(), "approved" | "denied"))
        .ok_or(WireValidationError::InvalidRequest(
            "invalid approval_decision for phase 2 approval",
        ))?;
    let actor_id = attrs
        .get("approval_actor_id")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .ok_or(WireValidationError::InvalidRequest(
            "missing approval_actor_id for phase 2 approval",
        ))?;
    let approval_digest = attrs
        .get("approval_digest")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .ok_or(WireValidationError::InvalidRequest(
            "missing approval_digest for phase 2 approval",
        ))?;
    let decided_at_ms = match attrs.get("approval_decided_at_ms") {
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|_| WireValidationError::InvalidRequest("invalid approval_decided_at_ms"))?,
        None => 1,
    };
    if decided_at_ms <= 0 {
        return Err(WireValidationError::InvalidRequest(
            "approval_decided_at_ms must be > 0",
        ));
    }
    Ok(Some(ApprovalResolutionV1_1 {
        approval_id,
        previous_evaluation_id,
        decision,
        actor_id,
        decided_at_ms,
        note: attrs.get("approval_note").cloned(),
        approval_digest,
    }))
}

pub fn parse_project_from_target_scope(target_scope: &str) -> Option<String> {
    let first = target_scope.split('|').next()?;
    let pid = first.strip_prefix("project:")?.trim();
    (!pid.is_empty()).then(|| pid.to_owned())
}

/// Output of static multi-effect policy evaluation.
#[derive(Clone, Debug)]
pub struct StaticEvaluationOutcome {
    pub decision: WireGuardDecision,
    pub reason_code: &'static str,
    pub reason_message: String,
    pub reasons: Vec<ReasonEntryV1_1>,
    pub consult_jev: bool,
}

impl StaticEvaluationOutcome {
    fn allow(code: &'static str, msg: impl Into<String>) -> Self {
        let message = msg.into();
        Self {
            decision: WireGuardDecision::Allow,
            reason_code: code,
            reason_message: message.clone(),
            reasons: vec![ReasonEntryV1_1 {
                code: code.into(),
                message,
                source: "policy".into(),
            }],
            consult_jev: false,
        }
    }

    fn deny(code: &'static str, msg: impl Into<String>, source: &str) -> Self {
        let message = msg.into();
        Self {
            decision: WireGuardDecision::Deny,
            reason_code: code,
            reason_message: message.clone(),
            reasons: vec![ReasonEntryV1_1 {
                code: code.into(),
                message,
                source: source.into(),
            }],
            consult_jev: false,
        }
    }

    fn require_approval(code: &'static str, msg: impl Into<String>, consult_jev: bool) -> Self {
        let message = msg.into();
        Self {
            decision: WireGuardDecision::RequireApproval,
            reason_code: code,
            reason_message: message.clone(),
            reasons: vec![ReasonEntryV1_1 {
                code: code.into(),
                message,
                source: "policy".into(),
            }],
            consult_jev,
        }
    }
}

/// Evaluate the static GuardPort v1 policy across all 10 `EffectsClass` + `local_read`.
pub fn evaluate_static(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    base_policy: &Policy,
    now_ms: i64,
) -> StaticEvaluationOutcome {
    if input.action_deadline_ms <= now_ms {
        return StaticEvaluationOutcome::deny(
            "DEADLINE_EXPIRED",
            "Échéance de l'action dépassée avant évaluation.",
            "deadline",
        );
    }

    // Truncated resources in strict mode cannot be silently auto-allowed.
    if (input.resources.len() as u64) < input.resource_count
        && input.isolation_mode == "strict"
        && input.action_kind != "local_read"
    {
        return StaticEvaluationOutcome::require_approval(
            "TRUNCATED_RESOURCES_REVIEW",
            "Liste de ressources tronquée en mode strict : approbation requise.",
            false,
        );
    }

    match input.action_kind.as_str() {
        "local_read" => {
            if let Some(bad) = first_denied_path(&input.resources, &rules.denied_paths) {
                return StaticEvaluationOutcome::deny(
                    "POLICY_DENY_RESOURCE",
                    format!("Lecture interdite sur chemin sensible ({bad})."),
                    "policy",
                );
            }
            StaticEvaluationOutcome::allow(
                "POLICY_ALLOW",
                "Lecture locale autorisée par la politique.",
            )
        }
        "local_write" => evaluate_local_write(input, rules),
        "process_exec" => evaluate_process_exec(input, rules, base_policy),
        "terminal_input" => evaluate_terminal_input(input, rules),
        "git_local_write" => evaluate_git_local_write(input, rules),
        "git_remote" => evaluate_git_remote(input, rules),
        "connector_read" => evaluate_connector_read(input, rules),
        "connector_write" => evaluate_connector_write(input, rules),
        "browser_action" => evaluate_browser_action(input, rules),
        "model_dispatch" => evaluate_model_dispatch(input, rules),
        "network_egress" => evaluate_network_egress(input, rules),
        _ => StaticEvaluationOutcome::deny(
            "POLICY_DENY_ACTION_CLASS",
            "Classe d'effet non autorisée.",
            "policy",
        ),
    }
}

fn path_resources(resources: &[String]) -> Vec<&str> {
    resources
        .iter()
        .filter_map(|r| r.strip_prefix("path:"))
        .collect()
}

fn has_path_traversal(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..") || path.contains('\\') || path.contains('\0')
}

fn first_denied_path<'a>(resources: &'a [String], denied: &[String]) -> Option<&'a str> {
    for raw in path_resources(resources) {
        if has_path_traversal(raw) {
            return Some(raw);
        }
        let lower = raw.to_ascii_lowercase();
        for pat in denied {
            let pat_lower = pat.to_ascii_lowercase();
            if pat_lower.starts_with('/') {
                if lower == pat_lower
                    || lower.starts_with(&format!("{pat_lower}/"))
                    || lower.contains(&format!("{pat_lower}/"))
                    || lower.ends_with(&pat_lower)
                {
                    return Some(raw);
                }
            } else if lower
                .split('/')
                .any(|seg| seg == pat_lower || (pat_lower == ".env" && seg.starts_with(".env.")))
            {
                return Some(raw);
            }
        }
    }
    None
}

fn path_within_allowed_roots(path: &str, roots: &[String]) -> bool {
    if has_path_traversal(path) {
        return false;
    }
    if roots.is_empty() {
        return true;
    }
    roots.iter().any(|root| {
        let root = root.trim_end_matches('/');
        if root.is_empty() {
            return false;
        }
        path == root || path.starts_with(&format!("{root}/"))
    })
}

fn evaluate_local_write(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    if let Some(bad) = first_denied_path(&input.resources, &rules.denied_paths) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            format!("Écriture refusée sur chemin sensible ou traversal ({bad})."),
            "policy",
        );
    }
    let paths = path_resources(&input.resources);
    if !paths.is_empty()
        && paths
            .iter()
            .any(|p| !path_within_allowed_roots(p, &rules.allowed_workspace_roots))
    {
        return match rules.profile {
            GuardProfileMode::Strict => StaticEvaluationOutcome::require_approval(
                "POLICY_APPROVAL_REQUIRED",
                "Écriture hors racine projet autorisée : approbation opérateur requise.",
                true,
            ),
            GuardProfileMode::Review => StaticEvaluationOutcome::require_approval(
                "POLICY_APPROVAL_REQUIRED",
                "Écriture hors racine projet en mode revue.",
                true,
            ),
            GuardProfileMode::Permissive => StaticEvaluationOutcome::allow(
                "POLICY_ALLOW",
                "Écriture locale autorisée en profil permissif.",
            ),
        };
    }
    if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
        return StaticEvaluationOutcome::require_approval(
            "ISOLATION_REVIEW_REQUIRED",
            "Écriture locale en confinement standard sous politique stricte : approbation requise.",
            false,
        );
    }
    StaticEvaluationOutcome::allow(
        "POLICY_ALLOW",
        "Écriture locale dans le périmètre projet autorisée.",
    )
}

fn evaluate_process_exec(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    base_policy: &Policy,
) -> StaticEvaluationOutcome {
    if let Some(bad) = first_denied_path(&input.resources, &rules.denied_paths) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            format!("Exécution visant un chemin sensible refusée ({bad})."),
            "policy",
        );
    }
    // Extract candidate executable from path resources or attributes["executable"]/["command"].
    let candidate = input
        .attributes
        .get("executable")
        .or_else(|| input.attributes.get("command"))
        .map(String::as_str)
        .or_else(|| path_resources(&input.resources).into_iter().next());

    if let Some(exec_raw) = candidate {
        let base = Path::new(exec_raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(exec_raw)
            .to_ascii_lowercase();
        let denied_in_rules = rules
            .denied_executables
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&base));
        let denied_in_base = base_policy
            .denied_executables
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&base));
        if denied_in_rules || denied_in_base {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_EXECUTABLE",
                format!("Exécutable interdit par la politique ({base})."),
                "policy",
            );
        }
        if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_ISOLATION",
                "Exécution de processus refusée sans confinement strict.",
                "policy",
            );
        }
        let allowed_in_rules = rules
            .allowed_executables
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&base));
        let allowed_in_base = base_policy.allowed_argv.iter().any(|argv| {
            argv.first().is_some_and(|first| {
                Path::new(first)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(&base))
            })
        });
        if allowed_in_rules || allowed_in_base {
            return StaticEvaluationOutcome::allow(
                "POLICY_ALLOW",
                format!("Exécution confinée autorisée ({base})."),
            );
        }
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            format!(
                "Exécutable hors liste blanche ({base}) : approbation ou arbitrage Jev requis."
            ),
            true,
        );
    }

    if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_ISOLATION",
            "Exécution de processus refusée sans confinement strict.",
            "policy",
        );
    }
    StaticEvaluationOutcome::require_approval(
        "POLICY_APPROVAL_REQUIRED",
        "Exécution de processus sans exécutable déclaré : approbation ou arbitrage Jev requis.",
        true,
    )
}

fn evaluate_terminal_input(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let has_terminal = input
        .resources
        .iter()
        .any(|r| r.starts_with("terminal:") && r.len() > "terminal:".len());
    if !has_terminal && rules.profile == GuardProfileMode::Strict {
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Entrée terminal sans référence terminal:<uuid> explicite : approbation requise.",
            true,
        );
    }
    if input.subject_kind != "invocation" && rules.profile == GuardProfileMode::Strict {
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Entrée terminal par un sujet non-invocation : approbation requise.",
            false,
        );
    }
    if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
        return StaticEvaluationOutcome::require_approval(
            "ISOLATION_REVIEW_REQUIRED",
            "Entrée terminal hors confinement strict : approbation requise.",
            false,
        );
    }
    StaticEvaluationOutcome::allow(
        "POLICY_ALLOW",
        "Entrée terminal autorisée sur session confinée.",
    )
}

fn evaluate_git_local_write(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    if let Some(bad) = first_denied_path(&input.resources, &rules.denied_paths) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            format!("Opération git locale refusée sur chemin sensible ({bad})."),
            "policy",
        );
    }
    let verb_lower = input.verb.to_ascii_lowercase();
    let targets_main = input.resources.iter().any(|r| {
        if let Some(rest) = r.strip_prefix("git:") {
            let ref_part = rest.rsplit(':').next().unwrap_or("");
            matches!(
                ref_part,
                "main" | "master" | "refs/heads/main" | "refs/heads/master"
            )
        } else {
            false
        }
    });
    if verb_lower.contains("reset") || verb_lower.contains("rebase") || targets_main {
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Écriture git locale destructive ou sur branche protégée : approbation requise.",
            true,
        );
    }
    StaticEvaluationOutcome::allow(
        "POLICY_ALLOW",
        "Écriture git locale sur branche de travail autorisée.",
    )
}

fn evaluate_git_remote(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let verb_lower = input.verb.to_ascii_lowercase();
    let targets_main = input.resources.iter().any(|r| {
        if let Some(rest) = r.strip_prefix("git:") {
            let ref_part = rest.rsplit(':').next().unwrap_or("");
            matches!(
                ref_part,
                "main" | "master" | "refs/heads/main" | "refs/heads/master"
            )
        } else {
            false
        }
    });
    if verb_lower.contains("force") || (verb_lower.contains("push") && targets_main) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_ACTION_CLASS",
            "Push forcé ou push direct sur branche principale interdit.",
            "policy",
        );
    }
    if verb_lower == "git.fetch" || verb_lower == "git.ls_remote" {
        return StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Lecture git distante (fetch) autorisée.",
        );
    }
    match rules.profile {
        GuardProfileMode::Permissive => StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Opération git distante autorisée en profil permissif.",
        ),
        GuardProfileMode::Strict | GuardProfileMode::Review => {
            StaticEvaluationOutcome::require_approval(
                "POLICY_APPROVAL_REQUIRED",
                format!(
                    "Action git_remote ({}) soumise à validation opérateur.",
                    input.verb
                ),
                false,
            )
        }
    }
}

fn connector_names(resources: &[String]) -> Vec<&str> {
    resources
        .iter()
        .filter_map(|r| {
            let rest = r.strip_prefix("connector:")?;
            let name = rest.split(':').next()?;
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

fn evaluate_connector_read(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let names = connector_names(&input.resources);
    for name in &names {
        if rules
            .denied_connectors
            .iter()
            .any(|d| d.eq_ignore_ascii_case(name))
        {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_RESOURCE",
                format!("Connecteur interdit par la politique ({name})."),
                "policy",
            );
        }
    }
    if !rules.allowed_connectors.is_empty() {
        if !names.is_empty()
            && names.iter().all(|n| {
                rules
                    .allowed_connectors
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(n))
            })
        {
            return StaticEvaluationOutcome::allow(
                "POLICY_ALLOW",
                "Lecture sur connecteur déclaré autorisée.",
            );
        }
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Connecteur non présent dans la liste autorisée : approbation requise.",
            true,
        );
    }
    StaticEvaluationOutcome::allow("POLICY_ALLOW", "Lecture connecteur autorisée.")
}

fn evaluate_connector_write(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let names = connector_names(&input.resources);
    for name in &names {
        if rules
            .denied_connectors
            .iter()
            .any(|d| d.eq_ignore_ascii_case(name))
        {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_RESOURCE",
                format!("Écriture refusée sur connecteur interdit ({name})."),
                "policy",
            );
        }
    }
    if input.subject_kind == "replay" && rules.profile == GuardProfileMode::Strict {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_ACTION_CLASS",
            "Écriture connecteur externe interdite en mode replay.",
            "policy",
        );
    }
    if rules.profile == GuardProfileMode::Permissive
        || (!rules.allowed_connectors.is_empty()
            && !names.is_empty()
            && names.iter().all(|n| {
                rules
                    .allowed_connectors
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(n))
            }))
    {
        return StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Écriture connecteur explicitement pré-approuvée.",
        );
    }
    StaticEvaluationOutcome::require_approval(
        "POLICY_APPROVAL_REQUIRED",
        "Mutation vers connecteur externe soumise à approbation opérateur.",
        false,
    )
}

fn net_hosts(resources: &[String]) -> Vec<String> {
    resources
        .iter()
        .filter_map(|r| {
            let rest = r.strip_prefix("net:")?;
            let host = if rest.starts_with('[') {
                rest.strip_prefix('[')?.split(']').next()?
            } else {
                rest.split(':').next()?
            };
            let host = host.trim().to_ascii_lowercase();
            (!host.is_empty()).then_some(host)
        })
        .collect()
}

/// Anti-SSRF host classification: blocks cloud metadata, RFC1918, link-local, loopback
/// unless explicitly listed in `allowed_egress_hosts`.
pub fn is_ssrf_sensitive_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (o[0] == 100 && (64..=127).contains(&o[1]))
                    || o[0] == 0
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (segs[0] & 0xfe00) == 0xfc00
                    || (segs[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| is_ssrf_sensitive_host(&v4.to_string()))
            }
        };
    }
    false
}

fn host_matches_list(host: &str, patterns: &[String]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|pat| {
        let p = pat.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == p
        }
    })
}

fn evaluate_browser_action(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let hosts = net_hosts(&input.resources);
    for host in &hosts {
        if host_matches_list(host, &rules.denied_egress_hosts) {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                format!("Action navigateur vers hôte interdit ({host})."),
                "policy",
            );
        }
        if is_ssrf_sensitive_host(host) && !host_matches_list(host, &rules.allowed_egress_hosts) {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                format!("Protection anti-SSRF : cible privée/métadonnées refusée ({host})."),
                "policy",
            );
        }
    }
    let verb_lower = input.verb.to_ascii_lowercase();
    if verb_lower.contains("submit") || verb_lower.contains("auth") || verb_lower.contains("login")
    {
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Soumission ou authentification navigateur soumise à approbation.",
            false,
        );
    }
    if !hosts.is_empty()
        && hosts
            .iter()
            .all(|h| host_matches_list(h, &rules.allowed_egress_hosts))
    {
        return StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Action navigateur autorisée sur domaine approuvé.",
        );
    }
    if rules.profile == GuardProfileMode::Permissive {
        StaticEvaluationOutcome::allow("POLICY_ALLOW", "Action navigateur autorisée.")
    } else {
        StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Action navigateur vers origine non approuvée : approbation requise.",
            true,
        )
    }
}

fn evaluate_model_dispatch(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    // Format: model:<provider>:<model_id>:<locality>
    let mut parsed_any = false;
    for r in &input.resources {
        if let Some(rest) = r.strip_prefix("model:") {
            parsed_any = true;
            let parts: Vec<&str> = rest.split(':').collect();
            let provider = parts.first().copied().unwrap_or("");
            let locality = parts.last().copied().unwrap_or("");
            if rules.model_local_only && !locality.eq_ignore_ascii_case("local") {
                return StaticEvaluationOutcome::deny(
                    "POLICY_DENY_RESOURCE",
                    "Repli modèle cloud interdit par la politique model_local_only.",
                    "policy",
                );
            }
            if !rules.allowed_model_providers.is_empty()
                && !rules
                    .allowed_model_providers
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(provider))
            {
                return StaticEvaluationOutcome::deny(
                    "POLICY_DENY_RESOURCE",
                    format!("Fournisseur de modèle non autorisé ({provider})."),
                    "policy",
                );
            }
        }
    }
    if !parsed_any && rules.model_local_only {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            "Dispatch modèle sans référence de localité vérifiable en mode local_only.",
            "policy",
        );
    }
    StaticEvaluationOutcome::allow("POLICY_ALLOW", "Dispatch modèle autorisé par la politique.")
}

fn evaluate_network_egress(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let hosts = net_hosts(&input.resources);
    if hosts.is_empty() && rules.profile == GuardProfileMode::Strict {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_NETWORK",
            "Sortie réseau sans destination net:<host> déclarée refusée en mode strict.",
            "policy",
        );
    }
    for host in &hosts {
        if host_matches_list(host, &rules.denied_egress_hosts) {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                format!("Destination réseau interdite ({host})."),
                "policy",
            );
        }
        if is_ssrf_sensitive_host(host) && !host_matches_list(host, &rules.allowed_egress_hosts) {
            return StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                format!(
                    "Protection anti-SSRF : sortie vers hôte privé/métadonnées refusée ({host})."
                ),
                "policy",
            );
        }
    }
    if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_ISOLATION",
            "Sortie réseau refusée sans confinement strict.",
            "policy",
        );
    }
    if hosts
        .iter()
        .all(|h| host_matches_list(h, &rules.allowed_egress_hosts))
    {
        return StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Sortie réseau autorisée vers destination approuvée.",
        );
    }
    if rules.profile == GuardProfileMode::Permissive {
        StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Sortie réseau autorisée en profil permissif.",
        )
    } else {
        StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Sortie réseau vers domaine externe non listé : approbation ou arbitrage Jev requis.",
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_ssrf_blocks_metadata_private_and_loopback() {
        assert!(is_ssrf_sensitive_host("169.254.169.254"));
        assert!(is_ssrf_sensitive_host("10.0.0.1"));
        assert!(is_ssrf_sensitive_host("172.16.5.2"));
        assert!(is_ssrf_sensitive_host("192.168.1.10"));
        assert!(is_ssrf_sensitive_host("127.0.0.1"));
        assert!(is_ssrf_sensitive_host("::1"));
        assert!(is_ssrf_sensitive_host("localhost"));
        assert!(is_ssrf_sensitive_host("metadata.google.internal"));
        assert!(!is_ssrf_sensitive_host("api.github.com"));
        assert!(!is_ssrf_sensitive_host("8.8.8.8"));
    }
}
