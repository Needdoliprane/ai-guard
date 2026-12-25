//! Multi-effect GuardPort v1 policy engine and per-tenant configuration.
//!
//! Evaluates all 10 `EffectsClass` categories (`local_write`, `process_exec`,
//! `terminal_input`, `git_local_write`, `git_remote`, `connector_read`,
//! `connector_write`, `browser_action`, `model_dispatch`, `network_egress`)
//! plus `local_read`, with anti-SSRF network checks, strict path scoping,
//! model locality enforcement, and deterministic JCS policy digests.

use crate::guard_v1::{
    ContractVersion, DOMAIN_POLICY_DIGEST_V1, MIN_HMAC_KEY_BYTES, jcs,
    wire::{
        ApprovalResolutionV1_1, GuardEvaluateRequestV1, GuardEvaluateRequestV1_1, ReasonEntryV1_1,
        WireGuardDecision, WireValidationError, check_no_sensitive_text, is_valid_action_kind,
        validate_attributes, validate_non_empty_wire_field, validate_revocation_subject,
    },
};
use crate::policy::Policy;
use crate::redaction::Redactor;
use crate::secret_reload::{
    FileStamp, SecretFilePolicy, probe_secret_file_stamp, read_secret_file,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
};

pub const DEFAULT_SERVER_BUDGET_MS: u64 = 1_800;
pub const DEFAULT_JEV_MAX_TIMEOUT_MS: u64 = 4_500;
pub const DEFAULT_ALLOW_TTL_MS: u64 = 60_000;
pub const MAX_ALLOW_TTL_MS: u64 = 300_000;
pub const DEFAULT_APPROVAL_TTL_MS: u64 = 300_000;
pub const DEFAULT_RATE_LIMIT_PER_SEC: u32 = 200;
// These fields are also written into the correlation columns validated by Event::validate.
const MAX_EVENT_IDENTITY_BYTES: usize = 256;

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

fn default_require_local_human_approval() -> bool {
    true
}

/// Additional HMAC verification key entry used during zero-downtime key rotation (`AUD-X-011`).
#[derive(Clone)]
pub struct GuardV1HmacKeyEntry {
    pub key_id: String,
    pub key: Vec<u8>,
}

impl fmt::Debug for GuardV1HmacKeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardV1HmacKeyEntry")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for GuardV1HmacKeyEntry {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key.zeroize();
    }
}

/// Role bound to an explicit per-peer GuardPort machine credential (`INT-016` / DAM peer support).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardV1PeerRole {
    Runner,
    Viewer,
}

/// Per-peer GuardPort machine credential binding a distinct Bearer token to an optional
/// peer-specific mTLS identity allowlist and required contract version (fail-closed anti-downgrade).
#[derive(Clone)]
pub struct GuardV1PeerCredentialConfig {
    pub peer_id: String,
    pub role: GuardV1PeerRole,
    pub token: String,
    pub mtls_allowed_identities: Vec<String>,
    pub required_contract_version: Option<ContractVersion>,
}

impl fmt::Debug for GuardV1PeerCredentialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardV1PeerCredentialConfig")
            .field("peer_id", &self.peer_id)
            .field("role", &self.role)
            .field("token", &"<redacted>")
            .field("mtls_allowed_identities", &self.mtls_allowed_identities)
            .field("required_contract_version", &self.required_contract_version)
            .finish()
    }
}

impl Drop for GuardV1PeerCredentialConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.token.zeroize();
    }
}

/// Per-tenant GuardPort v1 runtime configuration (HMAC key + rotation keys, optional machine tokens,
/// mTLS binding, per-peer machine credentials, local human approval authority, policy rules).
#[derive(Clone)]
pub struct GuardV1TenantConfig {
    pub hmac_key: Option<Vec<u8>>,
    /// Optional identifier (`kid`) of the active HMAC signing key emitted in `x-unleash-guard-key-id`.
    pub hmac_key_id: Option<String>,
    /// Previous HMAC verification keys retained during zero-downtime key rotation (`AUD-X-011`).
    pub hmac_previous_keys: Vec<GuardV1HmacKeyEntry>,
    /// Explicit opt-in allowing unsigned responses when no `hmac_key` is configured.
    /// Defaults to `false` (hardened configs with machine tokens or mTLS fail closed without HMAC).
    pub allow_unsigned_responses: bool,
    /// When `true` (default, `AUD-GUARD-001` / A1=A), Phase 2 `approval_resolution` requires an
    /// authoritative local human `approve` decision recorded via `/api/v1/human/approvals/{id}/decide`.
    /// Setting `false` is an explicit opt-in for remote-delegated approval (displayed as `approved_remote`).
    pub require_local_human_approval: bool,
    /// Optional explicit GuardPort v1 machine tokens (used when gateway runs in
    /// `owned_sources` mode without legacy shared tokens).
    pub runner_token: Option<String>,
    pub viewer_token: Option<String>,
    /// Allowed client certificate identities when mTLS is active:
    /// exact DNS SAN, URI SAN, Subject CN, or `sha256:<64hex>` leaf cert digest.
    pub mtls_allowed_identities: Vec<String>,
    /// Optional additional per-peer credentials (e.g. `ovpt-dam` GuardPort v1.1 client) with
    /// isolated Bearer token, per-peer mTLS allowlist, and fail-closed minimum contract version.
    pub peer_credentials: Vec<GuardV1PeerCredentialConfig>,
    pub rules: GuardV1PolicyRules,
}

impl Default for GuardV1TenantConfig {
    fn default() -> Self {
        Self {
            hmac_key: None,
            hmac_key_id: None,
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token: None,
            viewer_token: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules::default(),
        }
    }
}

impl fmt::Debug for GuardV1TenantConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardV1TenantConfig")
            .field("hmac_key_configured", &self.hmac_key.is_some())
            .field("hmac_key_id", &self.hmac_key_id)
            .field("hmac_previous_keys_count", &self.hmac_previous_keys.len())
            .field("allow_unsigned_responses", &self.allow_unsigned_responses)
            .field(
                "require_local_human_approval",
                &self.require_local_human_approval,
            )
            .field("runner_token_configured", &self.runner_token.is_some())
            .field("viewer_token_configured", &self.viewer_token.is_some())
            .field("mtls_allowed_identities", &self.mtls_allowed_identities)
            .field("peer_credentials", &self.peer_credentials)
            .finish_non_exhaustive()
    }
}

impl Drop for GuardV1TenantConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        if let Some(key) = &mut self.hmac_key {
            key.zeroize();
        }
        if let Some(tok) = &mut self.runner_token {
            tok.zeroize();
        }
        if let Some(tok) = &mut self.viewer_token {
            tok.zeroize();
        }
    }
}

impl GuardV1TenantConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(key) = &self.hmac_key {
            ensure!(
                key.len() >= MIN_HMAC_KEY_BYTES,
                "GuardPort v1 HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes"
            );
        }
        if let Some(kid) = &self.hmac_key_id {
            ensure!(
                !kid.is_empty()
                    && kid.len() <= 64
                    && kid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid GuardPort v1 hmac_key_id"
            );
            ensure!(
                self.hmac_key.is_some(),
                "hmac_key_id requires an active hmac_key"
            );
        }
        let mut seen_kids = BTreeSet::new();
        if let Some(kid) = &self.hmac_key_id {
            seen_kids.insert(kid.as_str());
        }
        for prev in &self.hmac_previous_keys {
            ensure!(
                !prev.key_id.is_empty()
                    && prev.key_id.len() <= 64
                    && prev
                        .key_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "invalid GuardPort v1 previous hmac key_id"
            );
            ensure!(
                seen_kids.insert(prev.key_id.as_str()),
                "duplicate GuardPort v1 HMAC key_id `{}`",
                prev.key_id
            );
            ensure!(
                prev.key.len() >= MIN_HMAC_KEY_BYTES,
                "GuardPort v1 previous HMAC key `{}` must be at least {MIN_HMAC_KEY_BYTES} bytes",
                prev.key_id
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
        ensure!(
            self.peer_credentials.len() <= 64,
            "GuardPort v1 supports at most 64 peer_credentials per tenant"
        );
        let mut seen_peer_ids = BTreeSet::new();
        let mut seen_tokens: Vec<&str> = [&self.runner_token, &self.viewer_token]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        for peer in &self.peer_credentials {
            ensure!(
                !peer.peer_id.is_empty()
                    && peer.peer_id.len() <= 128
                    && peer.peer_id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    }),
                "invalid GuardPort v1 peer_id"
            );
            ensure!(
                seen_peer_ids.insert(peer.peer_id.as_str()),
                "duplicate GuardPort v1 peer_id `{}`",
                peer.peer_id
            );
            ensure!(
                !peer.token.is_empty()
                    && peer.token.len() <= 4096
                    && !peer.token.chars().any(char::is_whitespace),
                "invalid GuardPort v1 peer machine token"
            );
            ensure!(
                !seen_tokens.contains(&peer.token.as_str()),
                "GuardPort v1 peer token must be distinct from all other tokens in tenant"
            );
            seen_tokens.push(peer.token.as_str());
            for id in &peer.mtls_allowed_identities {
                ensure!(
                    !id.trim().is_empty() && !id.chars().any(char::is_control),
                    "invalid peer mTLS identity binding"
                );
            }
        }
        self.rules.validate()
    }

    /// Verify a response HMAC-SHA256 signature against the active signing key OR any retained
    /// rotation key (`hmac_previous_keys`) in constant time (`AUD-X-011`).
    pub fn verify_hmac_hex(
        &self,
        domain: &[u8],
        canonical_bytes: &[u8],
        signature_hex: &str,
    ) -> bool {
        self.verify_hmac_hex_with_kid(domain, canonical_bytes, signature_hex, None)
    }

    /// Verify a response HMAC-SHA256 signature targeting an explicit key identifier (`kid`)
    /// when supplied (`CDX-GUARD-019`). An unknown `kid` fails closed without falling back
    /// to unrelated keys.
    pub fn verify_hmac_hex_with_kid(
        &self,
        domain: &[u8],
        canonical_bytes: &[u8],
        signature_hex: &str,
        key_id: Option<&str>,
    ) -> bool {
        if let Some(kid) = key_id {
            if self.hmac_key_id.as_deref() == Some(kid) {
                return self.hmac_key.as_deref().is_some_and(|active| {
                    jcs::verify_hmac_sha256_hex_with_domain(
                        active,
                        domain,
                        canonical_bytes,
                        signature_hex,
                    )
                });
            }
            if let Some(entry) = self
                .hmac_previous_keys
                .iter()
                .find(|entry| entry.key_id == kid)
            {
                return jcs::verify_hmac_sha256_hex_with_domain(
                    &entry.key,
                    domain,
                    canonical_bytes,
                    signature_hex,
                );
            }
            return false;
        }
        if let Some(active) = self.hmac_key.as_deref()
            && jcs::verify_hmac_sha256_hex_with_domain(
                active,
                domain,
                canonical_bytes,
                signature_hex,
            )
        {
            return true;
        }
        self.hmac_previous_keys.iter().any(|entry| {
            jcs::verify_hmac_sha256_hex_with_domain(
                &entry.key,
                domain,
                canonical_bytes,
                signature_hex,
            )
        })
    }
}

#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct GuardV1ReloadSource {
    config_path: PathBuf,
    path_prefix_override: Option<String>,
    watched_files: Vec<(PathBuf, FileStamp, [u8; 32])>,
}

/// Gateway-wide GuardPort v1 configuration.
#[derive(Clone, Default)]
pub struct GuardV1Config {
    pub default_tenant: GuardV1TenantConfig,
    pub tenants: BTreeMap<String, GuardV1TenantConfig>,
    pub path_prefix: Option<String>,
    #[doc(hidden)]
    pub reload_source: Option<GuardV1ReloadSource>,
}

impl fmt::Debug for GuardV1Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardV1Config")
            .field("default_tenant", &self.default_tenant)
            .field("tenants", &self.tenants)
            .field("path_prefix", &self.path_prefix)
            .field("hot_reload_enabled", &self.reload_source.is_some())
            .finish()
    }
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

    /// Collect all configured HMAC keys (active and retained rotation keys, in raw UTF-8,
    /// hex, and base64 forms) and machine tokens for redaction (`CDX-GUARD-019`).
    pub fn redaction_secrets(&self) -> Vec<String> {
        use base64::Engine as _;
        fn push_key_bytes(secrets: &mut Vec<String>, bytes: &[u8]) {
            if bytes.is_empty() {
                return;
            }
            if let Ok(text) = std::str::from_utf8(bytes)
                && text.len() >= 4
            {
                secrets.push(text.to_owned());
            }
            let hex_lower = hex::encode(bytes);
            if hex_lower.len() >= 8 {
                secrets.push(hex_lower.to_ascii_uppercase());
                secrets.push(hex_lower);
            }
            let b64_std = base64::engine::general_purpose::STANDARD.encode(bytes);
            if b64_std.len() >= 4 {
                secrets.push(b64_std);
            }
            let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            if b64_url.len() >= 4 {
                secrets.push(b64_url);
            }
        }
        let mut secrets = Vec::new();
        let mut push_tenant = |cfg: &GuardV1TenantConfig| {
            if let Some(bytes) = &cfg.hmac_key {
                push_key_bytes(&mut secrets, bytes);
            }
            for previous in &cfg.hmac_previous_keys {
                push_key_bytes(&mut secrets, &previous.key);
            }
            if let Some(t) = &cfg.runner_token {
                secrets.push(t.clone());
            }
            if let Some(t) = &cfg.viewer_token {
                secrets.push(t.clone());
            }
            for peer in &cfg.peer_credentials {
                secrets.push(peer.token.clone());
            }
        };
        push_tenant(&self.default_tenant);
        for cfg in self.tenants.values() {
            push_tenant(cfg);
        }
        secrets
    }

    /// Override `path_prefix` (e.g. from `--guard-v1-prefix`) and preserve it across hot-reloads.
    pub fn set_path_prefix_override(&mut self, prefix: String) -> Result<()> {
        self.path_prefix = Some(prefix.clone());
        if let Some(src) = &mut self.reload_source {
            src.path_prefix_override = Some(prefix);
        }
        self.validate()
    }

    /// Fast metadata stamp check across `guard-v1-config.json` and every referenced secret file.
    pub(crate) fn watched_files_unchanged(&self) -> bool {
        let Some(src) = &self.reload_source else {
            return true;
        };
        src.watched_files
            .iter()
            .all(|(path, stamp, _)| probe_secret_file_stamp(path).as_ref() == Some(stamp))
    }

    pub(crate) fn watched_digests(&self) -> Vec<[u8; 32]> {
        self.reload_source
            .as_ref()
            .map(|src| src.watched_files.iter().map(|(_, _, h)| *h).collect())
            .unwrap_or_default()
    }

    /// Reload configuration and all referenced HMAC/token files from disk fail-closed.
    /// Returns `Ok(None)` when constructed programmatically (no backing file).
    pub fn reload_from_source(&self) -> Result<Option<Self>> {
        let Some(src) = &self.reload_source else {
            return Ok(None);
        };
        let mut reloaded = Self::load_from_file(&src.config_path)?;
        if let Some(prefix) = &src.path_prefix_override {
            reloaded.set_path_prefix_override(prefix.clone())?;
        }
        Ok(Some(reloaded))
    }

    /// Load configuration from a private JSON file (`--guard-v1-config`), supporting both
    /// regular projected files and verified Kubernetes `..data` volume mounts for hot-reload.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let abs_cfg = crate::control_fs::absolute_path(path)
            .with_context(|| format!("invalid guard_v1 config path {}", path.display()))?;
        let cfg_read = read_secret_file(
            &abs_cfg,
            256 * 1024,
            SecretFilePolicy::ProjectedConfigOrK8sAtomicData,
        )
        .with_context(|| format!("cannot read guard_v1 config {}", path.display()))?;
        let mut watched_files = vec![(
            abs_cfg.clone(),
            cfg_read.stamp().clone(),
            *cfg_read.sha256(),
        )];
        let val = crate::json::decode_unique(cfg_read.bytes(), 16)
            .context("guard_v1 config JSON invalid or contains duplicate keys")?;
        let wire: GuardV1ConfigFile =
            serde_json::from_value(val).context("guard_v1 config schema invalid")?;
        let mut cfg = Self {
            default_tenant: wire.default_tenant.into_runtime(&mut watched_files)?,
            tenants: BTreeMap::new(),
            path_prefix: wire.path_prefix,
            reload_source: None,
        };
        for (tenant_id, t_wire) in wire.tenants {
            cfg.tenants
                .insert(tenant_id, t_wire.into_runtime(&mut watched_files)?);
        }
        cfg.reload_source = Some(GuardV1ReloadSource {
            config_path: abs_cfg,
            path_prefix_override: None,
            watched_files,
        });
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardV1PreviousHmacKeyFile {
    key_id: String,
    hmac_key_file: std::path::PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardV1PeerCredentialFile {
    peer_id: String,
    role: GuardV1PeerRole,
    token_file: std::path::PathBuf,
    #[serde(default)]
    mtls_allowed_identities: Vec<String>,
    #[serde(default)]
    required_contract_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardV1TenantConfigFile {
    #[serde(default)]
    hmac_key_file: Option<std::path::PathBuf>,
    #[serde(default)]
    hmac_key_id: Option<String>,
    #[serde(default)]
    hmac_previous_key_files: Vec<GuardV1PreviousHmacKeyFile>,
    #[serde(default)]
    allow_unsigned_responses: bool,
    #[serde(default = "default_require_local_human_approval")]
    require_local_human_approval: bool,
    #[serde(default)]
    runner_token_file: Option<std::path::PathBuf>,
    #[serde(default)]
    viewer_token_file: Option<std::path::PathBuf>,
    #[serde(default)]
    mtls_allowed_identities: Vec<String>,
    #[serde(default)]
    peer_credentials: Vec<GuardV1PeerCredentialFile>,
    #[serde(default)]
    rules: GuardV1PolicyRules,
}

impl Default for GuardV1TenantConfigFile {
    fn default() -> Self {
        Self {
            hmac_key_file: None,
            hmac_key_id: None,
            hmac_previous_key_files: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval: true,
            runner_token_file: None,
            viewer_token_file: None,
            mtls_allowed_identities: Vec::new(),
            peer_credentials: Vec::new(),
            rules: GuardV1PolicyRules::default(),
        }
    }
}

impl GuardV1TenantConfigFile {
    fn read_private_secret(
        path: &Path,
        label: &str,
        watched_files: &mut Vec<(PathBuf, FileStamp, [u8; 32])>,
    ) -> Result<Vec<u8>> {
        let abs = crate::control_fs::absolute_path(path)
            .with_context(|| format!("invalid {label} path {}", path.display()))?;
        let read = read_secret_file(&abs, 4096, SecretFilePolicy::PrivateOrK8sAtomicData)
            .with_context(|| {
                format!(
                    "{label} must be a private 0600 regular file or verified Kubernetes ..data projection: {}",
                    path.display()
                )
            })?;
        watched_files.push((abs, read.stamp().clone(), *read.sha256()));
        Ok(read.bytes().to_vec())
    }

    fn read_token_file(
        path: &Path,
        watched_files: &mut Vec<(PathBuf, FileStamp, [u8; 32])>,
    ) -> Result<String> {
        let raw = Self::read_private_secret(path, "GuardPort v1 token file", watched_files)?;
        let text = std::str::from_utf8(&raw)
            .context("GuardPort v1 token file must be UTF-8")?
            .trim()
            .to_owned();
        ensure!(!text.is_empty(), "GuardPort v1 token file is empty");
        Ok(text)
    }

    fn into_runtime(
        self,
        watched_files: &mut Vec<(PathBuf, FileStamp, [u8; 32])>,
    ) -> Result<GuardV1TenantConfig> {
        let hmac_key = match self.hmac_key_file {
            Some(path) => {
                let raw =
                    Self::read_private_secret(&path, "GuardPort v1 HMAC key file", watched_files)?;
                let trimmed = std::str::from_utf8(&raw)
                    .map(|s| s.trim_end_matches(['\r', '\n']).as_bytes().to_vec())
                    .unwrap_or(raw);
                Some(trimmed)
            }
            None => None,
        };
        let mut hmac_previous_keys = Vec::with_capacity(self.hmac_previous_key_files.len());
        for entry in self.hmac_previous_key_files {
            let raw = Self::read_private_secret(
                &entry.hmac_key_file,
                "GuardPort v1 previous HMAC key file",
                watched_files,
            )?;
            let trimmed = std::str::from_utf8(&raw)
                .map(|s| s.trim_end_matches(['\r', '\n']).as_bytes().to_vec())
                .unwrap_or(raw);
            hmac_previous_keys.push(GuardV1HmacKeyEntry {
                key_id: entry.key_id,
                key: trimmed,
            });
        }
        let runner_token = self
            .runner_token_file
            .as_deref()
            .map(|p| Self::read_token_file(p, watched_files))
            .transpose()?;
        let viewer_token = self
            .viewer_token_file
            .as_deref()
            .map(|p| Self::read_token_file(p, watched_files))
            .transpose()?;
        let mut peer_credentials = Vec::with_capacity(self.peer_credentials.len());
        for entry in self.peer_credentials {
            let token = Self::read_token_file(&entry.token_file, watched_files)?;
            let required_contract_version = match entry.required_contract_version {
                Some(raw) => Some(ContractVersion::parse(&raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "GuardPort v1 peer `{}` has unsupported required_contract_version `{raw}`",
                        entry.peer_id
                    )
                })?),
                None => None,
            };
            peer_credentials.push(GuardV1PeerCredentialConfig {
                peer_id: entry.peer_id,
                role: entry.role,
                token,
                mtls_allowed_identities: entry.mtls_allowed_identities,
                required_contract_version,
            });
        }
        // AUD-X-011: in hardened GuardPort tenant configs (carrying machine tokens or mTLS
        // identities), silently omitting `hmac_key_file` is refused fail-closed unless the
        // operator explicitly sets `allow_unsigned_responses: true`.
        let is_hardened_tenant = runner_token.is_some()
            || viewer_token.is_some()
            || !peer_credentials.is_empty()
            || !self.mtls_allowed_identities.is_empty();
        ensure!(
            !is_hardened_tenant || hmac_key.is_some() || self.allow_unsigned_responses,
            "GuardPort v1 hardened tenant requires hmac_key_file (set allow_unsigned_responses: true only for explicit unsigned dev mode)"
        );
        let cfg = GuardV1TenantConfig {
            hmac_key,
            hmac_key_id: self.hmac_key_id,
            hmac_previous_keys,
            allow_unsigned_responses: self.allow_unsigned_responses,
            require_local_human_approval: self.require_local_human_approval,
            runner_token,
            viewer_token,
            mtls_allowed_identities: self.mtls_allowed_identities,
            peer_credentials,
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
    pub attempt_id: Option<String>,
    pub replay_worker_id: Option<String>,
    pub agent_id: Option<String>,
    pub mission_id: Option<String>,
    pub role_id: Option<String>,
    pub role_version: Option<u64>,
    pub skill_id: Option<String>,
    pub skill_version: Option<u64>,
    pub target_scope: String,
    pub project_id: Option<String>,
    pub data_workspace_id: Option<uuid::Uuid>,
    pub data_workspace_slug: Option<String>,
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

/// Shared closed grammar for GuardPort `evaluation_id` / `authorization_evaluation_id`
/// and human approval path identifiers (`AUD-GUARD-007`).
pub fn is_valid_guard_evaluation_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn validate_guard_evaluation_id(raw: &str) -> Result<(), WireValidationError> {
    if !is_valid_guard_evaluation_id(raw) {
        return Err(WireValidationError::InvalidRequest(
            "invalid evaluation_id: must be 1..=128 ASCII [A-Za-z0-9._:-] without '..'",
        ));
    }
    Ok(())
}

/// Shared closed ASCII grammar for GuardPort `intent_digest` (`AUD-GUARD-007`).
/// Guarantees UTF-8 byte length == UTF-16 code-unit length <= 128 across Rust and TypeScript.
pub fn is_valid_guard_intent_digest(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 128 && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn validate_guard_intent_digest(raw: &str) -> Result<(), WireValidationError> {
    if !is_valid_guard_intent_digest(raw) {
        return Err(WireValidationError::InvalidRequest(
            "invalid intent_digest: must be 1..=128 printable ASCII non-whitespace characters",
        ));
    }
    Ok(())
}

fn parse_optional_data_workspace_id_str(
    raw: Option<&str>,
) -> Result<Option<uuid::Uuid>, WireValidationError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let parsed = uuid::Uuid::parse_str(s).map_err(|_| {
        WireValidationError::InvalidRequest("invalid data_workspace_id: must be canonical UUID")
    })?;
    if parsed.is_nil() || parsed.to_string() != s {
        return Err(WireValidationError::InvalidRequest(
            "invalid data_workspace_id: must be canonical non-nil UUID",
        ));
    }
    Ok(Some(parsed))
}

fn parse_optional_data_workspace_slug_str(
    raw: Option<&str>,
) -> Result<Option<String>, WireValidationError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if !crate::aifm::valid_data_workspace_slug(s) {
        return Err(WireValidationError::InvalidRequest(
            "invalid data_workspace_slug: must match [a-z0-9][a-z0-9-]{0,62}",
        ));
    }
    Ok(Some(s.to_owned()))
}

fn resolve_data_workspace_scope(
    subject_id: Option<&str>,
    subject_slug: Option<&str>,
    attributes: &BTreeMap<String, String>,
) -> Result<(Option<uuid::Uuid>, Option<String>), WireValidationError> {
    let sid = parse_optional_data_workspace_id_str(subject_id)?;
    let aid = parse_optional_data_workspace_id_str(
        attributes.get("data_workspace_id").map(String::as_str),
    )?;
    if let (Some(a), Some(b)) = (sid, aid)
        && a != b
    {
        return Err(WireValidationError::InvalidRequest(
            "subject.data_workspace_id and attributes.data_workspace_id must match",
        ));
    }
    let resolved_id = sid.or(aid);

    let sslug = parse_optional_data_workspace_slug_str(subject_slug)?;
    let aslug = parse_optional_data_workspace_slug_str(
        attributes.get("data_workspace_slug").map(String::as_str),
    )?;
    if let (Some(a), Some(b)) = (&sslug, &aslug)
        && a != b
    {
        return Err(WireValidationError::InvalidRequest(
            "subject.data_workspace_slug and attributes.data_workspace_slug must match",
        ));
    }
    let resolved_slug = sslug.or(aslug);
    if resolved_slug.is_some() && resolved_id.is_none() {
        return Err(WireValidationError::InvalidRequest(
            "data_workspace_slug requires data_workspace_id",
        ));
    }
    Ok((resolved_id, resolved_slug))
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
        validate_non_empty_wire_field(&req.intent_digest, 128)?;
        validate_guard_intent_digest(&req.intent_digest)?;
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
        validate_non_empty_wire_field(&eval_id, 128)?;
        validate_guard_evaluation_id(&eval_id)?;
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
        let mission_id = req.attributes.get("mission_id").cloned();
        let role_id = req.attributes.get("role_id").cloned();
        let role_version = attribute_version(&req.attributes, "role_version")?;
        let skill_id = req.attributes.get("skill_id").cloned();
        let skill_version = attribute_version(&req.attributes, "skill_version")?;

        let visible_count = req
            .attributes
            .keys()
            .filter(|k| k.starts_with("resource_ref_"))
            .count();
        validate_resource_count(visible_count, resource_count)?;
        let resources = (0..visible_count)
            .map(|index| {
                req.attributes
                    .get(&format!("resource_ref_{index}"))
                    .cloned()
                    .ok_or(WireValidationError::InvalidRequest(
                        "resource references must be numbered consecutively from zero",
                    ))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Optional Phase 2 approval fields encoded in v1 attributes.
        let approval_resolution = parse_v1_approval_attributes(&req.attributes)?;
        let (data_workspace_id, data_workspace_slug) =
            resolve_data_workspace_scope(None, None, &req.attributes)?;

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

        Self {
            request_id: req.request_id.clone(),
            authorization_evaluation_id: eval_id,
            action_id: req.action_id.clone(),
            action_kind: req.action_kind.clone(),
            verb,
            subject_kind,
            principal_id,
            cause_ref,
            invocation_id: req.attributes.get("invocation_id").cloned(),
            attempt_id: req.attributes.get("attempt_id").cloned(),
            replay_worker_id: req.attributes.get("replay_worker_id").cloned(),
            agent_id,
            mission_id,
            role_id,
            role_version,
            skill_id,
            skill_version,
            project_id: validated_target_project(&req.target_scope)?,
            data_workspace_id,
            data_workspace_slug,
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
        }
        .validate_revocable_subject()
    }

    pub fn from_v1_1(
        req: &GuardEvaluateRequestV1_1,
        redactor: &Redactor,
    ) -> Result<Self, WireValidationError> {
        req.validate_structured_fields()?;
        validate_non_empty_wire_field(&req.schema_version, 512)?;
        validate_non_empty_wire_field(&req.request_id, 512)?;
        validate_non_empty_wire_field(&req.authorization_evaluation_id, 128)?;
        validate_guard_evaluation_id(&req.authorization_evaluation_id)?;
        validate_non_empty_wire_field(&req.action_id, 512)?;
        validate_non_empty_wire_field(&req.action_kind, 512)?;
        validate_non_empty_wire_field(&req.verb, 128)?;
        validate_non_empty_wire_field(&req.target_scope, 4_096)?;
        validate_non_empty_wire_field(&req.policy_digest, 512)?;
        validate_non_empty_wire_field(&req.intent_digest, 128)?;
        validate_guard_intent_digest(&req.intent_digest)?;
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
        let subject = &req.subject;
        // Match ActionSubject::primary_identity_key using typed identities only.
        // A cause may refer to a different invocation and does not establish primary identity.
        let (prefix, identifier) = if let Some(id) = &subject.agent_id {
            ("agent:", id)
        } else if let Some(id) = &subject.replay_worker_id {
            ("replay_worker:", id)
        } else if let Some(id) = &subject.invocation_id {
            ("invocation:", id)
        } else {
            ("principal:", &subject.principal_id)
        };
        if subject.canonical_key.strip_prefix(prefix) != Some(identifier.as_str()) {
            return Err(WireValidationError::InvalidRequest(
                "canonical_key does not match the typed subject identity",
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
        if req.isolation_requirements.mode == "strict"
            && !req.isolation_requirements.require_process_confinement
        {
            return Err(WireValidationError::InvalidRequest(
                "strict isolation requires process confinement",
            ));
        }
        if req.resources.len() > 64 {
            return Err(WireValidationError::InvalidRequest(
                "resources array exceeds limit (64)",
            ));
        }
        validate_resource_count(req.resources.len(), req.resource_count)?;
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
        let (data_workspace_id, data_workspace_slug) = resolve_data_workspace_scope(
            req.subject.data_workspace_id.as_deref(),
            req.subject.data_workspace_slug.as_deref(),
            &req.attributes,
        )?;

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

        Self {
            request_id: req.request_id.clone(),
            authorization_evaluation_id: req.authorization_evaluation_id.clone(),
            action_id: req.action_id.clone(),
            action_kind: req.action_kind.clone(),
            verb: req.verb.clone(),
            subject_kind: req.subject.kind.clone(),
            principal_id: req.subject.principal_id.clone(),
            cause_ref: req.subject.cause_ref.clone(),
            invocation_id: req.subject.invocation_id.clone(),
            attempt_id: req.subject.attempt_id.clone(),
            replay_worker_id: req.subject.replay_worker_id.clone(),
            agent_id: req.subject.agent_id.clone(),
            mission_id: req.subject.mission_id.clone(),
            role_id: req.subject.role_id.clone(),
            role_version: req.subject.role_version,
            skill_id: req.attributes.get("skill_id").cloned(),
            skill_version: attribute_version(&req.attributes, "skill_version")?,
            project_id: validated_target_project(&req.target_scope)?,
            data_workspace_id,
            data_workspace_slug,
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
        }
        .validate_revocable_subject()
    }

    fn validate_revocable_subject(self) -> Result<Self, WireValidationError> {
        if (self.subject_kind != "invocation"
            && (self.agent_id.is_some()
                || self.invocation_id.is_some()
                || self.attempt_id.is_some()))
            || (self.subject_kind != "replay" && self.replay_worker_id.is_some())
        {
            return Err(WireValidationError::InvalidRequest(
                "subject identifiers are inconsistent with subject.kind",
            ));
        }
        if let Some(attempt) = &self.attempt_id {
            validate_non_empty_wire_field(attempt, 512)?;
        }
        if let Some(agent_id) = &self.agent_id {
            validate_non_empty_wire_field(agent_id, MAX_EVENT_IDENTITY_BYTES)?;
        }
        if self.role_id.is_some() != self.role_version.is_some()
            || self.skill_id.is_some() != self.skill_version.is_some()
        {
            return Err(WireValidationError::InvalidRequest(
                "a role or skill reference requires both an identifier and a version",
            ));
        }
        for key in self.subject_keys_for_revocation() {
            validate_non_empty_wire_field(&key, 512)?;
            let (prefix, _) = key
                .split_once(':')
                .ok_or(WireValidationError::InvalidRequest("invalid subject key"))?;
            let kind = match prefix {
                "role" => "role_version",
                "skill" => "skill_version",
                other => other,
            };
            validate_revocation_subject(kind, &key)?;
        }
        Ok(self)
    }

    /// Collect all canonical subject keys (`agent:...`, `principal:...`, `invocation:...`,
    /// `replay_worker:...`, `role:<id>@<ver>`, `skill:<id>@<ver>`) for revocation checks.
    pub fn subject_keys_for_revocation(&self) -> Vec<String> {
        let mut keys = BTreeSet::new();
        keys.insert(format!("principal:{}", self.principal_id));
        if let Some(agent) = &self.agent_id {
            keys.insert(format!("agent:{agent}"));
        }
        if let Some(dws_id) = self.data_workspace_id {
            keys.insert(format!("data_workspace:{dws_id}"));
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
        if let Some(mission) = &self.mission_id {
            keys.insert(format!("mission:{mission}"));
        }
        // A revocation against the declared cause can further restrict an action.
        // It does not supply a missing subject identity.
        if self.cause_ref.starts_with("invocation:")
            || self.cause_ref.starts_with("replay_worker:")
            || self.cause_ref.starts_with("control_plane:")
            || self.cause_ref.starts_with("mission:")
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

fn attribute_version(
    attributes: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<u64>, WireValidationError> {
    attributes
        .get(key)
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                WireValidationError::InvalidRequest("invalid versioned subject reference")
            })
        })
        .transpose()
}

fn validate_approval_resolution(
    approval: &ApprovalResolutionV1_1,
    redactor: &Redactor,
) -> Result<(), WireValidationError> {
    validate_non_empty_wire_field(&approval.approval_id, 512)?;
    validate_non_empty_wire_field(&approval.previous_evaluation_id, 128)?;
    validate_guard_evaluation_id(&approval.previous_evaluation_id)?;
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
    validate_guard_evaluation_id(&previous_evaluation_id)?;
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

fn validate_resource_count(visible: usize, declared: u64) -> Result<(), WireValidationError> {
    if declared < visible as u64 {
        return Err(WireValidationError::InvalidRequest(
            "resource_count is smaller than the supplied inventory",
        ));
    }
    Ok(())
}

pub(crate) fn validate_scope_project_id(id: &str) -> Result<(), WireValidationError> {
    validate_non_empty_wire_field(id, MAX_EVENT_IDENTITY_BYTES)?;
    if id.trim() != id || id.contains('|') {
        return Err(WireValidationError::InvalidRequest(
            "invalid project scope identifier",
        ));
    }
    Ok(())
}

fn validated_target_project(target_scope: &str) -> Result<Option<String>, WireValidationError> {
    let invalid = WireValidationError::InvalidRequest("invalid target_scope");
    let mut segments = target_scope.split('|');
    let project = match segments.next() {
        Some("global") => None,
        Some(scope) => {
            let id = scope.strip_prefix("project:").ok_or(invalid.clone())?;
            validate_scope_project_id(id)?;
            Some(id.to_owned())
        }
        None => return Err(invalid),
    };
    // Historical short forms and the pair of revisions emitted by the broker are supported.
    if let Some(scope_revision) = segments.next() {
        let policy_revision = segments.next().ok_or(invalid.clone())?;
        for (field, prefix) in [
            (scope_revision, "scope_rev:"),
            (policy_revision, "policy_rev:"),
        ] {
            let number = field.strip_prefix(prefix).ok_or(invalid.clone())?;
            if !number.bytes().all(|b| b.is_ascii_digit()) || number.parse::<u64>().is_err() {
                return Err(invalid);
            }
        }
        if segments.next().is_some() {
            return Err(invalid);
        }
    }
    Ok(project)
}

/// Extracts a project identifier for display. Request admission uses the checked parser
/// to distinguish a valid global scope from a malformed scope.
pub fn parse_project_from_target_scope(target_scope: &str) -> Option<String> {
    validated_target_project(target_scope).ok().flatten()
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

    if let Some(path) = first_denied_path(&input.resources, &rules.denied_paths) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            format!("Référence de chemin refusée par la politique ({path})."),
            "policy",
        );
    }
    let hosts = match checked_network_hosts(&input.resources, rules) {
        Ok(hosts) => hosts,
        Err(denial) => return denial,
    };
    let outcome = match input.action_kind.as_str() {
        "local_read" => StaticEvaluationOutcome::allow(
            "POLICY_ALLOW",
            "Lecture locale autorisée par la politique.",
        ),
        "local_write" => evaluate_local_write(input, rules),
        "process_exec" => evaluate_process_exec(input, rules, base_policy),
        "terminal_input" => evaluate_terminal_input(input, rules),
        "git_local_write" => evaluate_git_local_write(input),
        "git_remote" => evaluate_git_remote(input, rules),
        "connector_read" => evaluate_connector_read(input, rules),
        "connector_write" => evaluate_connector_write(input, rules),
        "browser_action" => evaluate_browser_action(input, rules, &hosts),
        "model_dispatch" => evaluate_model_dispatch(input, rules),
        "network_egress" => evaluate_network_egress(input, rules, &hosts),
        _ => StaticEvaluationOutcome::deny(
            "POLICY_DENY_ACTION_CLASS",
            "Classe d'effet non autorisée.",
            "policy",
        ),
    };

    // Keep known denials even when the client could only send part of its inventory.
    if outcome.decision != WireGuardDecision::Deny
        && (rules.profile == GuardProfileMode::Strict || input.isolation_mode == "strict")
        && (input.resources.len() as u64) < input.resource_count
    {
        return StaticEvaluationOutcome::require_approval(
            "TRUNCATED_RESOURCES_REVIEW",
            "Liste de ressources tronquée en mode strict : approbation requise.",
            false,
        );
    }
    outcome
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

// Labels describe the client's POSIX paths. Do not resolve them on the gateway host.
fn path_components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/')
        .filter(|part| !part.is_empty() && *part != ".")
}

fn first_denied_path<'a>(resources: &'a [String], denied: &[String]) -> Option<&'a str> {
    for resource in resources {
        let raw = if let Some(path) = resource.strip_prefix("path:") {
            path
        } else if let Some(git) = resource.strip_prefix("git:") {
            // A valid Git ref cannot contain a colon. POSIX repository paths can.
            let Some((repo, reference)) = git.rsplit_once(':') else {
                return Some(resource);
            };
            if reference.is_empty() {
                return Some(resource);
            }
            repo
        } else {
            continue;
        };
        if raw.is_empty() || has_path_traversal(raw) {
            return Some(raw);
        }
        let lower = raw.to_ascii_lowercase();
        let parts: Vec<_> = path_components(&lower).collect();
        for pattern in denied {
            let pattern = pattern.to_ascii_lowercase();
            let blocked: Vec<_> = path_components(&pattern).collect();
            if (!blocked.is_empty() && parts.windows(blocked.len()).any(|window| window == blocked))
                || (pattern == ".env" && parts.iter().any(|part| part.starts_with(".env.")))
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
    roots.iter().any(|root| {
        if has_path_traversal(root) || path.starts_with('/') != root.starts_with('/') {
            return false;
        }
        let mut actual = path_components(path);
        let mut expected = path_components(root).peekable();
        expected.peek().is_some() && expected.all(|part| actual.next() == Some(part))
    })
}

fn evaluate_local_write(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
) -> StaticEvaluationOutcome {
    let paths = path_resources(&input.resources);
    if paths.is_empty() && rules.profile != GuardProfileMode::Permissive {
        return StaticEvaluationOutcome::require_approval(
            "POLICY_APPROVAL_REQUIRED",
            "Écriture sans chemin de destination déclaré : approbation requise.",
            false,
        );
    }
    if paths
        .iter()
        .any(|p| !path_within_allowed_roots(p, &rules.allowed_workspace_roots))
    {
        return match rules.profile {
            GuardProfileMode::Strict => StaticEvaluationOutcome::require_approval(
                "POLICY_APPROVAL_REQUIRED",
                "Écriture hors des racines projet autorisées : approbation opérateur requise.",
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

fn evaluate_git_local_write(input: &NormalizedEvaluateInput) -> StaticEvaluationOutcome {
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

fn canonical_host(raw: &str) -> Option<String> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/\\@#?%:[]".contains(c))
    {
        return None;
    }
    let url = reqwest::Url::parse(&format!("https://{raw}")).ok()?;
    let host = url.host_str()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return None;
    }
    Some(host.to_owned())
}

fn valid_network_port(raw: &str) -> bool {
    raw.bytes().all(|b| b.is_ascii_digit()) && raw.parse::<u16>().is_ok()
}

fn endpoint_host(endpoint: &str) -> Option<String> {
    if let Some(bracketed) = endpoint.strip_prefix('[') {
        let (raw, tail) = bracketed.split_once(']')?;
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(valid_network_port) {
            return None;
        }
        return Some(raw.parse::<Ipv6Addr>().ok()?.to_string());
    }
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return canonical_host(endpoint);
    };
    if host.contains(':') {
        // The v1 client also emits unbracketed IPv6 labels. Accept only unique interpretations.
        let bare = endpoint.parse::<Ipv6Addr>().ok();
        let with_port = host
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|_| valid_network_port(port));
        return match (bare, with_port) {
            (Some(ip), None) | (None, Some(ip)) => Some(ip.to_string()),
            _ => None,
        };
    }
    if !valid_network_port(port) {
        return None;
    }
    canonical_host(host)
}

fn checked_network_hosts(
    resources: &[String],
    rules: &GuardV1PolicyRules,
) -> Result<Vec<String>, StaticEvaluationOutcome> {
    let mut hosts = Vec::new();
    for endpoint in resources.iter().filter_map(|r| r.strip_prefix("net:")) {
        let host = endpoint_host(endpoint).ok_or_else(|| {
            StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                "Destination réseau invalide ou ambiguë.",
                "policy",
            )
        })?;
        if host_matches_list(&host, &rules.denied_egress_hosts)
            || (is_ssrf_sensitive_host(&host)
                && !host_matches_list(&host, &rules.allowed_egress_hosts))
        {
            return Err(StaticEvaluationOutcome::deny(
                "POLICY_DENY_NETWORK",
                format!("Destination réseau refusée par la politique ({host})."),
                "policy",
            ));
        }
        hosts.push(host);
    }
    Ok(hosts)
}

/// Anti-SSRF host classification: blocks cloud metadata, RFC1918, link-local, loopback,
/// and all non-global / special-purpose IPv4 & IPv6 envelopes (including NAT64, IPv4-compatible,
/// IPv4-translated, 6to4, Teredo, Site-Local, documentation, and ULA) using the strict IANA
/// `2000::/3` public-candidate allowlist unless explicitly listed in `allowed_egress_hosts`.
pub fn is_ssrf_sensitive_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
        || lower.ends_with(".svc.cluster.local")
        || lower.ends_with(".cluster.local")
        || lower.ends_with(".svc")
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
        || lower.ends_with(".corp")
        || lower.ends_with(".localdomain")
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return !crate::egress::policy::public_candidate(ip);
    }
    if !lower.contains('.') {
        return true;
    }
    false
}

fn host_matches_list(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let wildcard = pattern.strip_prefix("*.");
        let raw = wildcard.unwrap_or(pattern);
        let raw = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw);
        canonical_host(raw).is_some_and(|name| {
            host == name
                || (wildcard.is_some()
                    && host
                        .strip_suffix(&name)
                        .is_some_and(|prefix| prefix.ends_with('.')))
        })
    })
}

fn evaluate_browser_action(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    hosts: &[String],
) -> StaticEvaluationOutcome {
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
            let label = rest.split_once(':').and_then(|(provider, target)| {
                let (model_id, locality) = target.rsplit_once(':')?;
                (!provider.is_empty() && !model_id.is_empty() && !locality.is_empty())
                    .then_some((provider, locality))
            });
            let Some((provider, locality)) = label else {
                return StaticEvaluationOutcome::deny(
                    "POLICY_DENY_RESOURCE",
                    "Référence de modèle incomplète.",
                    "policy",
                );
            };
            // Unleash's DataLocality::LocalOnly is emitted strictly as `local_only`.
            if rules.model_local_only && !locality.eq_ignore_ascii_case("local_only") {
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
    if !parsed_any && (rules.model_local_only || !rules.allowed_model_providers.is_empty()) {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_RESOURCE",
            "Dispatch modèle sans référence permettant de vérifier la politique configurée.",
            "policy",
        );
    }
    StaticEvaluationOutcome::allow("POLICY_ALLOW", "Dispatch modèle autorisé par la politique.")
}

fn evaluate_network_egress(
    input: &NormalizedEvaluateInput,
    rules: &GuardV1PolicyRules,
    hosts: &[String],
) -> StaticEvaluationOutcome {
    if hosts.is_empty() && rules.profile == GuardProfileMode::Strict {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_NETWORK",
            "Sortie réseau sans destination net:<host> déclarée refusée en mode strict.",
            "policy",
        );
    }
    if rules.profile == GuardProfileMode::Strict && input.isolation_mode != "strict" {
        return StaticEvaluationOutcome::deny(
            "POLICY_DENY_ISOLATION",
            "Sortie réseau refusée sans confinement strict.",
            "policy",
        );
    }
    if !hosts.is_empty()
        && hosts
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

    fn request(kind: &str, resources: &[&str]) -> GuardEvaluateRequestV1_1 {
        serde_json::from_value(serde_json::json!({
            "schema_version": "unleash.guard.v1.1",
            "request_id": "req-sample",
            "authorization_evaluation_id": "eval-sample",
            "action_id": "action-sample",
            "action_kind": kind,
            "verb": "inspect",
            "subject": {
                "kind": "invocation", "canonical_key": "principal:sample",
                "principal_id": "sample", "cause_ref": "invocation:sample"
            },
            "target_scope": "project:sample|scope_rev:1|policy_rev:1",
            "resources": resources,
            "resource_count": resources.len(),
            "policy_digest": "policy-sample",
            "intent_digest": "intent-sample",
            "action_deadline_ms": 2000,
            "isolation_requirements": {
                "mode": "strict", "require_process_confinement": true, "required_capabilities": []
            }
        }))
        .unwrap()
    }

    fn evaluate(
        req: &GuardEvaluateRequestV1_1,
        rules: &GuardV1PolicyRules,
    ) -> StaticEvaluationOutcome {
        let input = NormalizedEvaluateInput::from_v1_1(req, &Redactor::new(vec![])).unwrap();
        evaluate_static(&input, rules, &Policy::default(), 1000)
    }

    #[test]
    fn workspace_path_rules_match_whole_normalized_components() {
        let rules = GuardV1PolicyRules {
            allowed_workspace_roots: vec!["/workspace/./project".into()],
            denied_paths: vec!["/reference//archive".into()],
            ..Default::default()
        };
        for (resource, expected) in [
            (
                "path:/workspace/project//notes/./readme",
                WireGuardDecision::Allow,
            ),
            (
                "path:/workspace/project-old/notes",
                WireGuardDecision::RequireApproval,
            ),
            (
                "path:/workspace/project/reference/archive",
                WireGuardDecision::Deny,
            ),
            (
                "path:/workspace/project/reference/archived",
                WireGuardDecision::Allow,
            ),
        ] {
            assert_eq!(
                evaluate(&request("local_write", &[resource]), &rules).decision,
                expected
            );
        }
        assert_eq!(
            evaluate(&request("local_write", &[]), &rules).decision,
            WireGuardDecision::RequireApproval
        );
        let empty_roots = GuardV1PolicyRules {
            allowed_workspace_roots: vec![],
            ..rules
        };
        assert_eq!(
            evaluate(
                &request("local_write", &["path:/workspace/project/doc"]),
                &empty_roots
            )
            .decision,
            WireGuardDecision::RequireApproval
        );
    }

    #[test]
    fn incomplete_inventory_requires_review_and_preserves_known_denials() {
        let strict = GuardV1PolicyRules {
            denied_paths: vec!["archive".into()],
            ..Default::default()
        };
        for (kind, isolation, resource, expected) in [
            (
                "local_read",
                "strict",
                "path:/workspace/doc",
                WireGuardDecision::RequireApproval,
            ),
            (
                "connector_read",
                "standard",
                "connector:docs:sample",
                WireGuardDecision::RequireApproval,
            ),
            (
                "local_write",
                "strict",
                "path:/workspace/archive",
                WireGuardDecision::Deny,
            ),
        ] {
            let mut req = request(kind, &[resource]);
            req.resource_count = 2;
            req.isolation_requirements.mode = isolation.into();
            let outcome = evaluate(&req, &strict);
            assert_eq!(outcome.decision, expected);
            assert!(!outcome.consult_jev);
        }
    }

    #[test]
    fn network_policy_compares_the_entire_endpoint_host() {
        let rules = GuardV1PolicyRules {
            allowed_egress_hosts: vec!["2001:db8::8".into(), "reader.example".into()],
            ..Default::default()
        };
        for resource in [
            "net:[2001:0db8:0:0:0:0:0:8]:443",
            "net:2001:db8::8",
            "net:READER.EXAMPLE.:443",
        ] {
            assert_eq!(
                evaluate(&request("network_egress", &[resource]), &rules).decision,
                WireGuardDecision::Allow
            );
        }
        assert_eq!(
            evaluate(
                &request("network_egress", &["net:reader.example:port"]),
                &rules
            )
            .decision,
            WireGuardDecision::Deny
        );
    }

    #[test]
    fn model_local_only_accepts_the_unleash_locality_label() {
        let rules = GuardV1PolicyRules {
            model_local_only: true,
            allowed_model_providers: vec!["local-server".into()],
            ..Default::default()
        };
        for (resource, expected) in [
            (
                "model:local-server:sample:v2:local_only",
                WireGuardDecision::Allow,
            ),
            // Legacy `"local"` alias is refused fail-closed in V1.
            ("model:local-server:sample:local", WireGuardDecision::Deny),
            (
                "model:local-server:sample:approved_remote",
                WireGuardDecision::Deny,
            ),
        ] {
            assert_eq!(
                evaluate(&request("model_dispatch", &[resource]), &rules).decision,
                expected
            );
        }
    }

    #[test]
    fn target_scope_preserves_global_and_project_identity() {
        let mut req = request("local_read", &["path:/workspace/doc"]);
        let redactor = Redactor::new(vec![]);
        for (scope, project) in [
            ("global", None),
            ("global|scope_rev:0|policy_rev:2", None),
            ("project:sample", Some("sample")),
            ("project:sample|scope_rev:1|policy_rev:2", Some("sample")),
        ] {
            req.target_scope = scope.into();
            let input = NormalizedEvaluateInput::from_v1_1(&req, &redactor).unwrap();
            assert_eq!(input.project_id.as_deref(), project);
        }
        for scope in [
            "",
            "project:",
            "global|scope_rev:1",
            "project:sample|scope_rev:one|policy_rev:2",
        ] {
            req.target_scope = scope.into();
            assert!(NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_err());
        }
    }

    #[test]
    fn resource_count_cannot_be_smaller_than_the_supplied_inventory() {
        let mut req = request("local_read", &["path:/workspace/doc"]);
        req.resource_count = 0;
        assert!(NormalizedEvaluateInput::from_v1_1(&req, &Redactor::new(vec![])).is_err());
    }

    #[test]
    fn structured_isolation_matches_the_broker_confinement_contract() {
        let mut req = request("process_exec", &["path:/workspace/project"]);
        let redactor = Redactor::new(vec![]);
        for (mode, required, valid) in [
            ("standard", false, true),
            ("standard", true, true),
            ("strict", true, true),
            ("strict", false, false),
        ] {
            req.isolation_requirements.mode = mode.into();
            req.isolation_requirements.require_process_confinement = required;
            assert_eq!(
                NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_ok(),
                valid
            );
        }
    }

    #[test]
    fn legacy_evaluation_identity_fits_the_durable_receipt() {
        let base_req = || -> GuardEvaluateRequestV1 {
            serde_json::from_value(serde_json::json!({
                "schema_version": "unleash.guard.v1", "request_id": "sample", "action_id": "action-sample",
                "action_kind": "local_read", "target_scope": "global", "policy_digest": "policy-sample",
                "intent_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "attributes": {"evaluation_id":"sample", "verb":"inspect", "subject_kind":"invocation",
                    "principal_id":"sample", "cause_ref":"invocation:sample", "action_deadline_ms":"2000",
                    "isolation_mode":"strict", "resource_count":"0"}
            })).unwrap()
        };
        let redactor = Redactor::new(vec![]);

        // AUD-GUARD-007: evaluation_id closed grammar on v1 (1..=128 ASCII [A-Za-z0-9._:-], no "..")
        for (candidate, expected_ok) in [
            ("x".repeat(128), true),
            ("eval:v1_item-01.ok".to_owned(), true),
            ("x".repeat(129), false),
            ("eval..traversal".to_owned(), false),
            ("eval with space".to_owned(), false),
            ("eval-🚀".to_owned(), false),
        ] {
            let mut req = base_req();
            req.attributes.insert("evaluation_id".into(), candidate);
            assert_eq!(
                NormalizedEvaluateInput::from_v1(&req, &redactor).is_ok(),
                expected_ok
            );
        }

        // AUD-GUARD-007: previous_evaluation_id on v1 phase 2 follows the exact same closed grammar
        for (prev, expected_ok) in [
            ("p".repeat(128), true),
            ("prev:eval-1".to_owned(), true),
            ("p".repeat(129), false),
            ("prev..bad".to_owned(), false),
            ("prev bad".to_owned(), false),
            ("prev-🚀".to_owned(), false),
        ] {
            let mut req = base_req();
            req.attributes.insert("previous_evaluation_id".into(), prev);
            req.attributes
                .insert("approval_id".into(), "appr_v1_test".into());
            req.attributes
                .insert("approval_decision".into(), "approved".into());
            req.attributes
                .insert("approval_actor_id".into(), "human:alice".into());
            req.attributes
                .insert("approval_digest".into(), "sha256:abcd".into());
            assert_eq!(
                NormalizedEvaluateInput::from_v1(&req, &redactor).is_ok(),
                expected_ok
            );
        }

        // AUD-GUARD-007: intent_digest closed ASCII grammar (65 emoji / >128 / whitespace rejected)
        for (digest, expected_ok) in [
            ("d".repeat(128), true),
            (
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
                true,
            ),
            ("d".repeat(129), false),
            ("🚀".repeat(65), false),
            ("intent with space".to_owned(), false),
        ] {
            let mut req = base_req();
            req.intent_digest = digest;
            assert_eq!(
                NormalizedEvaluateInput::from_v1(&req, &redactor).is_ok(),
                expected_ok
            );
        }
    }

    #[test]
    fn versioned_references_retain_an_addressable_revocation_key() {
        let mut req = request("local_read", &["path:/workspace/doc"]);
        let redactor = Redactor::new(vec![]);
        req.attributes.insert("skill_id".into(), "formatter".into());
        assert!(NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_err());
        req.attributes.insert("skill_version".into(), "two".into());
        assert!(NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_err());
        req.attributes.insert("skill_version".into(), "2".into());
        let input = NormalizedEvaluateInput::from_v1_1(&req, &redactor).unwrap();
        assert!(
            input
                .subject_keys_for_revocation()
                .contains(&"skill:formatter@2".into())
        );
        req.subject.principal_id = "p".repeat(512);
        req.subject.canonical_key = format!("principal:{}", req.subject.principal_id);
        assert!(NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_err());
    }

    #[test]
    fn structured_primary_identity_uses_typed_fields_in_broker_order() {
        let redactor = Redactor::new(vec![]);
        let mut req = request("local_read", &["path:/workspace/doc"]);
        req.subject.cause_ref = "mission:sample".into();
        for (kind, inv, replay, agent, expected) in [
            ("invocation", None, None, None, "principal:sample"),
            ("control_plane", None, None, None, "principal:sample"),
            ("invocation", Some("run"), None, None, "invocation:run"),
            (
                "invocation",
                Some("run"),
                None,
                Some("worker"),
                "agent:worker",
            ),
            ("replay", None, Some("replay"), None, "replay_worker:replay"),
        ] {
            req.subject.kind = kind.into();
            req.subject.invocation_id = inv.map(str::to_owned);
            req.subject.replay_worker_id = replay.map(str::to_owned);
            req.subject.agent_id = agent.map(str::to_owned);
            req.subject.canonical_key = expected.into();
            let input = NormalizedEvaluateInput::from_v1_1(&req, &redactor).unwrap();
            assert!(
                input
                    .subject_keys_for_revocation()
                    .iter()
                    .any(|key| key == expected)
            );
            req.subject.canonical_key = "principal:other".into();
            assert!(NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_err());
        }
    }

    #[test]
    fn indexed_agent_and_project_ids_fit_event_correlation_columns() {
        let redactor = Redactor::new(vec![]);
        let mut req = request("local_read", &["path:/workspace/doc"]);
        for length in [256, 257] {
            let id = "a".repeat(length);
            req.target_scope = format!("project:{id}");
            assert_eq!(
                NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_ok(),
                length == 256
            );
            req.target_scope = "global".into();
            req.subject.canonical_key = format!("agent:{id}");
            req.subject.agent_id = Some(id);
            assert_eq!(
                NormalizedEvaluateInput::from_v1_1(&req, &redactor).is_ok(),
                length == 256
            );
            req.subject.agent_id = None;
            req.subject.canonical_key = "principal:sample".into();
        }
    }

    #[test]
    fn git_labels_apply_path_rules_to_the_repository() {
        let rules = GuardV1PolicyRules {
            denied_paths: vec!["archive".into()],
            ..Default::default()
        };
        for (reference, expected) in [
            (
                "git:/workspace/current:refs/heads/topic",
                WireGuardDecision::Allow,
            ),
            (
                "git:/workspace/archive:refs/heads/topic",
                WireGuardDecision::Deny,
            ),
        ] {
            let req = request("git_local_write", &[reference]);
            assert_eq!(evaluate(&req, &rules).decision, expected);
        }
    }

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
        assert!(is_ssrf_sensitive_host("LOCALHOST."));
        assert!(is_ssrf_sensitive_host("100.64.0.0"));
        assert!(is_ssrf_sensitive_host("100.127.255.255"));
        assert!(is_ssrf_sensitive_host("fe80::1"));
        assert!(is_ssrf_sensitive_host("::ffff:127.0.0.1"));
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
        assert!(is_ssrf_sensitive_host("64:ff9b::169.254.169.254"));
        assert!(is_ssrf_sensitive_host("64:ff9b::127.0.0.1"));
        assert!(is_ssrf_sensitive_host("64:ff9b:1::10.0.0.1"));
        // IPv4-compatible (::/96) and IPv4-translated (::ffff:0:0:0/96)
        assert!(is_ssrf_sensitive_host("::127.0.0.1"));
        assert!(is_ssrf_sensitive_host("::169.254.169.254"));
        assert!(is_ssrf_sensitive_host("::ffff:0:127.0.0.1"));
        // 6to4 (2002::/16), Teredo (2001::/32), Documentation (2001:db8::/32), Site-Local (fec0::/10)
        assert!(is_ssrf_sensitive_host("2002:7f00:1::1"));
        assert!(is_ssrf_sensitive_host("2002:a9fe:a9fe::1"));
        assert!(is_ssrf_sensitive_host(
            "2001:0:4136:e378:8000:63bf:3fff:fdd2"
        ));
        assert!(is_ssrf_sensitive_host("2001:db8::1"));
        assert!(is_ssrf_sensitive_host("fec0::1"));
        assert!(is_ssrf_sensitive_host("fc00::1"));
        assert!(is_ssrf_sensitive_host("fd12:3456:789a::1"));
        // Real global unicast IPv4 / IPv6 and public DNS names remain allowed
        assert!(!is_ssrf_sensitive_host("100.128.0.0"));
        assert!(!is_ssrf_sensitive_host("api.github.com"));
        assert!(!is_ssrf_sensitive_host("8.8.8.8"));
        assert!(!is_ssrf_sensitive_host("2606:4700:4700::1111"));
    }

    #[test]
    fn binary_hmac_key_registers_hex_and_base64_in_redactor() {
        use base64::Engine as _;
        let raw = vec![
            0xff, 0x00, 0xab, 0xcd, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22,
            0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
            0x02, 0x03, 0x04, 0x05,
        ];
        let cfg = GuardV1Config::default()
            .with_default_hmac_key(raw.clone())
            .unwrap();
        let secrets = cfg.redaction_secrets();
        assert!(secrets.contains(&hex::encode(&raw)));
        assert!(secrets.contains(&hex::encode(&raw).to_ascii_uppercase()));
        assert!(secrets.contains(&base64::engine::general_purpose::STANDARD.encode(&raw)));
        assert!(secrets.contains(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw)));
    }

    #[test]
    fn cdx_guard_019_previous_hmac_keys_redacted_and_kid_verification_fail_closed() {
        use base64::Engine as _;
        let active_key = b"active-hmac-secret-material-0123456789".to_vec();
        let prev_key = b"previous-hmac-secret-material-9876543210".to_vec();
        let mut tenant = GuardV1TenantConfig::default();
        tenant.hmac_key = Some(active_key.clone());
        tenant.hmac_key_id = Some("kid-active".into());
        tenant.hmac_previous_keys = vec![GuardV1HmacKeyEntry {
            key_id: "kid-prev".into(),
            key: prev_key.clone(),
        }];
        tenant.validate().expect("valid rotation config");
        let cfg = GuardV1Config {
            default_tenant: tenant.clone(),
            ..GuardV1Config::default()
        };
        let secrets = cfg.redaction_secrets();
        assert!(secrets.contains(&String::from_utf8(prev_key.clone()).unwrap()));
        assert!(secrets.contains(&hex::encode(&prev_key)));
        assert!(secrets.contains(&base64::engine::general_purpose::STANDARD.encode(&prev_key)));

        let domain = b"test.domain.v1";
        let payload = br#"{"ok":true}"#;
        let sig_active = jcs::hmac_sha256_hex_with_domain(&active_key, domain, payload).unwrap();
        let sig_prev = jcs::hmac_sha256_hex_with_domain(&prev_key, domain, payload).unwrap();
        assert!(tenant.verify_hmac_hex_with_kid(domain, payload, &sig_active, Some("kid-active")));
        assert!(tenant.verify_hmac_hex_with_kid(domain, payload, &sig_prev, Some("kid-prev")));
        assert!(
            !tenant.verify_hmac_hex_with_kid(domain, payload, &sig_active, Some("kid-prev")),
            "cross-kid verification must fail closed"
        );
        assert!(
            !tenant.verify_hmac_hex_with_kid(domain, payload, &sig_prev, Some("kid-unknown")),
            "unknown kid must fail closed"
        );
        tenant.hmac_previous_keys.clear();
        assert!(
            !tenant.verify_hmac_hex_with_kid(domain, payload, &sig_prev, Some("kid-prev")),
            "retired previous key must fail closed"
        );
    }
}
