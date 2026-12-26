//! Mode 2 Persistent Unleash Workspaces with Zero-Trust Web UI (`aifm.persistent-workspace.v1`).
//!
//! Coordinates with:
//! - Mandat 42 (`Unleash`): `persistent_confined_ui` mode (`UNLEASH_WEB_BASE_PATH`,
//!   HMAC-signed `x-aiguard-*` proxy identity headers, mandatory GuardPort v1.1 + AIFM C14).
//! - Mandat 43 (`ovpt-aifm`): Mode 2 lifecycle, quotas, and `/ui-ticket` issuance.
//! - Mandat 44 (`ovpt-hector`): 1-click browser access via AIFM -> AI-Guard UI proxy.
//!
//! Non-negotiable invariants (fail-closed):
//! - Zero host port publication (`-p` / `hostPort` forbidden); all UI traffic traverses
//!   AI-Guard's authenticated `/ui-proxy/workspaces/{workspace_id}/*` reverse proxy.
//! - Zero LLM/OAuth secrets in container/Pod env or mounts (`verify_worker_zero_llm_secrets`).
//! - Hardened Docker (`--runtime=runsc|kata*`, `--pull=never`, `--read-only`, `--cap-drop=ALL`,
//!   `no-new-privileges`, `1000:1000`, verified `Internal == true` network, dedicated volume
//!   `aig-pw-*`).
//! - Hardened Kubernetes (PSS `restricted`, `ReadWriteOncePod` PVC, strict `NetworkPolicy`
//!   allowing ONLY `gateway -> unleash-web` and `pod -> GuardPort mTLS + AIFM C14 mTLS`).
//! - Single-use `ui-ticket` (stored as SHA-256 hash only) exchanged into a cookie bound
//!   cryptographically to `(tenant_id, owner_principal_id, workspace_id, generation)`.

use crate::egress::browser_profile::verify_worker_zero_llm_secrets;
use crate::runtime::kubernetes::{
    ExecPodError, KubernetesAuthorityV1, KubernetesCredentials, KubernetesError, KubernetesResult,
    MissionRequestPurpose, Transport,
    runtime_class::{
        is_qualified_kernel_isolation_handler, network_policy_has_public_ip_block,
        network_policy_has_wildcard_egress,
    },
};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const PERSISTENT_WORKSPACE_SCHEMA_V1: &str = "aifm.persistent-workspace.v1";
/// Strictly path-scoped workspace session cookie (`Path=/ui-proxy/workspaces/{workspace_id};
/// Secure; HttpOnly; SameSite=Strict`, PISTE-GUARD-04) so the browser never transmits the
/// workspace session cookie to `/auth/oidc/*`, `/api/v1/human/*`, or sibling workspaces.
pub const UI_PROXY_COOKIE_NAME: &str = "__Secure-aiguard_ws_ui";
pub const UI_PROXY_PATH_PREFIX: &str = "/ui-proxy/workspaces";
pub const DEFAULT_UNLEASH_WEB_PORT: u16 = 3000;
pub const MIN_UI_TICKET_TTL_SECS: u64 = 10;
pub const MAX_UI_TICKET_TTL_SECS: u64 = 120;
pub const DEFAULT_UI_TICKET_TTL_SECS: u64 = 60;
pub const DEFAULT_UI_SESSION_TTL_SECS: u64 = 8 * 3600;
pub const MAX_WORKSPACE_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
pub const PROXY_IDENTITY_HMAC_DOMAIN: &[u8] = b"aiguard.ui_proxy.identity.v1\0";
const PROXY_IDENTITY_HMAC_DOMAIN_V2: &[u8] = b"aiguard.ui_proxy.identity.v2\0";
pub const PROXY_TICKET_BINDING_HMAC_DOMAIN: &[u8] = b"aiguard.ui_proxy.ticket_binding.v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PersistentWorkspaceStateV1 {
    Provisioning,
    Running,
    Paused,
    Stopped,
    Killed,
    Error,
}

impl PersistentWorkspaceStateV1 {
    pub(super) const fn can_start(self) -> bool {
        !matches!(self, Self::Running | Self::Killed)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "PROVISIONING",
            Self::Running => "RUNNING",
            Self::Paused => "PAUSED",
            Self::Stopped => "STOPPED",
            Self::Killed => "KILLED",
            Self::Error => "ERROR",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "PROVISIONING" => Some(Self::Provisioning),
            "RUNNING" => Some(Self::Running),
            "PAUSED" => Some(Self::Paused),
            "STOPPED" => Some(Self::Stopped),
            "KILLED" => Some(Self::Killed),
            "ERROR" => Some(Self::Error),
            _ => None,
        }
    }
}

#[test]
fn repeated_workspace_start_preserves_the_active_generation() {
    use PersistentWorkspaceStateV1::*;
    assert!(Provisioning.can_start());
    assert!(Paused.can_start());
    assert!(Stopped.can_start());
    assert!(Error.can_start());
    assert!(!Killed.can_start());
    assert!(!Running.can_start());
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentWorkspaceRuntimeKindV1 {
    #[default]
    Docker,
    Kubernetes,
}

impl PersistentWorkspaceRuntimeKindV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Kubernetes => "kubernetes",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "docker" => Some(Self::Docker),
            "kubernetes" => Some(Self::Kubernetes),
            _ => None,
        }
    }
}

const fn default_cpu_millicores() -> u32 {
    1_000
}
const fn default_memory_mib() -> u32 {
    1_024
}
const fn default_storage_gib() -> u32 {
    10
}
const fn default_pids_limit() -> u32 {
    256
}
const fn default_idle_sleep_secs() -> u64 {
    1_800
}
const fn default_ttl_secs() -> u64 {
    7 * 24 * 3600
}
const fn default_internal_ui_port() -> u16 {
    DEFAULT_UNLEASH_WEB_PORT
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentWorkspaceResourcesV1 {
    #[serde(default = "default_cpu_millicores")]
    pub cpu_millicores: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u32,
    #[serde(default = "default_storage_gib")]
    pub storage_gib: u32,
    #[serde(default = "default_pids_limit")]
    pub pids_limit: u32,
}

impl Default for PersistentWorkspaceResourcesV1 {
    fn default() -> Self {
        Self {
            cpu_millicores: default_cpu_millicores(),
            memory_mib: default_memory_mib(),
            storage_gib: default_storage_gib(),
            pids_limit: default_pids_limit(),
        }
    }
}

impl PersistentWorkspaceResourcesV1 {
    pub fn validate(&self) -> Result<(), String> {
        if !(100..=16_000).contains(&self.cpu_millicores) {
            return Err("cpu_millicores must be between 100 and 16000".into());
        }
        if !(128..=16_384).contains(&self.memory_mib) {
            return Err("memory_mib must be between 128 and 16384".into());
        }
        if !(1..=100).contains(&self.storage_gib) {
            return Err("storage_gib must be between 1 and 100".into());
        }
        if !(32..=1_024).contains(&self.pids_limit) {
            return Err("pids_limit must be between 32 and 1024".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentWorkspaceC14RelayConfigV1 {
    pub relay_url: String,
    pub model_profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_secret_name: Option<String>,
    pub guardport_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_url: Option<String>,
    #[serde(default = "default_internal_ui_port")]
    pub internal_ui_port: u16,
}

impl PersistentWorkspaceC14RelayConfigV1 {
    pub fn validate(&self) -> Result<(), String> {
        validate_https_url(&self.relay_url, "relay_url")?;
        validate_https_url(&self.guardport_url, "guardport_url")?;
        if let Some(ret) = &self.return_url {
            validate_https_url(ret, "return_url")?;
        }
        if self.model_profile_id.trim().is_empty()
            || self.model_profile_id.len() > 128
            || !self
                .model_profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err("invalid model_profile_id".into());
        }
        if let Some(sec) = &self.mtls_secret_name
            && (sec.is_empty()
                || sec.len() > 253
                || !sec.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
                }))
        {
            return Err("invalid mtls_secret_name".into());
        }
        if self.internal_ui_port < 1024 {
            return Err("internal_ui_port must be an unprivileged port (>= 1024)".into());
        }
        Ok(())
    }
}

fn validate_https_url(raw: &str, field: &str) -> Result<(), String> {
    if raw.len() > 512 || !raw.starts_with("https://") {
        return Err(format!("{field} must be a bounded https:// URL"));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#'))
    {
        return Err(format!(
            "{field} contains forbidden characters (credentials/query/fragment)"
        ));
    }
    Ok(())
}

/// Closed request body for `POST /api/v1/installations/{id}/persistent-workspaces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePersistentWorkspaceRequestV1 {
    pub schema_version: String,
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    /// Optional explicit tenant_id — if provided, MUST equal the authenticated installation's tenant_id.
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    pub owner_principal_id: String,
    #[serde(default)]
    pub owner_display_name: Option<String>,
    pub label: String,
    pub image_digest: String,
    #[serde(default)]
    pub resources: PersistentWorkspaceResourcesV1,
    #[serde(default = "default_idle_sleep_secs")]
    pub idle_sleep_secs: u64,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub runtime_kind: PersistentWorkspaceRuntimeKindV1,
    pub c14_relay_config: PersistentWorkspaceC14RelayConfigV1,
    /// Optional business data-workspace UUID (`ovpt.workspaces.v1`), immutable once bound.
    #[serde(default)]
    pub data_workspace_id: Option<Uuid>,
    /// Optional non-PII readable business data-workspace slug (e.g. `ws-rh`).
    #[serde(default)]
    pub data_workspace_slug: Option<String>,
}

impl CreatePersistentWorkspaceRequestV1 {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != PERSISTENT_WORKSPACE_SCHEMA_V1 {
            return Err("unsupported schema_version".into());
        }
        if self.workspace_id.is_some_and(|id| id.is_nil()) {
            return Err("workspace_id cannot be nil".into());
        }
        validate_principal_id(&self.owner_principal_id)?;
        if let Some(name) = &self.owner_display_name {
            validate_display_text(name, "owner_display_name", 128)?;
        }
        validate_display_text(&self.label, "label", 128)?;
        if !(60..=86_400).contains(&self.idle_sleep_secs) {
            return Err("idle_sleep_secs must be between 60 and 86400".into());
        }
        if !(300..=30 * 24 * 3600).contains(&self.ttl_secs) {
            return Err("ttl_secs must be between 300 and 2592000".into());
        }
        self.resources.validate()?;
        self.c14_relay_config.validate()?;
        crate::aifm::model::validate_optional_data_workspace(
            self.data_workspace_id,
            self.data_workspace_slug.as_deref(),
            false,
        )
        .map_err(str::to_owned)?;
        Ok(())
    }
}

pub fn validate_principal_id(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 256 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid owner_principal_id".into());
    }
    Ok(())
}

fn validate_display_text(raw: &str, field: &str, max_len: usize) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed
            .chars()
            .any(|c| c.is_control() || crate::guard_v1::wire::is_forbidden_bidi_char(c))
    {
        return Err(format!("invalid {field}"));
    }
    Ok(())
}

/// Canonical persistent Unleash workspace view (`aifm.persistent-workspace.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkspaceRecordV1 {
    pub schema_version: String,
    pub workspace_id: Uuid,
    pub installation_id: Uuid,
    pub tenant_id: Uuid,
    pub owner_principal_id: String,
    pub owner_display_name: String,
    pub label: String,
    pub state: PersistentWorkspaceStateV1,
    pub generation: u64,
    pub runtime_kind: PersistentWorkspaceRuntimeKindV1,
    pub image_digest: String,
    pub image_ref: String,
    pub volume_name: String,
    pub workload_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internal_ui_endpoint: Option<String>,
    pub ui_base_path: String,
    pub resources: PersistentWorkspaceResourcesV1,
    pub idle_sleep_secs: u64,
    pub ttl_secs: u64,
    pub c14_relay_config: PersistentWorkspaceC14RelayConfigV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_checkpoint_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_checkpoint_bytes: Option<u64>,
    pub storage_bytes_used: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_active_at: i64,
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub killed_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kill_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

impl PersistentWorkspaceRecordV1 {
    /// Admission and completion both require a live workspace, including on resume.
    pub const fn can_start_at(&self, now_unix: i64) -> bool {
        // A durable kill request precedes runtime confirmation and the KILLED transition.
        self.state.can_start() && self.kill_reason.is_none() && now_unix < self.expires_at
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkspaceListResponseV1 {
    pub schema_version: String,
    pub items: Vec<PersistentWorkspaceRecordV1>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentWorkspaceActionRequestV1 {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub data_workspace_id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkspaceCheckpointResponseV1 {
    pub schema_version: String,
    pub workspace_id: Uuid,
    pub checkpoint_id: Uuid,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at: i64,
    pub audit_seq: i64,
    pub audit_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueUiTicketRequestV1 {
    pub schema_version: String,
    pub owner_principal_id: String,
    #[serde(default)]
    pub owner_display_name: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub data_workspace_id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiTicketResponseV1 {
    pub schema_version: String,
    pub workspace_id: Uuid,
    pub ticket: String,
    pub exchange_path: String,
    pub ui_base_path: String,
    pub expires_at: i64,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
    /// OPUS-033: absolute browser origin serving this workspace UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_origin: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillPersistentWorkspaceRequestV1 {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub remove_volume: bool,
    #[serde(default)]
    pub data_workspace_id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkspaceDeleteResponseV1 {
    pub schema_version: String,
    pub workspace_id: Uuid,
    pub state: PersistentWorkspaceStateV1,
    pub volume_removed: bool,
    /// CLD-087: Honest volume erasure outcome (`deleted`, `retained_or_purge_pending`, or
    /// `not_requested`). Never attests `deleted` while cluster storage retains or archives data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_erasure_status: Option<String>,
    pub ui_sessions_revoked: u64,
}

/// Verified UI proxy session context returned on every HTTP/SSE/WebSocket request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUiProxySessionV1 {
    pub session_id: Uuid,
    pub workspace_id: Uuid,
    pub installation_id: Uuid,
    pub tenant_id: Uuid,
    pub owner_principal_id: String,
    pub owner_display_name: String,
    pub generation: u64,
    pub internal_ui_endpoint: String,
    pub proxy_hmac_key: Vec<u8>,
    pub expires_at: i64,
    pub data_workspace_id: Option<Uuid>,
    pub data_workspace_slug: Option<String>,
}

/// Outcome of validating a UI proxy session against a requested `workspace_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiProxyAccessError {
    /// Missing, malformed, expired, or unknown cookie/ticket (`401 Unauthorized`).
    Unauthorized(&'static str),
    /// Valid session or ticket attempting cross-tenant, cross-owner, wrong-workspace,
    /// paused/stopped/killed workspace, or live Kill-Switch revoked access (`403 Forbidden`).
    Forbidden(&'static str),
    /// Backing store unavailable (`503 Service Unavailable`).
    Unavailable(&'static str),
}

/// Compute lowercase hex SHA-256 of arbitrary bytes.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Generate a 32-byte (64-hex) cryptographically secure opaque token via `ring::rand::SystemRandom`.
pub fn generate_opaque_secret_token() -> Result<String, &'static str> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf).map_err(|_| "csprng_failed")?;
    Ok(hex::encode(buf))
}

/// Derive a dedicated per-workspace 32-byte HMAC-SHA256 signing key (Zero-Secret: never an LLM key).
pub fn generate_proxy_hmac_key() -> Result<Vec<u8>, &'static str> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf).map_err(|_| "csprng_failed")?;
    Ok(buf.to_vec())
}

/// Compute the deterministic HMAC-SHA256 signature attached by AI-Guard's UI proxy to
/// every forwarded HTTP/SSE/WebSocket request toward `unleash-web` (Mandat 42).
///
/// Canonical message (unscoped / legacy-compatible when `data_workspace_id` is `None`):
/// `aiguard.ui_proxy.identity.v1\0` || `tenant_id` || `\n` || `owner_principal_id` || `\n`
/// || `owner_display_name` || `\n` || `workspace_id` || `\n` || `generation` || `\n` || `ts_unix`
pub fn sign_proxy_identity_headers(
    hmac_key: &[u8],
    tenant_id: Uuid,
    owner_principal_id: &str,
    owner_display_name: &str,
    workspace_id: Uuid,
    generation: u64,
    ts_unix: i64,
) -> Result<String, &'static str> {
    sign_proxy_identity_headers_scoped(
        hmac_key,
        tenant_id,
        owner_principal_id,
        owner_display_name,
        workspace_id,
        None,
        generation,
        ts_unix,
    )
}

/// Scoped variant binding optional `data_workspace_id` (`X-AIGuard-Data-Workspace-Id`)
/// into `x-aiguard-auth-sig` using the canonical v2 domain for linked workspaces.
/// Without a data workspace, uses the v1 representation.
#[allow(clippy::too_many_arguments)]
pub fn sign_proxy_identity_headers_scoped(
    hmac_key: &[u8],
    tenant_id: Uuid,
    owner_principal_id: &str,
    owner_display_name: &str,
    workspace_id: Uuid,
    data_workspace_id: Option<Uuid>,
    generation: u64,
    ts_unix: i64,
) -> Result<String, &'static str> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| "invalid_hmac_key")?;
    let domain = if data_workspace_id.is_some() {
        PROXY_IDENTITY_HMAC_DOMAIN_V2
    } else {
        PROXY_IDENTITY_HMAC_DOMAIN
    };
    mac.update(domain);
    mac.update(tenant_id.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(owner_principal_id.as_bytes());
    mac.update(b"\n");
    mac.update(owner_display_name.as_bytes());
    mac.update(b"\n");
    mac.update(workspace_id.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(generation.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(ts_unix.to_string().as_bytes());
    if let Some(dws) = data_workspace_id {
        mac.update(b"\n");
        mac.update(dws.to_string().as_bytes());
    }
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify an `x-aiguard-auth-sig` header in constant time (matches Mandat 42 Unleash verification).
#[allow(clippy::too_many_arguments)]
pub fn verify_proxy_identity_signature(
    hmac_key: &[u8],
    tenant_id: Uuid,
    owner_principal_id: &str,
    owner_display_name: &str,
    workspace_id: Uuid,
    generation: u64,
    ts_unix: i64,
    presented_sig_hex: &str,
) -> bool {
    verify_proxy_identity_signature_scoped(
        hmac_key,
        tenant_id,
        owner_principal_id,
        owner_display_name,
        workspace_id,
        None,
        generation,
        ts_unix,
        presented_sig_hex,
    )
}

/// Verify an `x-aiguard-auth-sig` header bound to optional `data_workspace_id` in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_proxy_identity_signature_scoped(
    hmac_key: &[u8],
    tenant_id: Uuid,
    owner_principal_id: &str,
    owner_display_name: &str,
    workspace_id: Uuid,
    data_workspace_id: Option<Uuid>,
    generation: u64,
    ts_unix: i64,
    presented_sig_hex: &str,
) -> bool {
    let Ok(expected) = sign_proxy_identity_headers_scoped(
        hmac_key,
        tenant_id,
        owner_principal_id,
        owner_display_name,
        workspace_id,
        data_workspace_id,
        generation,
        ts_unix,
    ) else {
        return false;
    };
    let expected_bytes = expected.as_bytes();
    let presented_bytes = presented_sig_hex.as_bytes();
    expected_bytes.len() == presented_bytes.len()
        && crate::audit::constant_time_eq(expected_bytes, presented_bytes)
}

/// Cryptographically bind a single-use UI ticket hash to the exact tuple
/// `(tenant_id, data_workspace_id, actor_id, persistent_workspace_id, generation)`.
pub fn sign_ui_ticket_binding(
    hmac_key: &[u8],
    ticket_sha256: &str,
    tenant_id: Uuid,
    data_workspace_id: Option<Uuid>,
    actor_id: &str,
    workspace_id: Uuid,
    generation: u64,
) -> Result<String, &'static str> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| "invalid_hmac_key")?;
    mac.update(PROXY_TICKET_BINDING_HMAC_DOMAIN);
    mac.update(ticket_sha256.as_bytes());
    mac.update(b"\n");
    mac.update(tenant_id.to_string().as_bytes());
    mac.update(b"\n");
    if let Some(dws) = data_workspace_id {
        mac.update(dws.to_string().as_bytes());
    } else {
        mac.update(b"-");
    }
    mac.update(b"\n");
    mac.update(actor_id.as_bytes());
    mac.update(b"\n");
    mac.update(workspace_id.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(generation.to_string().as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify a stored UI ticket cryptographic binding MAC in constant time.
#[allow(clippy::too_many_arguments)]
pub fn verify_ui_ticket_binding(
    hmac_key: &[u8],
    ticket_sha256: &str,
    tenant_id: Uuid,
    data_workspace_id: Option<Uuid>,
    actor_id: &str,
    workspace_id: Uuid,
    generation: u64,
    stored_mac_hex: &str,
) -> bool {
    let Ok(expected) = sign_ui_ticket_binding(
        hmac_key,
        ticket_sha256,
        tenant_id,
        data_workspace_id,
        actor_id,
        workspace_id,
        generation,
    ) else {
        return false;
    };
    let expected_bytes = expected.as_bytes();
    let stored_bytes = stored_mac_hex.as_bytes();
    expected_bytes.len() == stored_bytes.len()
        && crate::audit::constant_time_eq(expected_bytes, stored_bytes)
}

/// Deterministic hardened volume name (`aig-pw-<tenant8>-<workspace8>`).
pub fn workspace_volume_name(tenant_id: Uuid, workspace_id: Uuid) -> String {
    let t = tenant_id.simple().to_string();
    let w = workspace_id.simple().to_string();
    format!("aig-pw-{}-{}", &t[..8], &w[..8])
}

/// Allocate the checkpoint receipt ID and its archive name before capture.
pub fn workspace_checkpoint_target(workspace_id: Uuid, now: i64) -> (Uuid, String) {
    let checkpoint_id = Uuid::new_v4();
    (
        checkpoint_id,
        workspace_checkpoint_archive(workspace_id, now, checkpoint_id),
    )
}

pub fn workspace_checkpoint_archive(workspace_id: Uuid, at: i64, checkpoint_id: Uuid) -> String {
    format!("ws-{workspace_id}-{at}-{checkpoint_id}.tar.gz")
}

/// Deterministic hardened container/Pod name (`aig-pw-ws-<workspace12>`).
pub fn workspace_workload_name(workspace_id: Uuid) -> String {
    let w = workspace_id.simple().to_string();
    format!("aig-pw-ws-{}", &w[..12])
}

/// OPUS-033: `https://{workspace}.<suffix>` gives every workspace its own browser origin.
pub(crate) const UI_PROXY_WORKSPACE_ORIGIN_TEMPLATE: &str = "https://{workspace}.";

/// Derive the concrete browser origin serving `workspace_id` from a configured
/// fixed `ui_proxy_origin` or a `https://{workspace}.<suffix>` template (OPUS-033).
pub(crate) fn derive_ui_proxy_origin(configured: &str, workspace_id: Uuid) -> String {
    match configured.strip_prefix(UI_PROXY_WORKSPACE_ORIGIN_TEMPLATE) {
        Some(suffix) => format!("https://w-{}.{suffix}", workspace_id.simple()),
        None => configured.to_owned(),
    }
}

/// Build the strictly Zero-Secret environment map injected into a persistent Unleash worker
/// (validated via `verify_worker_zero_llm_secrets` before emission).
pub fn build_zero_secret_worker_env(
    record: &PersistentWorkspaceRecordV1,
    ui_proxy_origin: Option<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    env.insert("UNLEASH_MODE".into(), "persistent_confined_ui".into());
    env.insert("UNLEASH_WEB_BASE_PATH".into(), record.ui_base_path.clone());
    if let Some(origin) = ui_proxy_origin {
        env.insert(
            "UNLEASH_WEB_PUBLIC_ORIGIN".into(),
            derive_ui_proxy_origin(origin, record.workspace_id),
        );
    }
    env.insert(
        "UNLEASH_WEB_PORT".into(),
        record.c14_relay_config.internal_ui_port.to_string(),
    );
    env.insert(
        "UNLEASH_STATE_DIR".into(),
        "/workspace/.unleash-state".into(),
    );
    env.insert(
        "UNLEASH_GUARD_URL".into(),
        record.c14_relay_config.guardport_url.clone(),
    );
    env.insert("UNLEASH_GUARD_MODE".into(), "required_fail_closed".into());
    env.insert(
        "UNLEASH_C14_RELAY_URL".into(),
        record.c14_relay_config.relay_url.clone(),
    );
    env.insert(
        "UNLEASH_MODEL_PROFILE".into(),
        record.c14_relay_config.model_profile_id.clone(),
    );
    if let Some(ret) = &record.c14_relay_config.return_url {
        env.insert("UNLEASH_RETURN_URL".into(), ret.clone());
    }
    env.insert(
        "AIGUARD_WORKSPACE_ID".into(),
        record.workspace_id.to_string(),
    );
    env.insert("AIGUARD_TENANT_ID".into(), record.tenant_id.to_string());
    if let Some(dws_id) = record.data_workspace_id {
        env.insert("AIGUARD_DATA_WORKSPACE_ID".into(), dws_id.to_string());
    }
    if let Some(dws_slug) = &record.data_workspace_slug {
        env.insert("AIGUARD_DATA_WORKSPACE_SLUG".into(), dws_slug.clone());
    }
    env.insert(
        "AIGUARD_OWNER_PRINCIPAL_ID".into(),
        record.owner_principal_id.clone(),
    );
    env.insert(
        "AIGUARD_PROXY_AUTH_KEY_FILE".into(),
        "/run/secrets/ui-proxy-hmac.key".into(),
    );
    env.insert("TMPDIR".into(), "/tmp".into());

    let keys: Vec<&str> = env.keys().map(String::as_str).collect();
    verify_worker_zero_llm_secrets(&keys)
        .map_err(|deny| format!("worker env violates Zero-Secret policy: {deny:?}"))?;
    Ok(env)
}

/// gVisor `runsc` or a Kata `kata*` runtime registered in the Docker/Podman daemon, never the
/// daemon default (`runc`, `crun`).
pub(crate) fn is_sandboxed_docker_runtime(runtime: &str) -> bool {
    (runtime == "runsc" || runtime.starts_with("kata"))
        && runtime
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Build the structured `docker run` argv for a hardened persistent Unleash UI container.
/// Zero host shell, zero `-p` port publishing, sandboxed `--runtime`, `--read-only`,
/// `--cap-drop=ALL`, `no-new-privileges:true`, `--user 1000:1000`, verified `--internal`
/// network, dedicated volume.
pub fn build_docker_run_args(
    record: &PersistentWorkspaceRecordV1,
    internal_network: &str,
    runtime: &str,
    proxy_key_host_file: Option<&Path>,
    guard_creds_volume: Option<&str>,
    ui_proxy_origin: Option<&str>,
) -> Result<Vec<String>, String> {
    if internal_network.trim().is_empty()
        || internal_network
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "internal_network must be a non-empty verified --internal Docker network".into(),
        );
    }
    if !is_sandboxed_docker_runtime(runtime) {
        return Err("runtime must be runsc or kata* (daemon default runc refused)".into());
    }
    let env = build_zero_secret_worker_env(record, ui_proxy_origin)?;
    let cpus = format!("{:.3}", f64::from(record.resources.cpu_millicores) / 1000.0);
    let mut args = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--pull=never".to_owned(),
        "--name".to_owned(),
        record.workload_name.clone(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges:true".to_owned(),
        format!("--runtime={runtime}"),
        "--user".to_owned(),
        "1000:1000".to_owned(),
        "--pids-limit".to_owned(),
        record.resources.pids_limit.to_string(),
        "--memory".to_owned(),
        format!("{}m", record.resources.memory_mib),
        "--cpus".to_owned(),
        cpus,
        "--tmpfs".to_owned(),
        "/tmp:rw,noexec,nosuid,size=128m".to_owned(),
        "--network".to_owned(),
        internal_network.to_owned(),
        "--mount".to_owned(),
        format!("type=volume,src={},dst=/workspace", record.volume_name),
        "--label".to_owned(),
        format!("aiguard.tenant_id={}", record.tenant_id),
        "--label".to_owned(),
        format!("aiguard.workspace_id={}", record.workspace_id),
        "--label".to_owned(),
        format!("aiguard.owner_principal_id={}", record.owner_principal_id),
        "--label".to_owned(),
        "aiguard.managed=persistent-unleash-ui".to_owned(),
    ];
    if let Some(dws_id) = record.data_workspace_id {
        args.push("--label".to_owned());
        args.push(format!("ovpt.io/data-workspace-id={dws_id}"));
    }
    if let Some(key_file) = proxy_key_host_file {
        args.push("--mount".to_owned());
        args.push(format!(
            "type=bind,src={},dst=/run/secrets/ui-proxy-hmac.key,readonly",
            key_file.display()
        ));
    }
    if let Some(creds_vol) = guard_creds_volume {
        args.push("--mount".to_owned());
        args.push(format!(
            "type=volume,src={creds_vol},dst=/run/secrets/guardport,readonly"
        ));
    }
    for (k, v) in env {
        args.push("-e".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push(record.image_ref.clone());
    Ok(args)
}

/// Build the dedicated `ReadWriteOncePod` PVC manifest for a Kubernetes persistent workspace.
pub fn build_kubernetes_workspace_pvc(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
    storage_class_name: &str,
) -> Value {
    let mut labels = serde_json::Map::from_iter([
        ("app.kubernetes.io/managed-by".into(), json!("ai-guard")),
        (
            "ai-guard.ovpt.io/component".into(),
            json!("persistent-unleash-workspace"),
        ),
        (
            "ai-guard.ovpt.io/tenant-id".into(),
            json!(record.tenant_id.to_string()),
        ),
        (
            "ai-guard.ovpt.io/workspace-id".into(),
            json!(record.workspace_id.to_string()),
        ),
    ]);
    if let Some(dws_id) = record.data_workspace_id {
        labels.insert(
            "ovpt.io/data-workspace-id".into(),
            json!(dws_id.to_string()),
        );
    }
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": record.volume_name,
            "namespace": namespace,
            "labels": Value::Object(labels)
        },
        "spec": {
            "accessModes": ["ReadWriteOncePod"],
            "volumeMode": "Filesystem",
            "storageClassName": storage_class_name,
            "resources": {
                "requests": {
                    "storage": format!("{}Gi", record.resources.storage_gib)
                }
            }
        }
    })
}

/// Build the strict Kubernetes `NetworkPolicy` isolating a persistent Unleash UI Pod:
/// - Ingress: ONLY from `app: gateway` in namespace `ai-guard` on `internal_ui_port`.
/// - Egress: ONLY to GuardPort (`8443`), the AIFM workspace relay on `engine-v1` (`8447`), and
///   CoreDNS (`k8s-app: kube-dns` in `kube-system`, `53`).
pub fn build_kubernetes_workspace_network_policy(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
) -> Value {
    build_kubernetes_workspace_network_policy_for_peers(namespace, record, "ai-guard", "ovpt-aifm")
}

/// Same strict `NetworkPolicy` as [`build_kubernetes_workspace_network_policy`], parameterized by
/// the server-authoritative gateway and AIFM peer namespaces so isolated stacks (e.g.
/// `ai-guard-airgap` / `ovpt-aifm-airgap`) never receive cross-stack selectors.
///
/// CLD-011: Stack 2 Airgap namespaces (`*-airgap`) omit the L4 UDP/TCP 53 `kube-dns` egress rule
/// so CiliumClusterwideNetworkPolicy `ovtp-airgap-dns-l7` strictly governs internal DNS
/// (`**.cluster.local`, `*.*.k8s.home.arpa`) without an L4 wildcard bypass.
pub fn build_kubernetes_workspace_network_policy_for_peers(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
    gateway_namespace: &str,
    aifm_namespace: &str,
) -> Value {
    let ui_port = record.c14_relay_config.internal_ui_port;
    let is_airgap = namespace.ends_with("-airgap")
        || gateway_namespace.ends_with("-airgap")
        || aifm_namespace.ends_with("-airgap");
    let mut np_labels = serde_json::Map::from_iter([
        ("app.kubernetes.io/managed-by".into(), json!("ai-guard")),
        (
            "ai-guard.ovpt.io/workspace-id".into(),
            json!(record.workspace_id.to_string()),
        ),
    ]);
    if let Some(dws_id) = record.data_workspace_id {
        np_labels.insert(
            "ovpt.io/data-workspace-id".into(),
            json!(dws_id.to_string()),
        );
    }
    let mut egress = vec![
        json!({
            "to": [
                {
                    "namespaceSelector": {
                        "matchLabels": {
                            "kubernetes.io/metadata.name": gateway_namespace
                        }
                    },
                    "podSelector": {
                        "matchLabels": {
                            "app": "gateway"
                        }
                    }
                }
            ],
            "ports": [
                { "protocol": "TCP", "port": 8443 }
            ]
        }),
        json!({
            "to": [
                {
                    "namespaceSelector": {
                        "matchLabels": {
                            "kubernetes.io/metadata.name": aifm_namespace
                        }
                    },
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/name": "engine-v1"
                        }
                    }
                }
            ],
            "ports": [
                { "protocol": "TCP", "port": 8447 }
            ]
        }),
    ];
    if !is_airgap {
        egress.push(json!({
            "to": [
                {
                    "namespaceSelector": {
                        "matchLabels": {
                            "kubernetes.io/metadata.name": "kube-system"
                        }
                    },
                    "podSelector": {
                        "matchLabels": {
                            "k8s-app": "kube-dns"
                        }
                    }
                }
            ],
            "ports": [
                { "protocol": "UDP", "port": 53 },
                { "protocol": "TCP", "port": 53 }
            ]
        }));
    }
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": format!("{}-netpol", record.workload_name),
            "namespace": namespace,
            "labels": Value::Object(np_labels)
        },
        "spec": {
            "podSelector": {
                "matchLabels": {
                    "ai-guard.ovpt.io/workspace-id": record.workspace_id.to_string()
                }
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": gateway_namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": {
                                    "app": "gateway"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "TCP", "port": ui_port }
                    ]
                }
            ],
            "egress": egress
        }
    })
}

/// Kubernetes NetworkPolicies are a union: refuse the start when another policy that may
/// select the workspace Pod opens wildcard egress or a public `ipBlock` (fail-closed,
/// matching CDX-GUARD-007 / OPUS-032).
fn verify_workspace_network_policies(pod: &Value, policies: &Value) -> Result<(), String> {
    let pod_ns = pod["metadata"]["namespace"].as_str();
    let label = |key: &str| pod["metadata"]["labels"][key].as_str();
    let items = policies["items"]
        .as_array()
        .ok_or("NetworkPolicy list unavailable (fail-closed)")?;
    for policy in items {
        if let (Some(expected_ns), Some(item_ns)) =
            (pod_ns, policy["metadata"]["namespace"].as_str())
            && item_ns != expected_ns
        {
            continue;
        }
        let selector = &policy["spec"]["podSelector"];
        let selected = if !selector.is_object() {
            // Malformed selector fails closed as potentially matching.
            true
        } else {
            let labels_malformed = selector
                .get("matchLabels")
                .is_some_and(|v| !v.is_null() && !v.is_object())
                || selector
                    .get("matchLabels")
                    .and_then(Value::as_object)
                    .is_some_and(|map| map.values().any(|v| !v.is_string()));
            let exprs_malformed = selector
                .get("matchExpressions")
                .is_some_and(|v| !v.is_null() && !v.is_array());
            if labels_malformed || exprs_malformed {
                true
            } else {
                // `matchLabels: {k: v}` is the requirement `{key: k, operator: In, values: [v]}`.
                let from_labels = selector["matchLabels"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(key, value)| json!({ "key": key, "operator": "In", "values": [value] }));
                let from_exprs = selector["matchExpressions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .cloned();
                from_labels.chain(from_exprs).all(|expr| {
                    let Some(key) = expr["key"].as_str() else {
                        return true;
                    };
                    let value = label(key);
                    match expr["operator"].as_str() {
                        Some("In") => match expr["values"].as_array() {
                            Some(vs) => value.is_some_and(|v| vs.iter().any(|x| x == v)),
                            None => true,
                        },
                        Some("NotIn") => match expr["values"].as_array() {
                            Some(vs) => !value.is_some_and(|v| vs.iter().any(|x| x == v)),
                            None => true,
                        },
                        Some("Exists") => value.is_some(),
                        Some("DoesNotExist") => value.is_none(),
                        _ => true,
                    }
                })
            }
        };
        let egress = policy.pointer("/spec/egress");
        if selected
            && (network_policy_has_wildcard_egress(egress)
                || network_policy_has_public_ip_block(egress))
        {
            let name = policy["metadata"]["name"].as_str().unwrap_or("?");
            return Err(format!(
                "NetworkPolicy '{name}' may select the workspace Pod with wildcard or public ipBlock egress (fail-closed)"
            ));
        }
    }
    Ok(())
}

/// Build the hardened Kubernetes Pod manifest (PSS `restricted`, RuntimeClass verified,
/// Zero-Secret env, dedicated `/workspace` PVC, read-only mTLS + proxy-key mounts) with
/// default non-root UID/GID `1000:1000`.
#[allow(clippy::too_many_arguments)]
pub fn build_kubernetes_workspace_pod(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
    service_account_name: &str,
    runtime_class_name: &str,
    mtls_secret_name: Option<&str>,
    proxy_key_secret_name: &str,
    ui_proxy_origin: Option<&str>,
) -> Result<Value, String> {
    build_kubernetes_workspace_pod_with_ids(
        namespace,
        record,
        service_account_name,
        runtime_class_name,
        mtls_secret_name,
        proxy_key_secret_name,
        ui_proxy_origin,
        1000,
        1000,
    )
}

/// Build the hardened Kubernetes Pod manifest with explicit non-root UID/GID (and matching
/// `fsGroup`). Useful when gVisor `directfs` mounts an NFSv4.1 PVC exported with a fixed
/// `mapall` non-root UID/GID (e.g. `3101:3001` or `3102:3002`), where a mismatched container
/// UID causes `directfs` `fchown` to fail with `EPERM`.
#[allow(clippy::too_many_arguments)]
pub fn build_kubernetes_workspace_pod_with_ids(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
    service_account_name: &str,
    runtime_class_name: &str,
    mtls_secret_name: Option<&str>,
    proxy_key_secret_name: &str,
    ui_proxy_origin: Option<&str>,
    run_as_user: u32,
    run_as_group: u32,
) -> Result<Value, String> {
    if run_as_user == 0 || run_as_group == 0 {
        return Err("workspace pod run_as_user and run_as_group must be non-root (> 0)".into());
    }
    let mut secret_refs = vec![proxy_key_secret_name];
    if let Some(mtls_secret) = mtls_secret_name {
        secret_refs.push(mtls_secret);
    }
    crate::secret_reload::ensure_zero_secret_worker_bindings(service_account_name, &secret_refs)?;
    if runtime_class_name.trim().is_empty()
        || !(runtime_class_name.eq_ignore_ascii_case("gvisor")
            || runtime_class_name.starts_with("kata"))
    {
        return Err(format!(
            "runtime_class_name '{runtime_class_name}' is not a qualified kernel-isolation class (gvisor/kata*)"
        ));
    }
    let env_map = build_zero_secret_worker_env(record, ui_proxy_origin)?;
    let env_list: Vec<Value> = env_map
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();

    let mut volume_mounts = vec![
        json!({ "name": "workspace", "mountPath": "/workspace" }),
        json!({ "name": "tmp", "mountPath": "/tmp" }),
        json!({
            "name": "ui-proxy-hmac",
            "mountPath": "/run/secrets/ui-proxy-hmac.key",
            "subPath": "ui-proxy-hmac.key",
            "readOnly": true
        }),
    ];
    let mut volumes = vec![
        json!({
            "name": "workspace",
            "persistentVolumeClaim": { "claimName": record.volume_name }
        }),
        json!({
            "name": "tmp",
            "emptyDir": { "sizeLimit": "128Mi" }
        }),
        json!({
            "name": "ui-proxy-hmac",
            "secret": {
                "secretName": proxy_key_secret_name,
                "defaultMode": 256
            }
        }),
    ];
    if let Some(mtls_secret) = mtls_secret_name {
        volume_mounts.push(json!({
            "name": "worker-mtls",
            "mountPath": "/run/secrets/mtls",
            "readOnly": true
        }));
        volumes.push(json!({
            "name": "worker-mtls",
            "secret": {
                "secretName": mtls_secret,
                "items": [
                    { "key": "tls.crt", "path": "tls.crt" },
                    { "key": "tls.key", "path": "tls.key" },
                    { "key": "ca.crt", "path": "ca.crt" }
                ],
                "defaultMode": 256
            }
        }));
    }

    let mut pod_labels = serde_json::Map::from_iter([
        ("app.kubernetes.io/managed-by".into(), json!("ai-guard")),
        (
            "ai-guard.ovpt.io/component".into(),
            json!("persistent-unleash-workspace"),
        ),
        (
            "ai-guard.ovpt.io/tenant-id".into(),
            json!(record.tenant_id.to_string()),
        ),
        (
            "ai-guard.ovpt.io/workspace-id".into(),
            json!(record.workspace_id.to_string()),
        ),
    ]);
    if let Some(dws_id) = record.data_workspace_id {
        pod_labels.insert(
            "ovpt.io/data-workspace-id".into(),
            json!(dws_id.to_string()),
        );
    }

    let cpu_request_m = record.resources.cpu_millicores.min(100);
    let memory_request_mi = record.resources.memory_mib.min(256);

    Ok(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": record.workload_name,
            "namespace": namespace,
            "labels": Value::Object(pod_labels)
        },
        "spec": {
            "serviceAccountName": service_account_name,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "runtimeClassName": runtime_class_name,
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 5,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": run_as_user,
                "runAsGroup": run_as_group,
                "fsGroup": run_as_group,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "containers": [
                {
                    "name": "unleash-worker-ui",
                    "image": record.image_ref,
                    "imagePullPolicy": "IfNotPresent",
                    "ports": [
                        {
                            "name": "unleash-web",
                            "containerPort": record.c14_relay_config.internal_ui_port,
                            "protocol": "TCP"
                        }
                    ],
                    "readinessProbe": {
                        "tcpSocket": {
                            "port": record.c14_relay_config.internal_ui_port
                        },
                        "initialDelaySeconds": 1,
                        "periodSeconds": 1,
                        "timeoutSeconds": 2,
                        "failureThreshold": 45
                    },
                    "env": env_list,
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "readOnlyRootFilesystem": true,
                        "capabilities": { "drop": ["ALL"] }
                    },
                    "resources": {
                        "requests": {
                            "cpu": format!("{cpu_request_m}m"),
                            "memory": format!("{memory_request_mi}Mi")
                        },
                        "limits": {
                            "cpu": format!("{}m", record.resources.cpu_millicores),
                            "memory": format!("{}Mi", record.resources.memory_mib),
                            "ephemeral-storage": "512Mi"
                        }
                    },
                    "volumeMounts": volume_mounts
                }
            ],
            "volumes": volumes
        }
    }))
}

/// Errors returned by [`PersistentWorkspaceBackend`] runtime drivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentWorkspaceBackendError {
    pub message: String,
    pub retryable: bool,
}

impl PersistentWorkspaceBackendError {
    pub fn new(message: impl Into<String>, retryable: bool) -> Self {
        Self {
            message: message.into(),
            retryable,
        }
    }
}

impl fmt::Display for PersistentWorkspaceBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PersistentWorkspaceBackendError {}

/// Validate that an archive filename strictly matches `ws-<uuid>-<unix_ts>-<uuid>.tar.gz`
/// with no path separators, traversal components, or non-ASCII characters.
pub fn validate_checkpoint_archive_name(
    name: &str,
) -> Result<&str, PersistentWorkspaceBackendError> {
    if name.is_empty()
        || name.len() > 160
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.is_ascii()
    {
        return Err(PersistentWorkspaceBackendError::new(
            "invalid checkpoint archive filename",
            false,
        ));
    }
    let Some(stem) = name
        .strip_prefix("ws-")
        .and_then(|s| s.strip_suffix(".tar.gz"))
    else {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint archive filename must match ws-<uuid>-<ts>-<uuid>.tar.gz",
            false,
        ));
    };
    // UUID is 36 ASCII chars (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    // stem = <workspace_uuid:36>-<at>-<checkpoint_uuid:36>
    if stem.len() < 36 + 1 + 1 + 1 + 36 {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint archive filename truncated",
            false,
        ));
    }
    let bytes = stem.as_bytes();
    let ws_part = &stem[..36];
    let ckpt_part = &stem[stem.len() - 36..];
    if bytes[36] != b'-' || bytes[stem.len() - 37] != b'-' {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint archive filename delimiters invalid",
            false,
        ));
    }
    let at_part = &stem[37..stem.len() - 37];
    if Uuid::parse_str(ws_part).is_err()
        || Uuid::parse_str(ckpt_part).is_err()
        || at_part.parse::<i64>().is_err()
        || !at_part.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint archive filename components invalid",
            false,
        ));
    }
    Ok(name)
}

/// Validate a single-segment ASCII checkpoint output filename (no separators,
/// traversal, or leading dot) for backend-level capture writes.
fn validate_checkpoint_output_filename(
    name: &str,
) -> Result<&str, PersistentWorkspaceBackendError> {
    if name.is_empty()
        || name.len() > 160
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PersistentWorkspaceBackendError::new(
            "invalid checkpoint output filename",
            false,
        ));
    }
    Ok(name)
}

/// Resolve and confine a single-segment output file strictly inside regular directory `root`.
/// Refuses symlinks, parent traversal, and unsafe filenames fail-closed.
fn confine_checkpoint_output_path(
    root: &Path,
    file_name: &str,
) -> Result<PathBuf, PersistentWorkspaceBackendError> {
    let valid_name = validate_checkpoint_output_filename(file_name)?;
    if root
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint directory must not contain parent traversal",
            false,
        ));
    }
    let meta = std::fs::symlink_metadata(root).map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("checkpoint root stat: {e}"), true)
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint root must be a regular directory",
            false,
        ));
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("checkpoint root canonicalize: {e}"), true)
    })?;
    let candidate = canonical_root.join(valid_name);
    if candidate.parent() != Some(canonical_root.as_path())
        || !candidate.starts_with(&canonical_root)
    {
        return Err(PersistentWorkspaceBackendError::new(
            "checkpoint path escapes confined directory",
            false,
        ));
    }
    Ok(candidate)
}

/// Resolve and confine a checkpoint archive file strictly inside `root`.
/// Refuses symlinks, parent traversal, and non-matching archive filenames fail-closed.
pub fn confine_checkpoint_path(
    root: &Path,
    archive: &str,
) -> Result<PathBuf, PersistentWorkspaceBackendError> {
    let valid_name = validate_checkpoint_archive_name(archive)?;
    confine_checkpoint_output_path(root, valid_name)
}

// Checkpoint producers pipe only archive bytes. Diagnostics must not block their exit.
fn finish_checkpoint(
    child: &mut std::process::Child,
    path: &Path,
) -> Result<(String, u64), PersistentWorkspaceBackendError> {
    use PersistentWorkspaceBackendError as CaptureError;
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CaptureError::new(
            "checkpoint output path contains parent traversal",
            false,
        ));
    }
    let Some(parent) = path.parent() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CaptureError::new(
            "checkpoint output path missing parent directory",
            false,
        ));
    };
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(CaptureError::new(
            "checkpoint output filename must be valid UTF-8",
            false,
        ));
    };
    let confined_path = match confine_checkpoint_output_path(parent, file_name) {
        Ok(p) => p,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    let output = std::fs::File::create_new(&confined_path);
    let created = output.is_ok();
    let copied = output.and_then(|file| {
        let stdout = child.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
        crate::workspace::copy_checkpoint(stdout, file, MAX_WORKSPACE_SNAPSHOT_BYTES)
    });
    if !matches!(copied, Ok(Some(_))) {
        let _ = child.kill();
    }
    let failure = match (copied, child.wait()) {
        (Ok(Some(receipt)), Ok(status)) if status.success() => return Ok(receipt),
        (Ok(None), _) => CaptureError::new("checkpoint exceeds 64 MiB limit", false),
        (Err(e), _) | (_, Err(e)) => CaptureError::new(format!("checkpoint I/O: {e}"), true),
        _ => CaptureError::new("checkpoint tar exited non-zero", true),
    };
    if created {
        let _ = std::fs::remove_file(&confined_path);
    }
    Err(failure)
}

/// AUD-P5-AIGUARD-003: Structured report of orphaned Kubernetes persistent-workspace
/// resources (`aig-pw-*` Pods, PVCs, NetworkPolicies, and HMAC Secrets) discovered
/// during startup or periodic reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sOrphanResourcesReport {
    pub orphan_pods: Vec<String>,
    pub orphan_pvcs: Vec<String>,
    pub orphan_network_policies: Vec<String>,
    pub orphan_secrets: Vec<String>,
    pub cleaned_network_policies: Vec<String>,
    pub cleaned_secrets: Vec<String>,
}

impl K8sOrphanResourcesReport {
    pub fn has_findings(&self) -> bool {
        !self.orphan_pods.is_empty()
            || !self.orphan_pvcs.is_empty()
            || !self.orphan_network_policies.is_empty()
            || !self.orphan_secrets.is_empty()
            || !self.cleaned_network_policies.is_empty()
            || !self.cleaned_secrets.is_empty()
    }
}

/// Runtime driver abstraction supporting Docker (local/Compose), Kubernetes (DEV/QA),
/// and deterministic in-process integration harnesses.
pub trait PersistentWorkspaceBackend: Send + Sync {
    /// Ensure persistent volume/PVC exists and launch the confined Unleash worker container/Pod.
    /// Returns the internal-only `http://<ip>:<port>` UI endpoint reachable ONLY by AI-Guard's proxy.
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError>;

    /// Gracefully stop the container/Pod (`SIGTERM`) while keeping `/workspace` intact.
    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError>;

    /// Produce a verified `.tar.gz` workspace snapshot and return `(sha256_hex, size_bytes)`.
    fn checkpoint_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError>;

    /// Immediately terminate and destroy the container/Pod; remove volume ONLY if `remove_volume == true`.
    /// Returns whether the volume was removed.
    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError>;

    /// AUD-P5-AIGUARD-003: Scan the runtime namespace for orphaned workspace resources
    /// (`aig-pw-*`) not backed by any active workspace in `known_active_workspace_ids`.
    /// Dangling NetworkPolicies and HMAC Secrets with no active Pod are safely cleaned up;
    /// orphaned PVCs and Pods are reported without destructive data loss.
    fn scan_and_reconcile_orphans(
        &self,
        _known_active_workspace_ids: &std::collections::HashSet<Uuid>,
    ) -> Result<K8sOrphanResourcesReport, PersistentWorkspaceBackendError> {
        Ok(K8sOrphanResourcesReport::default())
    }
}

/// Real Docker CLI backend for hardened persistent Unleash UI containers.
pub struct DockerPersistentWorkspaceBackend {
    program: PathBuf,
    internal_network: String,
    runtime: String,
    key_dir: PathBuf,
    guard_creds_volume: Option<String>,
    ui_proxy_origin: Option<String>,
}

impl DockerPersistentWorkspaceBackend {
    pub fn new(
        program: PathBuf,
        internal_network: String,
        runtime: String,
        key_dir: PathBuf,
        guard_creds_volume: Option<String>,
    ) -> Self {
        Self {
            program,
            internal_network,
            runtime,
            key_dir,
            guard_creds_volume,
            ui_proxy_origin: None,
        }
    }

    pub fn with_ui_proxy_origin(mut self, ui_proxy_origin: Option<String>) -> Self {
        self.ui_proxy_origin = ui_proxy_origin;
        self
    }

    fn verify_internal_network(&self) -> Result<(), PersistentWorkspaceBackendError> {
        let out = Command::new(&self.program)
            .args([
                "network",
                "inspect",
                "--format",
                "{{.Internal}}",
                &self.internal_network,
            ])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("docker network inspect failed: {e}"),
                    true,
                )
            })?;
        if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "network '{}' is missing or not --internal (fail-closed)",
                    self.internal_network
                ),
                false,
            ));
        }
        Ok(())
    }

    fn write_proxy_key_file(
        &self,
        workspace_id: Uuid,
        key: &[u8],
    ) -> Result<PathBuf, PersistentWorkspaceBackendError> {
        std::fs::create_dir_all(&self.key_dir).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("create proxy key dir failed: {e}"), true)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.key_dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = self.key_dir.join(format!("ws-{workspace_id}.hmac.key"));
        // Atomic replace via a private temp file so restarting a PAUSED workspace
        // (whose previous key file is 0o400 read-only) succeeds as non-root without
        // ever leaving a partially written or overly permissive key file on disk.
        let mut nonce = [0u8; 8];
        SystemRandom::new().fill(&mut nonce).map_err(|_| {
            PersistentWorkspaceBackendError::new("proxy key temp nonce CSPRNG failed", true)
        })?;
        let tmp_path = self.key_dir.join(format!(
            "ws-{workspace_id}.hmac.key.tmp.{}",
            hex::encode(nonce)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("create proxy key file failed: {e}"), true)
        })?;
        if let Err(e) = f
            .write_all(hex::encode(key).as_bytes())
            .and_then(|()| f.sync_all())
        {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(PersistentWorkspaceBackendError::new(
                format!("write proxy key file failed: {e}"),
                true,
            ));
        }
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o400));
        }
        std::fs::rename(&tmp_path, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            PersistentWorkspaceBackendError::new(
                format!("replace proxy key file failed: {e}"),
                true,
            )
        })?;
        Ok(path)
    }
}

impl PersistentWorkspaceBackend for DockerPersistentWorkspaceBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        self.verify_internal_network()?;
        let _ = Command::new(&self.program)
            .args([
                "volume",
                "create",
                "--label",
                &format!("aiguard.tenant_id={}", record.tenant_id),
                "--label",
                &format!("aiguard.workspace_id={}", record.workspace_id),
                &record.volume_name,
            ])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("docker volume create failed: {e}"),
                    true,
                )
            })?;
        // Remove any stale stopped container of the same name before starting fresh on the volume.
        let _ = Command::new(&self.program)
            .args(["rm", "-f", &record.workload_name])
            .output();
        let key_path = self.write_proxy_key_file(record.workspace_id, proxy_hmac_key)?;
        let run_args = build_docker_run_args(
            record,
            &self.internal_network,
            &self.runtime,
            Some(&key_path),
            self.guard_creds_volume.as_deref(),
            self.ui_proxy_origin.as_deref(),
        )
        .map_err(|e| PersistentWorkspaceBackendError::new(e, false))?;
        let out = Command::new(&self.program)
            .args(&run_args)
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(format!("docker run failed: {e}"), true)
            })?;
        if !out.status.success() {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "docker run failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                true,
            ));
        }
        let ip_out = Command::new(&self.program)
            .args([
                "inspect",
                "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                &record.workload_name,
            ])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(format!("docker inspect ip failed: {e}"), true)
            })?;
        let ip = String::from_utf8_lossy(&ip_out.stdout).trim().to_owned();
        if ip.is_empty() {
            return Err(PersistentWorkspaceBackendError::new(
                "started container has no internal network IP",
                true,
            ));
        }
        Ok(format!(
            "http://{ip}:{}",
            record.c14_relay_config.internal_ui_port
        ))
    }

    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        let stop = Command::new(&self.program)
            .args(["stop", "-t", "5", &record.workload_name])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(format!("docker stop failed: {e}"), true)
            })?;
        if !stop.status.success() {
            let stderr = String::from_utf8_lossy(&stop.stderr);
            if !stderr.contains("No such container") {
                return Err(PersistentWorkspaceBackendError::new(
                    format!("docker stop error: {}", stderr.trim()),
                    true,
                ));
            }
        }
        let _ = Command::new(&self.program)
            .args(["rm", "-f", &record.workload_name])
            .output();
        Ok(())
    }

    fn checkpoint_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        let mut child = Command::new(&self.program)
            .args([
                "exec",
                "-u",
                "1000:1000",
                &record.workload_name,
                "tar",
                "-czf",
                "-",
                "-C",
                "/workspace",
                ".",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("docker checkpoint exec failed: {e}"),
                    true,
                )
            })?;
        finish_checkpoint(&mut child, output_path)
    }

    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        // An emergency stop is immediate: Podman's `rm -f` first waits a 10 s stop grace for PID 1,
        // so the workload is SIGKILLed first. A stopped or absent container makes this a no-op.
        let _ = Command::new(&self.program)
            .args(["kill", "--signal", "KILL", &record.workload_name])
            .output();
        let rm_out = Command::new(&self.program)
            .args(["rm", "-f", &record.workload_name])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("docker rm -f spawn failed: {e}"),
                    true,
                )
            })?;
        if !rm_out.status.success() {
            let stderr = String::from_utf8_lossy(&rm_out.stderr).to_ascii_lowercase();
            if !stderr.contains("no such container") && !stderr.contains("not found") {
                return Err(PersistentWorkspaceBackendError::new(
                    format!(
                        "docker rm -f failed for {}: {}",
                        record.workload_name,
                        stderr.trim()
                    ),
                    true,
                ));
            }
        }
        let _ = std::fs::remove_file(
            self.key_dir
                .join(format!("ws-{}.hmac.key", record.workspace_id)),
        );
        let mut removed = false;
        if remove_volume {
            let out = Command::new(&self.program)
                .args(["volume", "rm", "-f", &record.volume_name])
                .output()
                .map_err(|e| {
                    PersistentWorkspaceBackendError::new(
                        format!("docker volume rm failed: {e}"),
                        true,
                    )
                })?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                if !stderr.contains("no such volume") && !stderr.contains("not found") {
                    return Err(PersistentWorkspaceBackendError::new(
                        format!(
                            "docker volume rm failed for {}: {}",
                            record.volume_name,
                            stderr.trim()
                        ),
                        true,
                    ));
                }
            }
            removed = true;
        }
        Ok(removed)
    }
}

const DEFAULT_K8S_POD_READY_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_K8S_POD_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DEFAULT_K8S_POD_DELETE_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_K8S_VOLUME_RELEASE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_K8S_CHECKPOINT_EXEC_TIMEOUT: Duration = Duration::from_secs(60);

/// CLD-077: provisioners carving volumes out of one shared export or node disk without
/// per-volume quota; `requests.storage` never bounds them in `capacity_enforcing_provisioners`.
pub(crate) const UNBOUNDED_VOLUME_PROVISIONERS: [&str; 4] = [
    "nfs.csi.k8s.io",
    "smb.csi.k8s.io",
    "k8s-sigs.io/nfs-subdir-external-provisioner",
    "rancher.io/local-path",
];

/// CLD-077 V0 dedicated-dataset label applied by cluster-admin (`ovtp-ops`) exclusively to
/// isolated workspace-only StorageClasses (e.g. `truenas-nfs-{dev,qa}-workspaces` on dedicated
/// ZFS refquota datasets, never the shared default `/persistent` class).
pub(crate) const WORKSPACE_PURPOSE_LABEL_KEY: &str = "ovtp.io/purpose";
pub(crate) const WORKSPACE_PURPOSE_LABEL_VALUE: &str = "ai-guard-workspaces";

/// Real Kubernetes persistent workspace backend enforcing PSS `restricted`,
/// `ReadWriteOncePod` PVC, strict `NetworkPolicy`, and verified `gvisor`/`kata*` RuntimeClass.
///
/// Communicates 100% natively over the pinned-TLS Rust Kubernetes API [`Transport`]
/// (REST + `v5.channel.k8s.io` WebSocket exec for checkpoints) with zero `kubectl` binary.
pub struct KubernetesPersistentWorkspaceBackend {
    transport: Arc<Transport>,
    namespace: String,
    storage_class_name: String,
    capacity_enforcing_provisioners: Vec<String>,
    service_account_name: String,
    runtime_class_name: String,
    mtls_secret_name: Option<String>,
    ui_proxy_origin: Option<String>,
    gateway_namespace: String,
    aifm_namespace: String,
    workspace_run_as_user: u32,
    workspace_run_as_group: u32,
    ready_timeout: Duration,
    ready_poll_interval: Duration,
}

impl KubernetesPersistentWorkspaceBackend {
    pub(crate) fn from_transport(
        transport: Arc<Transport>,
        namespace: String,
        storage_class_name: String,
        service_account_name: String,
        runtime_class_name: String,
        mtls_secret_name: Option<String>,
    ) -> Self {
        Self {
            transport,
            namespace,
            storage_class_name,
            capacity_enforcing_provisioners: Vec::new(),
            service_account_name,
            runtime_class_name,
            mtls_secret_name,
            ui_proxy_origin: None,
            gateway_namespace: "ai-guard".to_owned(),
            aifm_namespace: "ovpt-aifm".to_owned(),
            workspace_run_as_user: 1000,
            workspace_run_as_group: 1000,
            ready_timeout: DEFAULT_K8S_POD_READY_TIMEOUT,
            ready_poll_interval: DEFAULT_K8S_POD_POLL_INTERVAL,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        binding: &KubernetesAuthorityV1,
        credentials: KubernetesCredentials,
        namespace: String,
        storage_class_name: String,
        service_account_name: String,
        runtime_class_name: String,
        mtls_secret_name: Option<String>,
    ) -> KubernetesResult<Self> {
        binding.validate()?;
        if namespace != binding.namespace() {
            return Err(KubernetesError::InvalidAuthority);
        }
        let transport = Arc::new(Transport::new(binding, credentials)?);
        Ok(Self::from_transport(
            transport,
            namespace,
            storage_class_name,
            service_account_name,
            runtime_class_name,
            mtls_secret_name,
        ))
    }

    pub fn with_ui_proxy_origin(mut self, ui_proxy_origin: Option<String>) -> Self {
        self.ui_proxy_origin = ui_proxy_origin;
        self
    }

    /// CLD-077: CSI provisioners vouched by the operator to enforce per-volume `requests.storage`
    /// capacity. Empty allows only cluster-admin dedicated workspace classes
    /// (`ovtp.io/purpose=ai-guard-workspaces`, non-default, erasing on delete).
    pub fn with_capacity_enforcing_provisioners(mut self, provisioners: Vec<String>) -> Self {
        self.capacity_enforcing_provisioners = provisioners;
        self
    }

    pub fn with_peer_namespaces(
        mut self,
        gateway_namespace: String,
        aifm_namespace: String,
    ) -> Self {
        self.gateway_namespace = gateway_namespace;
        self.aifm_namespace = aifm_namespace;
        self
    }

    pub fn with_workspace_uid_gid(
        mut self,
        run_as_user: Option<u32>,
        run_as_group: Option<u32>,
    ) -> Self {
        if let Some(uid) = run_as_user {
            self.workspace_run_as_user = uid;
        }
        if let Some(gid) = run_as_group {
            self.workspace_run_as_group = gid;
        }
        self
    }

    pub fn with_ready_timeouts(mut self, ready_timeout: Duration, poll_interval: Duration) -> Self {
        self.ready_timeout = ready_timeout.max(Duration::from_millis(50));
        self.ready_poll_interval = poll_interval.max(Duration::from_millis(5));
        self
    }

    fn run_async<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => match handle.runtime_flavor() {
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    tokio::task::block_in_place(|| handle.block_on(fut))
                }
                _ => std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("build kubernetes workspace runtime")
                                .block_on(fut)
                        })
                        .join()
                        .expect("kubernetes workspace async bridge thread")
                }),
            },
            Err(_) => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build kubernetes workspace runtime")
                .block_on(fut),
        }
    }

    async fn upsert_merge_resource(
        &self,
        collection_path: &str,
        item_path: &str,
        kind: &str,
        manifest: &Value,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        match self.transport.post_json(collection_path, manifest).await {
            Ok((200..=202, _)) => Ok(()),
            Ok((409, _)) => match self.transport.patch_merge_json(item_path, manifest).await {
                Ok((200..=202, _)) => Ok(()),
                Ok((status, _)) => Err(PersistentWorkspaceBackendError::new(
                    format!("k8s patch {kind} returned HTTP {status}"),
                    true,
                )),
                Err(e) => Err(map_k8s_backend_err(&format!("patch {kind}"), e)),
            },
            Ok((status, _)) => Err(PersistentWorkspaceBackendError::new(
                format!("k8s create {kind} returned HTTP {status}"),
                true,
            )),
            Err(e) => Err(map_k8s_backend_err(&format!("create {kind}"), e)),
        }
    }

    async fn ensure_pvc_exists(
        &self,
        pvc_name: &str,
        manifest: &Value,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        let collection_path = format!(
            "/api/v1/namespaces/{}/persistentvolumeclaims",
            self.namespace
        );
        let item_path = format!("{collection_path}/{pvc_name}");
        match self.transport.post_json(&collection_path, manifest).await {
            Ok((200..=202, _)) => Ok(()),
            Ok((409, _)) => match self
                .transport
                .get_json(&item_path, MissionRequestPurpose::Mutation)
                .await
            {
                Ok((200, existing))
                    if existing["spec"]["storageClassName"]
                        == manifest["spec"]["storageClassName"]
                        && existing["spec"]["resources"]["requests"]["storage"]
                            == manifest["spec"]["resources"]["requests"]["storage"] =>
                {
                    Ok(())
                }
                Ok((200, existing))
                    if existing["spec"]["storageClassName"]
                        != manifest["spec"]["storageClassName"] =>
                {
                    Err(PersistentWorkspaceBackendError::new(
                        format!(
                            "existing pvc '{pvc_name}' is not on the configured StorageClass (fail-closed)"
                        ),
                        false,
                    ))
                }
                Ok((200, _)) => Err(PersistentWorkspaceBackendError::new(
                    format!(
                        "existing pvc '{pvc_name}' storage request differs from approved workspace storage_gib (fail-closed)"
                    ),
                    false,
                )),
                Ok((status, _)) => Err(PersistentWorkspaceBackendError::new(
                    format!("k8s get existing pvc returned HTTP {status}"),
                    true,
                )),
                Err(e) => Err(map_k8s_backend_err("get existing pvc", e)),
            },
            Ok((status, _)) => Err(PersistentWorkspaceBackendError::new(
                format!("k8s create pvc returned HTTP {status}"),
                true,
            )),
            Err(e) => Err(map_k8s_backend_err("create pvc", e)),
        }
    }

    async fn delete_ignore_not_found(
        &self,
        item_path: &str,
        kind: &str,
        grace_period_seconds: Option<u64>,
    ) -> Result<u16, PersistentWorkspaceBackendError> {
        let mut body = json!({
            "apiVersion": "v1",
            "kind": "DeleteOptions"
        });
        if let Some(grace) = grace_period_seconds {
            body["gracePeriodSeconds"] = json!(grace);
        }
        let status = self
            .transport
            .delete_json_with_body(item_path, &body)
            .await
            .map_err(|e| map_k8s_backend_err(&format!("delete {kind}"), e))?;
        if matches!(status, 200 | 202 | 404) {
            Ok(status)
        } else {
            Err(PersistentWorkspaceBackendError::new(
                format!("k8s delete {kind} returned HTTP {status}"),
                true,
            ))
        }
    }

    /// CLD-087: deletes the claim ONLY if its StorageClass AND its PersistentVolume erase the data,
    /// then answers `true` once the bound PersistentVolume is confirmed gone. Uses least-privilege
    /// `GET /api/v1/persistentvolumes/{pv_name}` when `pvc.spec.volumeName` is known (matching V0
    /// `ovtp-ops` RBAC), falling back to `LIST /api/v1/persistentvolumes` only if needed. Any
    /// retained, archived, or unreadable class/PV keeps the PVC bound and answers `false`.
    async fn erase_volume(
        &self,
        pvc_item: &str,
        claim: &str,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        let (status, pvc) = self
            .transport
            .get_json(pvc_item, MissionRequestPurpose::Mutation)
            .await
            .map_err(|e| map_k8s_backend_err("get pvc", e))?;
        let mut bound_pv_name: Option<String> = None;
        if status == 200 {
            let class = pvc["spec"]["storageClassName"].as_str().unwrap_or_default();
            if class.is_empty() {
                return Ok(false);
            }
            let class_item = format!("/apis/storage.k8s.io/v1/storageclasses/{class}");
            match self
                .transport
                .get_json(&class_item, MissionRequestPurpose::Mutation)
                .await
            {
                Ok((200, sc)) if storage_class_erases(&sc) => {}
                _ => return Ok(false),
            }
            let pv_name = pvc["spec"]["volumeName"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
                .map(str::to_owned);
            if let Some(ref name) = pv_name {
                let pv_item = format!("/api/v1/persistentvolumes/{name}");
                match self
                    .transport
                    .get_json(&pv_item, MissionRequestPurpose::Observation)
                    .await
                {
                    Ok((200, pv)) => {
                        let claim_ref = &pv["spec"]["claimRef"];
                        let ref_matches = !claim_ref.is_object()
                            || (claim_ref["namespace"] == self.namespace.as_str()
                                && claim_ref["name"] == claim);
                        if !ref_matches || !volume_erases(&pv) {
                            return Ok(false);
                        }
                        bound_pv_name = Some(name.clone());
                    }
                    Ok((404, _)) => {
                        bound_pv_name = Some(name.clone());
                    }
                    _ => {
                        let volumes = self.claim_volumes(claim).await;
                        if !volumes.is_some_and(|pvs| pvs.iter().all(volume_erases)) {
                            return Ok(false);
                        }
                    }
                }
            } else {
                let volumes = self.claim_volumes(claim).await;
                if !volumes.is_some_and(|pvs| pvs.iter().all(volume_erases)) {
                    return Ok(false);
                }
            }
            self.delete_ignore_not_found(pvc_item, "pvc", None).await?;
        }
        let released = async {
            if let Some(ref name) = bound_pv_name {
                let pv_item = format!("/api/v1/persistentvolumes/{name}");
                loop {
                    match self
                        .transport
                        .get_json(&pv_item, MissionRequestPurpose::Observation)
                        .await
                    {
                        Ok((404, _)) => return true,
                        Ok((200, _)) => tokio::time::sleep(self.ready_poll_interval).await,
                        _ => return false,
                    }
                }
            }
            while let Some(pvs) = self.claim_volumes(claim).await {
                if pvs.is_empty() {
                    return true;
                }
                tokio::time::sleep(self.ready_poll_interval).await;
            }
            false
        };
        let wait = tokio::time::timeout(DEFAULT_K8S_VOLUME_RELEASE_WAIT_TIMEOUT, released);
        Ok(wait.await.unwrap_or(false))
    }

    /// PersistentVolumes holding `claim` in this namespace, `None` when the list cannot be read.
    async fn claim_volumes(&self, claim: &str) -> Option<Vec<Value>> {
        let Ok((200, pvs)) = self
            .transport
            .get_json(
                "/api/v1/persistentvolumes",
                MissionRequestPurpose::Observation,
            )
            .await
        else {
            return None;
        };
        let holds_claim = |pv: &&Value| {
            let claim_ref = &pv["spec"]["claimRef"];
            claim_ref["namespace"] == self.namespace.as_str() && claim_ref["name"] == claim
        };
        let items = pvs["items"].as_array()?;
        Some(items.iter().filter(holds_claim).cloned().collect())
    }

    async fn start_workspace_async(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        // 1. Verify qualified RuntimeClass exists on cluster with kernel-isolation handler.
        let rc_path = format!(
            "/apis/node.k8s.io/v1/runtimeclasses/{}",
            self.runtime_class_name
        );
        let (rc_status, rc_doc) = self
            .transport
            .get_json(&rc_path, MissionRequestPurpose::Mutation)
            .await
            .map_err(|e| map_k8s_backend_err("get runtimeclass", e))?;
        if rc_status == 404 {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "RuntimeClass '{}' not found on cluster (fail-closed)",
                    self.runtime_class_name
                ),
                false,
            ));
        }
        let handler = rc_doc["handler"].as_str().unwrap_or("").trim();
        if !is_qualified_kernel_isolation_handler(handler) {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "RuntimeClass '{}' handler '{handler}' is not a qualified gVisor/Kata runtime (fail-closed)",
                    self.runtime_class_name
                ),
                false,
            ));
        }

        // 1b. CLD-077: Fail-closed StorageClass gate BEFORE any Secret/PVC/NetPol/Pod mutation.
        // Refuse default cluster classes, unreadable/missing classes, and shared-export classes
        // unless either (a) provisioner is explicitly allowlisted in capacity_enforcing_provisioners
        // or (b) cluster-admin labelled the class `ovtp.io/purpose=ai-guard-workspaces` on a
        // dedicated erasing dataset (e.g. `truenas-nfs-{dev,qa}-workspaces` with ZFS refquota).
        let sc_path = format!(
            "/apis/storage.k8s.io/v1/storageclasses/{}",
            self.storage_class_name
        );
        let (sc_status, sc_doc) = self
            .transport
            .get_json(&sc_path, MissionRequestPurpose::Mutation)
            .await
            .map_err(|e| map_k8s_backend_err("get storageclass", e))?;
        let provisioner = sc_doc["provisioner"].as_str().unwrap_or("");
        let is_default = is_default_storage_class(&sc_doc);
        let vouched_provisioner = !provisioner.is_empty()
            && self
                .capacity_enforcing_provisioners
                .iter()
                .any(|p| p == provisioner);
        let dedicated_workspace_class = storage_class_dedicated_workspace(&sc_doc);
        if sc_status != 200 || is_default || !(vouched_provisioner || dedicated_workspace_class) {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "StorageClass '{}' (status={sc_status}, default={is_default}, provisioner='{provisioner}') is not an isolated workspace StorageClass (fail-closed)",
                    self.storage_class_name
                ),
                false,
            ));
        }

        // 2. Build manifests and verify OPUS-032 additive NetworkPolicy guard BEFORE any mutation.
        let secret_name = format!("{}-hmac", record.workload_name);
        let encoded_key = base64::engine::general_purpose::STANDARD
            .encode(hex::encode(proxy_hmac_key).as_bytes());
        let secret_manifest = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": &secret_name,
                "namespace": &self.namespace,
                "labels": {
                    "app.kubernetes.io/managed-by": "ai-guard",
                    "ai-guard.ovpt.io/workspace-id": record.workspace_id.to_string(),
                }
            },
            "type": "Opaque",
            "data": {
                "ui-proxy-hmac.key": encoded_key,
            }
        });
        let pvc = build_kubernetes_workspace_pvc(&self.namespace, record, &self.storage_class_name);
        let netpol = build_kubernetes_workspace_network_policy_for_peers(
            &self.namespace,
            record,
            &self.gateway_namespace,
            &self.aifm_namespace,
        );
        let pod = build_kubernetes_workspace_pod_with_ids(
            &self.namespace,
            record,
            &self.service_account_name,
            &self.runtime_class_name,
            self.mtls_secret_name.as_deref(),
            &secret_name,
            self.ui_proxy_origin.as_deref(),
            self.workspace_run_as_user,
            self.workspace_run_as_group,
        )
        .map_err(|e| PersistentWorkspaceBackendError::new(e, false))?;

        let np_collection = format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
            self.namespace
        );
        let (np_status, policies) = self
            .transport
            .get_json(&np_collection, MissionRequestPurpose::Mutation)
            .await
            .map_err(|e| map_k8s_backend_err("list networkpolicies", e))?;
        if np_status != 200 {
            return Err(PersistentWorkspaceBackendError::new(
                format!("k8s list networkpolicies returned HTTP {np_status}"),
                true,
            ));
        }
        verify_workspace_network_policies(&pod, &policies)
            .map_err(|e| PersistentWorkspaceBackendError::new(e, false))?;

        // 3. Apply Secret, PVC, and per-workspace NetworkPolicy via POST / merge-PATCH.
        let sec_collection = format!("/api/v1/namespaces/{}/secrets", self.namespace);
        let sec_item = format!("{sec_collection}/{secret_name}");
        self.upsert_merge_resource(&sec_collection, &sec_item, "secret", &secret_manifest)
            .await?;

        self.ensure_pvc_exists(&record.volume_name, &pvc).await?;

        let np_name = format!("{}-netpol", record.workload_name);
        let np_item = format!("{np_collection}/{np_name}");
        self.upsert_merge_resource(&np_collection, &np_item, "networkpolicy", &netpol)
            .await?;

        // 4. Delete any stale Pod of the same workload name and wait until gone before recreating.
        let pod_collection = format!("/api/v1/namespaces/{}/pods", self.namespace);
        let pod_item = format!("{pod_collection}/{}", record.workload_name);
        let del_status = self
            .delete_ignore_not_found(&pod_item, "pod", Some(0))
            .await?;
        if del_status != 404 {
            let wait_gone_deadline =
                tokio::time::Instant::now() + DEFAULT_K8S_POD_DELETE_WAIT_TIMEOUT;
            loop {
                let (st, _) = self
                    .transport
                    .get_json(&pod_item, MissionRequestPurpose::Mutation)
                    .await
                    .map_err(|e| map_k8s_backend_err("wait pod deleted", e))?;
                if st == 404 {
                    break;
                }
                if tokio::time::Instant::now() >= wait_gone_deadline {
                    return Err(PersistentWorkspaceBackendError::new(
                        "previous workspace pod still terminating",
                        true,
                    ));
                }
                tokio::time::sleep(self.ready_poll_interval).await;
            }
        }

        // Create Pod (brief retry if apiserver reports 409 immediately after delete).
        let mut created = false;
        for attempt in 0..4 {
            match self.transport.post_json(&pod_collection, &pod).await {
                Ok((200..=202, _)) => {
                    created = true;
                    break;
                }
                Ok((409, _)) if attempt < 3 => {
                    tokio::time::sleep(self.ready_poll_interval).await;
                }
                Ok((status, _)) => {
                    return Err(PersistentWorkspaceBackendError::new(
                        format!("k8s create pod returned HTTP {status}"),
                        true,
                    ));
                }
                Err(e) => return Err(map_k8s_backend_err("create pod", e)),
            }
        }
        if !created {
            return Err(PersistentWorkspaceBackendError::new(
                "k8s create pod conflicted repeatedly",
                true,
            ));
        }

        // 5. OPUS-038: Wait until Pod condition Ready=True AND a valid `.status.podIP` is assigned.
        let ready_deadline = tokio::time::Instant::now() + self.ready_timeout;
        loop {
            let (st, pod_doc) = self
                .transport
                .get_json(&pod_item, MissionRequestPurpose::Observation)
                .await
                .map_err(|e| map_k8s_backend_err("get pod status", e))?;
            if st == 200 {
                let phase = pod_doc["status"]["phase"].as_str().unwrap_or("");
                if matches!(phase, "Failed" | "Succeeded") {
                    return Err(PersistentWorkspaceBackendError::new(
                        format!("workspace pod terminated unexpectedly in phase '{phase}'"),
                        true,
                    ));
                }
                let is_ready = pod_doc["status"]["conditions"]
                    .as_array()
                    .is_some_and(|conds| {
                        conds.iter().any(|c| {
                            c["type"].as_str() == Some("Ready")
                                && c["status"].as_str() == Some("True")
                        })
                    });
                let pod_ip = pod_doc["status"]["podIP"].as_str().unwrap_or("").trim();
                if is_ready && !pod_ip.is_empty() && pod_ip.parse::<IpAddr>().is_ok() {
                    return Ok(format!(
                        "http://{pod_ip}:{}",
                        record.c14_relay_config.internal_ui_port
                    ));
                }
            }
            if tokio::time::Instant::now() >= ready_deadline {
                return Err(PersistentWorkspaceBackendError::new(
                    "workspace pod not Ready with podIP before timeout",
                    true,
                ));
            }
            tokio::time::sleep(self.ready_poll_interval).await;
        }
    }
}

fn is_default_storage_class(class: &Value) -> bool {
    let ann = &class["metadata"]["annotations"];
    [
        "storageclass.kubernetes.io/is-default-class",
        "storageclass.beta.kubernetes.io/is-default-class",
    ]
    .iter()
    .any(|key| {
        ann[key]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    })
}

/// `reclaimPolicy: Delete`, and no `onDelete` (read first) or `archiveOnDelete` that keeps or
/// archives the directory; nfs-subdir-external-provisioner archives when neither is set.
fn storage_class_erases(class: &Value) -> bool {
    let param = |key: &str| class["parameters"][key].as_str();
    class["reclaimPolicy"] == "Delete"
        && match (param("onDelete"), param("archiveOnDelete")) {
            (Some(on_delete), _) => on_delete.eq_ignore_ascii_case("delete"),
            (None, Some(archive)) => archive.eq_ignore_ascii_case("false"),
            (None, None) => !class["provisioner"]
                .as_str()
                .is_some_and(|p| p.contains("nfs-subdir")),
        }
}

/// CLD-077 V0 dedicated-dataset gate: non-default StorageClass carrying the cluster-admin label
/// `ovtp.io/purpose=ai-guard-workspaces` AND erasing on delete (never shared `/persistent`).
fn storage_class_dedicated_workspace(class: &Value) -> bool {
    !is_default_storage_class(class)
        && class["metadata"]["labels"][WORKSPACE_PURPOSE_LABEL_KEY].as_str()
            == Some(WORKSPACE_PURPOSE_LABEL_VALUE)
        && storage_class_erases(class)
}

/// The policy fixed when the volume was provisioned: `persistentVolumeReclaimPolicy: Delete`, and
/// no `retain` or `archive` that csi-driver-nfs kept as the last `#` field of the volumeHandle.
fn volume_erases(pv: &Value) -> bool {
    let spec = &pv["spec"];
    let handle = spec["csi"]["volumeHandle"].as_str().unwrap_or_default();
    let on_delete = handle.rsplit('#').next().map(str::to_ascii_lowercase);
    spec["persistentVolumeReclaimPolicy"] == "Delete"
        && !matches!(on_delete.as_deref(), Some("retain" | "archive"))
}

fn map_k8s_backend_err(op: &str, err: KubernetesError) -> PersistentWorkspaceBackendError {
    let retryable = !matches!(
        err,
        KubernetesError::InvalidAuthority
            | KubernetesError::InvalidCredentials
            | KubernetesError::ApiRejected(400 | 401 | 403 | 404 | 422)
    );
    PersistentWorkspaceBackendError::new(format!("k8s {op} failed: {err}"), retryable)
}

impl PersistentWorkspaceBackend for KubernetesPersistentWorkspaceBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        self.run_async(self.start_workspace_async(record, proxy_hmac_key))
    }

    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        let pod_item = format!(
            "/api/v1/namespaces/{}/pods/{}",
            self.namespace, record.workload_name
        );
        self.run_async(async {
            let _ = self
                .delete_ignore_not_found(&pod_item, "pod", Some(5))
                .await?;
            Ok(())
        })
    }

    fn checkpoint_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        self.run_async(async {
            self.transport
                .exec_pod_stdout_to_file(
                    &self.namespace,
                    &record.workload_name,
                    "unleash-worker-ui",
                    &["tar", "-czf", "-", "-C", "/workspace", "."],
                    output_path,
                    MAX_WORKSPACE_SNAPSHOT_BYTES,
                    DEFAULT_K8S_CHECKPOINT_EXEC_TIMEOUT,
                )
                .await
                .map_err(|err| match err {
                    ExecPodError::ExceedsLimit => PersistentWorkspaceBackendError::new(
                        "checkpoint exceeds 64 MiB limit",
                        false,
                    ),
                    ExecPodError::NonZeroExit => {
                        PersistentWorkspaceBackendError::new("checkpoint tar exited non-zero", true)
                    }
                    ExecPodError::InvalidRequest => PersistentWorkspaceBackendError::new(
                        "invalid checkpoint exec request",
                        false,
                    ),
                    ExecPodError::OutputCreate(msg) | ExecPodError::Io(msg) => {
                        PersistentWorkspaceBackendError::new(format!("checkpoint I/O: {msg}"), true)
                    }
                    ExecPodError::Protocol(msg) => PersistentWorkspaceBackendError::new(
                        format!("checkpoint exec protocol: {msg}"),
                        true,
                    ),
                    ExecPodError::Transport(e) => map_k8s_backend_err("exec checkpoint", e),
                })
        })
    }

    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        let pod_item = format!(
            "/api/v1/namespaces/{}/pods/{}",
            self.namespace, record.workload_name
        );
        let np_item = format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies/{}-netpol",
            self.namespace, record.workload_name
        );
        let sec_item = format!(
            "/api/v1/namespaces/{}/secrets/{}-hmac",
            self.namespace, record.workload_name
        );
        let pvc_item = format!(
            "/api/v1/namespaces/{}/persistentvolumeclaims/{}",
            self.namespace, record.volume_name
        );
        self.run_async(async {
            // AUD-P5-AIGUARD-011: Attempt best-effort cleanup of EVERY K8s resource
            // (Pod, NetworkPolicy, Secret, and optional PVC) without short-circuiting
            // on the first failure so NetworkPolicy/Secret never leak when delete_pod fails.
            let mut failures: Vec<String> = Vec::new();
            if let Err(err) = self
                .delete_ignore_not_found(&pod_item, "pod", Some(0))
                .await
            {
                failures.push(format!("pod: {err}"));
            }
            if let Err(err) = self
                .delete_ignore_not_found(&np_item, "networkpolicy", None)
                .await
            {
                failures.push(format!("networkpolicy: {err}"));
            }
            if let Err(err) = self
                .delete_ignore_not_found(&sec_item, "secret", None)
                .await
            {
                failures.push(format!("secret: {err}"));
            }
            let erased = if remove_volume {
                match self.erase_volume(&pvc_item, &record.volume_name).await {
                    Ok(v) => v,
                    Err(err) => {
                        failures.push(format!("pvc: {err}"));
                        false
                    }
                }
            } else {
                false
            };
            if !failures.is_empty() {
                return Err(PersistentWorkspaceBackendError::new(
                    format!(
                        "kubernetes persistent workspace cleanup errors: {}",
                        failures.join("; ")
                    ),
                    true,
                ));
            }
            Ok(erased)
        })
    }

    fn scan_and_reconcile_orphans(
        &self,
        known_active_workspace_ids: &std::collections::HashSet<Uuid>,
    ) -> Result<K8sOrphanResourcesReport, PersistentWorkspaceBackendError> {
        const SELECTOR: &str =
            "labelSelector=ai-guard.ovpt.io%2Fcomponent%3Dpersistent-unleash-workspace";
        let pods_url = format!("/api/v1/namespaces/{}/pods?{SELECTOR}", self.namespace);
        let pvcs_url = format!(
            "/api/v1/namespaces/{}/persistentvolumeclaims?{SELECTOR}",
            self.namespace
        );
        let netpols_url = format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies?{SELECTOR}",
            self.namespace
        );
        let namespace = self.namespace.clone();
        self.run_async(async move {
            let mut report = K8sOrphanResourcesReport::default();
            let mut live_pod_ws_ids: std::collections::HashSet<Uuid> =
                std::collections::HashSet::new();
            // M299-B5 / OPUS-112: Never call `GET /secrets` (`list secrets`), which is
            // intentionally forbidden (403) by least-privilege gateway RBAC. Derive exact
            // `{base}-hmac` Secret names from observed orphan Pods, PVCs, and NetworkPolicies
            // and inspect/delete each individually using permitted `get`/`delete` verbs.
            let mut candidate_secrets: BTreeMap<String, Option<Uuid>> = BTreeMap::new();

            let extract_ws_id = |item: &Value| -> Option<Uuid> {
                item["metadata"]["labels"]["ai-guard.ovpt.io/workspace-id"]
                    .as_str()
                    .and_then(|raw| Uuid::parse_str(raw).ok())
            };
            let is_safe_workspace_hmac_secret_name = |name: &str| -> bool {
                name.starts_with("aig-pw-")
                    && name.ends_with("-hmac")
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            };
            let record_candidate_secret =
                |candidates: &mut BTreeMap<String, Option<Uuid>>,
                 name: String,
                 ws_id: Option<Uuid>| {
                    if is_safe_workspace_hmac_secret_name(&name) {
                        candidates
                            .entry(name)
                            .and_modify(|existing| {
                                if existing.is_none() {
                                    *existing = ws_id;
                                }
                            })
                            .or_insert(ws_id);
                    }
                };

            if let Ok((200, body)) = self
                .transport
                .get_json(&pods_url, MissionRequestPurpose::Observation)
                .await
                && let Some(items) = body["items"].as_array()
            {
                for item in items {
                    let Some(name) = item["metadata"]["name"].as_str() else {
                        continue;
                    };
                    if !name.starts_with("aig-pw-") {
                        continue;
                    }
                    let ws_id = extract_ws_id(item);
                    if let Some(id) = ws_id {
                        live_pod_ws_ids.insert(id);
                    }
                    if ws_id.is_none_or(|id| !known_active_workspace_ids.contains(&id)) {
                        report.orphan_pods.push(name.to_owned());
                        record_candidate_secret(
                            &mut candidate_secrets,
                            format!("{name}-hmac"),
                            ws_id,
                        );
                        if let Some(id) = ws_id {
                            record_candidate_secret(
                                &mut candidate_secrets,
                                format!("{}-hmac", workspace_workload_name(id)),
                                Some(id),
                            );
                        }
                    }
                }
            }

            if let Ok((200, body)) = self
                .transport
                .get_json(&pvcs_url, MissionRequestPurpose::Observation)
                .await
                && let Some(items) = body["items"].as_array()
            {
                for item in items {
                    let Some(name) = item["metadata"]["name"].as_str() else {
                        continue;
                    };
                    if !name.starts_with("aig-pw-") {
                        continue;
                    }
                    let ws_id = extract_ws_id(item);
                    if ws_id.is_none_or(|id| !known_active_workspace_ids.contains(&id)) {
                        report.orphan_pvcs.push(name.to_owned());
                        if let Some(id) = ws_id {
                            record_candidate_secret(
                                &mut candidate_secrets,
                                format!("{}-hmac", workspace_workload_name(id)),
                                Some(id),
                            );
                        }
                    }
                }
            }

            if let Ok((200, body)) = self
                .transport
                .get_json(&netpols_url, MissionRequestPurpose::Observation)
                .await
                && let Some(items) = body["items"].as_array()
            {
                for item in items {
                    let Some(name) = item["metadata"]["name"].as_str() else {
                        continue;
                    };
                    if !(name.starts_with("aig-pw-") && name.ends_with("-netpol")) {
                        continue;
                    }
                    let ws_id = extract_ws_id(item);
                    if ws_id.is_none_or(|id| !known_active_workspace_ids.contains(&id)) {
                        report.orphan_network_policies.push(name.to_owned());
                        if let Some(base) = name.strip_suffix("-netpol") {
                            record_candidate_secret(
                                &mut candidate_secrets,
                                format!("{base}-hmac"),
                                ws_id,
                            );
                        }
                        if let Some(id) = ws_id {
                            record_candidate_secret(
                                &mut candidate_secrets,
                                format!("{}-hmac", workspace_workload_name(id)),
                                Some(id),
                            );
                        }
                        let has_live_pod = ws_id.is_some_and(|id| live_pod_ws_ids.contains(&id));
                        if !has_live_pod {
                            let path = format!(
                                "/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{name}"
                            );
                            if self
                                .delete_ignore_not_found(&path, "networkpolicy", None)
                                .await
                                .is_ok()
                            {
                                report.cleaned_network_policies.push(name.to_owned());
                            }
                        }
                    }
                }
            }

            for (secret_name, inferred_ws_id) in candidate_secrets {
                let path = format!("/api/v1/namespaces/{namespace}/secrets/{secret_name}");
                if let Ok((200, secret_doc)) = self
                    .transport
                    .get_json(&path, MissionRequestPurpose::Observation)
                    .await
                {
                    let ws_id = extract_ws_id(&secret_doc).or(inferred_ws_id);
                    if ws_id.is_none_or(|id| !known_active_workspace_ids.contains(&id)) {
                        report.orphan_secrets.push(secret_name.clone());
                        let has_live_pod = ws_id.is_some_and(|id| live_pod_ws_ids.contains(&id));
                        if !has_live_pod
                            && self
                                .delete_ignore_not_found(&path, "secret", None)
                                .await
                                .is_ok()
                        {
                            report.cleaned_secrets.push(secret_name);
                        }
                    }
                }
            }

            Ok(report)
        })
    }
}

#[cfg(test)]
mod proxy_key_rotation_tests {
    use super::*;

    #[test]
    fn write_proxy_key_file_replaces_readonly_key_across_pause_and_restart() {
        let dir = tempfile::Builder::new()
            .prefix("aig-pw-key-")
            .tempdir_in(std::env::temp_dir())
            .expect("tempdir");
        let backend = DockerPersistentWorkspaceBackend::new(
            PathBuf::from("podman"),
            "internal-net".into(),
            "runsc".into(),
            dir.path().to_path_buf(),
            None,
        );
        let ws_id = Uuid::new_v4();
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];

        let p1 = backend
            .write_proxy_key_file(ws_id, &key1)
            .expect("generation 1 key write");
        assert_eq!(
            std::fs::read_to_string(&p1).expect("read gen 1 key"),
            hex::encode(key1)
        );
        // Generation 2 after pause MUST succeed even though p1 is 0o400 read-only.
        let p2 = backend
            .write_proxy_key_file(ws_id, &key2)
            .expect("generation 2 key rotation across 0o400 file");
        assert_eq!(p1, p2);
        assert_eq!(
            std::fs::read_to_string(&p2).expect("read gen 2 key"),
            hex::encode(key2)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p2)
                .expect("stat key")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o400);
        }
    }

    #[cfg(unix)]
    #[test]
    fn kill_workspace_sends_sigkill_before_rm_f() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .prefix("aig-pw-kill-")
            .tempdir_in(std::env::temp_dir())
            .expect("tempdir");
        let log_path = dir.path().join("invocations.log");
        let fake_cli = dir.path().join("fake-engine.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
            log_path.display()
        );
        std::fs::write(&fake_cli, script).expect("write fake engine");
        std::fs::set_permissions(&fake_cli, std::fs::Permissions::from_mode(0o700))
            .expect("chmod fake engine");

        let backend = DockerPersistentWorkspaceBackend::new(
            fake_cli,
            "internal-net".into(),
            "runsc".into(),
            dir.path().to_path_buf(),
            None,
        );
        let ws_id = Uuid::new_v4();
        let record = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
            workspace_id: ws_id,
            installation_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            data_workspace_id: None,
            data_workspace_slug: None,
            owner_principal_id: "alice@asterive".into(),
            owner_display_name: "Alice Martin".into(),
            label: "Immediate kill test".into(),
            state: PersistentWorkspaceStateV1::Running,
            generation: 2,
            runtime_kind: PersistentWorkspaceRuntimeKindV1::Docker,
            image_digest: format!("sha256:{}", "a".repeat(64)),
            image_ref: "example.invalid/unleash@sha256:aaaa".into(),
            volume_name: "aig-pw-vol-kill".into(),
            workload_name: "aig-pw-wl-kill".into(),
            internal_ui_endpoint: Some("http://10.89.0.2:3000".into()),
            ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
            resources: PersistentWorkspaceResourcesV1 {
                cpu_millicores: 1000,
                memory_mib: 1024,
                storage_gib: 10,
                pids_limit: 256,
            },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                relay_url: "https://relay.invalid:8447".into(),
                model_profile_id: "claude-sonnet-managed".into(),
                mtls_secret_name: Some("unleash-worker-mtls".into()),
                guardport_url: "https://guardport.invalid:8443".into(),
                return_url: Some("https://hector.invalid/workspaces".into()),
                internal_ui_port: 3000,
            },
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            last_active_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            killed_at: None,
            kill_reason: None,
        };

        let removed = backend
            .kill_workspace(&record, true)
            .expect("kill_workspace succeeds");
        assert!(removed);
        let calls: Vec<String> = std::fs::read_to_string(&log_path)
            .expect("read log")
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            calls,
            vec![
                "kill --signal KILL aig-pw-wl-kill",
                "rm -f aig-pw-wl-kill",
                "volume rm -f aig-pw-vol-kill",
            ]
        );
    }

    /// OPUS-033 C5 (R7): the worker container/Pod receives its workspace-specific
    /// `UNLEASH_WEB_PUBLIC_ORIGIN` so `unleash-web` rejects foreign HTTPS origins.
    #[test]
    fn opus_033_worker_env_carries_the_workspace_public_origin() {
        let ws_id = Uuid::new_v4();
        let record = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
            workspace_id: ws_id,
            installation_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            data_workspace_id: None,
            data_workspace_slug: None,
            owner_principal_id: "alice@asterive".into(),
            owner_display_name: "Alice Martin".into(),
            label: "Public origin env test".into(),
            state: PersistentWorkspaceStateV1::Running,
            generation: 1,
            runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
            image_digest: format!("sha256:{}", "a".repeat(64)),
            image_ref: "example.invalid/unleash@sha256:aaaa".into(),
            volume_name: "aig-pw-vol-orig".into(),
            workload_name: "aig-pw-wl-orig".into(),
            internal_ui_endpoint: Some("http://10.89.0.2:3000".into()),
            ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
            resources: PersistentWorkspaceResourcesV1 {
                cpu_millicores: 1000,
                memory_mib: 1024,
                storage_gib: 10,
                pids_limit: 256,
            },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                relay_url: "https://relay.invalid:8447".into(),
                model_profile_id: "claude-sonnet-managed".into(),
                mtls_secret_name: Some("unleash-worker-mtls".into()),
                guardport_url: "https://guardport.invalid:8443".into(),
                return_url: Some("https://hector.invalid/workspaces".into()),
                internal_ui_port: 3000,
            },
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            last_active_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            killed_at: None,
            kill_reason: None,
        };
        let env =
            build_zero_secret_worker_env(&record, Some("https://{workspace}.ws.example.test"))
                .expect("worker env with template origin");
        assert_eq!(
            env.get("UNLEASH_WEB_PUBLIC_ORIGIN").map(String::as_str),
            Some(format!("https://w-{}.ws.example.test", ws_id.simple()).as_str())
        );
        let without =
            build_zero_secret_worker_env(&record, None).expect("worker env without origin");
        assert!(!without.contains_key("UNLEASH_WEB_PUBLIC_ORIGIN"));
    }

    #[test]
    fn opus_032_workspace_network_policy_verifier_fails_closed_on_malformed_and_public_ip_block() {
        let pod = json!({
            "metadata": {
                "namespace": "ai-guard",
                "labels": {
                    "app.kubernetes.io/component": "persistent-workspace",
                    "ai-guard.ovpt.io/workspace-id": "ws-1"
                }
            }
        });
        // Public /24 ipBlock selecting the workspace Pod must be refused fail-closed.
        let public_ip = json!({
            "items": [{
                "metadata": { "name": "allow-public-24", "namespace": "ai-guard" },
                "spec": {
                    "podSelector": {},
                    "egress": [{ "to": [{ "ipBlock": { "cidr": "198.51.100.0/24" } }] }]
                }
            }]
        });
        assert!(verify_workspace_network_policies(&pod, &public_ip).is_err());

        // Malformed matchLabels value (non-string) must fail closed, never silently skip.
        let malformed_labels = json!({
            "items": [{
                "metadata": { "name": "malformed-labels", "namespace": "ai-guard" },
                "spec": {
                    "podSelector": { "matchLabels": { "role": 42 } },
                    "egress": [{}]
                }
            }]
        });
        assert!(verify_workspace_network_policies(&pod, &malformed_labels).is_err());

        // Malformed matchExpressions values (non-array) must fail closed.
        let malformed_expr = json!({
            "items": [{
                "metadata": { "name": "malformed-expr", "namespace": "ai-guard" },
                "spec": {
                    "podSelector": {
                        "matchExpressions": [{ "key": "role", "operator": "In", "values": "bad" }]
                    },
                    "egress": [{}]
                }
            }]
        });
        assert!(verify_workspace_network_policies(&pod, &malformed_expr).is_err());

        // Foreign namespace wildcard policy does not affect this Pod's namespace.
        let foreign_ns = json!({
            "items": [{
                "metadata": { "name": "other-ns-open", "namespace": "other-ns" },
                "spec": {
                    "podSelector": {},
                    "egress": [{}]
                }
            }]
        });
        assert!(verify_workspace_network_policies(&pod, &foreign_ns).is_ok());
    }

    #[test]
    fn airgap_workspace_network_policy_scopes_peer_namespaces_without_stack1_leak() {
        let rec = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
            workspace_id: Uuid::nil(),
            installation_id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            data_workspace_id: None,
            data_workspace_slug: None,
            owner_principal_id: "alice@asterive".into(),
            owner_display_name: "Alice Martin".into(),
            label: "Airgap workspace test".into(),
            state: PersistentWorkspaceStateV1::Stopped,
            generation: 1,
            runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
            image_digest: format!("sha256:{}", "b".repeat(64)),
            image_ref: "docker.io/dolicorp/unleash@sha256:bbbb".into(),
            volume_name: "ws-airgap-vol".into(),
            workload_name: "ws-airgap-test".into(),
            internal_ui_endpoint: None,
            ui_base_path: format!("/ui-proxy/workspaces/{}", Uuid::nil()),
            resources: PersistentWorkspaceResourcesV1 {
                cpu_millicores: 256,
                memory_mib: 512,
                storage_gib: 1,
                pids_limit: 128,
            },
            idle_sleep_secs: 600,
            ttl_secs: 3600,
            c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                relay_url: "https://engine-v1.ovpt-aifm-airgap.svc.cluster.local:8447".into(),
                model_profile_id: "local-nemotron".into(),
                mtls_secret_name: Some("unleash-worker-mtls".into()),
                guardport_url: "https://gateway-mtls.ai-guard-airgap.svc.cluster.local:8443".into(),
                return_url: None,
                internal_ui_port: 3000,
            },
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            last_active_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            killed_at: None,
            kill_reason: None,
        };
        let np = build_kubernetes_workspace_network_policy_for_peers(
            "ai-guard-airgap",
            &rec,
            "ai-guard-airgap",
            "ovpt-aifm-airgap",
        );
        assert_eq!(np["metadata"]["namespace"], "ai-guard-airgap");
        assert_eq!(
            np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "ai-guard-airgap"
        );
        assert_eq!(
            np["spec"]["egress"][0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "ai-guard-airgap"
        );
        assert_eq!(
            np["spec"]["egress"][1]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "ovpt-aifm-airgap"
        );
        let serialized = np.to_string();
        assert!(!serialized.contains("\"kubernetes.io/metadata.name\":\"ovpt-aifm\""));
        assert!(!serialized.contains("\"kubernetes.io/metadata.name\":\"ai-guard\""));
        // CLD-011: Airgap per-workspace NetworkPolicy omits L4 port 53 so CCNP
        // `ovtp-airgap-dns-l7` governs internal DNS without wildcard bypass.
        assert_eq!(np["spec"]["egress"].as_array().unwrap().len(), 2);
        assert!(!serialized.contains("kube-dns"));
        assert!(!serialized.contains("\"port\":53"));

        // Stack 1 Cloud preserves CoreDNS L4 egress unchanged (OPUS-107).
        let cloud_np = build_kubernetes_workspace_network_policy("ai-guard", &rec);
        assert_eq!(cloud_np["spec"]["egress"].as_array().unwrap().len(), 3);
        assert!(cloud_np.to_string().contains("kube-dns"));
    }

    fn assert_no_forbidden_egress_tokens_recursive(value: &Value, path: &str, forbid_dns: bool) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    assert!(
                        !matches!(k.as_str(), "ipBlock" | "cidr" | "toEntities" | "toFQDNs"),
                        "CLD-011 violation: forbidden key `{k}` at {path}"
                    );
                    assert_no_forbidden_egress_tokens_recursive(
                        v,
                        &format!("{path}.{k}"),
                        forbid_dns,
                    );
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    assert_no_forbidden_egress_tokens_recursive(
                        item,
                        &format!("{path}[{idx}]"),
                        forbid_dns,
                    );
                }
            }
            Value::String(s) => {
                for forbidden in ["0.0.0.0/0", "::/0"] {
                    assert!(
                        !s.contains(forbidden),
                        "CLD-011 violation: forbidden wildcard CIDR `{forbidden}` at {path} (`{s}`)"
                    );
                }
                assert_ne!(
                    s.as_str(),
                    "world",
                    "CLD-011 violation: forbidden entity `world` at {path}"
                );
                if forbid_dns {
                    for forbidden_dns in ["kube-dns", "kube-system"] {
                        assert!(
                            !s.contains(forbidden_dns),
                            "CLD-011 violation: Airgap NetworkPolicy must not reference `{forbidden_dns}` at {path} (`{s}`)"
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn assert_airgap_workspace_network_policy_contract(
        np: &Value,
        rec: &PersistentWorkspaceRecordV1,
        namespace: &str,
        gateway_namespace: &str,
        aifm_namespace: &str,
        expect_zero_stack1_refs: bool,
    ) {
        assert_eq!(np["apiVersion"], "networking.k8s.io/v1");
        assert_eq!(np["kind"], "NetworkPolicy");
        assert_eq!(
            np["metadata"]["name"],
            format!("{}-netpol", rec.workload_name)
        );
        assert_eq!(np["metadata"]["namespace"], namespace);
        assert_eq!(
            np["metadata"]["labels"]["app.kubernetes.io/managed-by"],
            "ai-guard"
        );
        assert_eq!(
            np["metadata"]["labels"]["ai-guard.ovpt.io/workspace-id"],
            rec.workspace_id.to_string()
        );
        if let Some(dws_id) = rec.data_workspace_id {
            assert_eq!(
                np["metadata"]["labels"]["ovpt.io/data-workspace-id"],
                dws_id.to_string()
            );
        }

        // Exact `spec` keys (only podSelector, policyTypes, ingress, egress) and podSelector (never `{}` wildcard).
        assert_eq!(
            np["spec"]
                .as_object()
                .expect("spec must be an object")
                .len(),
            4,
            "CLD-011: NetworkPolicy spec must only declare podSelector, policyTypes, ingress, egress"
        );
        assert_eq!(
            np["spec"]["podSelector"],
            json!({
                "matchLabels": {
                    "ai-guard.ovpt.io/workspace-id": rec.workspace_id.to_string()
                }
            })
        );
        assert_eq!(np["spec"]["policyTypes"], json!(["Ingress", "Egress"]));

        // Exact Ingress rule: ONLY gateway pod in `gateway_namespace` on `internal_ui_port`.
        assert_eq!(
            np["spec"]["ingress"],
            json!([
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": gateway_namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": {
                                    "app": "gateway"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "TCP", "port": rec.c14_relay_config.internal_ui_port }
                    ]
                }
            ])
        );

        // Explicit CLD-011 L4 DNS & wildcard egress checks BEFORE exact array equality so
        // mutations report the exact forbidden port 53 / kube-dns / CIDR violation.
        let egress = np["spec"]["egress"]
            .as_array()
            .expect("spec.egress must be an array");
        for (rule_idx, rule) in egress.iter().enumerate() {
            let peers = rule["to"]
                .as_array()
                .expect("every egress rule must declare an explicit non-empty `to` array");
            assert!(
                !peers.is_empty(),
                "CLD-011 violation: egress rule {rule_idx} has empty `to` peer list"
            );
            for (peer_idx, peer) in peers.iter().enumerate() {
                assert!(
                    peer.get("ipBlock").is_none(),
                    "CLD-011 violation: egress rule {rule_idx} peer {peer_idx} must not declare ipBlock"
                );
                let ns_labels = peer["namespaceSelector"]["matchLabels"]
                    .as_object()
                    .expect("egress peer must declare namespaceSelector.matchLabels");
                let pod_labels = peer["podSelector"]["matchLabels"]
                    .as_object()
                    .expect("egress peer must declare podSelector.matchLabels");
                assert!(
                    !ns_labels.is_empty() && !pod_labels.is_empty(),
                    "CLD-011 violation: egress rule {rule_idx} peer {peer_idx} has wildcard selector"
                );
                assert_ne!(
                    ns_labels
                        .get("kubernetes.io/metadata.name")
                        .and_then(Value::as_str),
                    Some("kube-system"),
                    "CLD-011 violation: Airgap NetworkPolicy egress rule {rule_idx} targets kube-system"
                );
                assert_ne!(
                    pod_labels.get("k8s-app").and_then(Value::as_str),
                    Some("kube-dns"),
                    "CLD-011 violation: Airgap NetworkPolicy egress rule {rule_idx} targets kube-dns"
                );
            }

            let ports = rule["ports"]
                .as_array()
                .expect("every egress rule must declare an explicit non-empty `ports` array");
            assert!(
                !ports.is_empty(),
                "CLD-011 violation: egress rule {rule_idx} has empty `ports` list"
            );
            for (port_idx, port_entry) in ports.iter().enumerate() {
                let proto = port_entry["protocol"]
                    .as_str()
                    .expect("egress port must declare explicit protocol");
                assert_eq!(
                    proto, "TCP",
                    "CLD-011 violation: Airgap NetworkPolicy egress rule {rule_idx} port {port_idx} opens non-TCP protocol `{proto}` (port={})",
                    port_entry["port"]
                );
                let is_port_53 = port_entry["port"].as_u64() == Some(53)
                    || port_entry["port"].as_i64() == Some(53)
                    || port_entry["port"].as_str().is_some_and(|p| {
                        p == "53"
                            || p.eq_ignore_ascii_case("dns")
                            || p.eq_ignore_ascii_case("domain")
                    });
                assert!(
                    !is_port_53,
                    "CLD-011 violation: Airgap NetworkPolicy egress rule {rule_idx} opens L4 DNS port 53 (`{port_entry}`)"
                );
                assert!(
                    port_entry.get("endPort").is_none(),
                    "CLD-011 violation: Airgap NetworkPolicy egress rule {rule_idx} must not declare port ranges (`endPort`)"
                );
            }
        }

        // Exact 2-rule Egress contract (GuardPort TCP 8443 + AIFM engine-v1 TCP 8447 ONLY).
        assert_eq!(
            np["spec"]["egress"],
            json!([
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": gateway_namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": {
                                    "app": "gateway"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "TCP", "port": 8443 }
                    ]
                },
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": aifm_namespace
                                }
                            },
                            "podSelector": {
                                "matchLabels": {
                                    "app.kubernetes.io/name": "engine-v1"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "TCP", "port": 8447 }
                    ]
                }
            ]),
            "CLD-011: Airgap NetworkPolicy spec.egress must allow ONLY GuardPort:8443 and engine-v1:8447"
        );

        assert_no_forbidden_egress_tokens_recursive(np, "netpol", true);
        if expect_zero_stack1_refs {
            let serialized = np.to_string();
            assert!(!serialized.contains("\"kubernetes.io/metadata.name\":\"ai-guard\""));
            assert!(!serialized.contains("\"kubernetes.io/metadata.name\":\"ovpt-aifm\""));
        }
    }

    /// Mandat 151 (clôture M108 Phase 14 · `CLD-011`): locks the Rust `NetworkPolicy` generator
    /// (`build_kubernetes_workspace_network_policy` & `build_kubernetes_workspace_network_policy_for_peers`)
    /// against reverting L4 DNS port 53 omission in Airgap mode, weakening any `-airgap` trigger,
    /// drifting peer selectors, or introducing `0.0.0.0/0` / `::/0` / `ipBlock` wildcards.
    #[test]
    fn cld_011_airgap_network_policy_generator_omits_l4_dns_port_53_and_wildcards() {
        let ws_id = Uuid::new_v4();
        let dws_id = Uuid::new_v4();
        let rec = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
            workspace_id: ws_id,
            installation_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            data_workspace_id: Some(dws_id),
            data_workspace_slug: Some("rd-airgap".into()),
            owner_principal_id: "alice@asterive".into(),
            owner_display_name: "Alice Martin".into(),
            label: "Airgap CLD-011 mutation lock".into(),
            state: PersistentWorkspaceStateV1::Stopped,
            generation: 1,
            runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
            image_digest: format!("sha256:{}", "d".repeat(64)),
            image_ref: "registry.k8s.home.arpa/dev/unleash@sha256:dddd".into(),
            volume_name: "aig-pw-vol-cld011".into(),
            workload_name: "aig-pw-ws-cld011".into(),
            internal_ui_endpoint: None,
            ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
            resources: PersistentWorkspaceResourcesV1 {
                cpu_millicores: 500,
                memory_mib: 512,
                storage_gib: 2,
                pids_limit: 128,
            },
            idle_sleep_secs: 600,
            ttl_secs: 3600,
            c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                relay_url: "https://engine-v1.ovpt-aifm-airgap.svc.cluster.local:8447".into(),
                model_profile_id: "local-nemotron".into(),
                mtls_secret_name: Some("unleash-worker-mtls".into()),
                guardport_url: "https://gateway-mtls.ai-guard-airgap.svc.cluster.local:8443".into(),
                return_url: None,
                internal_ui_port: 3000,
            },
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            last_active_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            killed_at: None,
            kill_reason: None,
        };

        // 1. Full Stack 2 Airgap (all three namespaces in `-airgap`): zero port 53, zero Stack 1 leak.
        let full_airgap = build_kubernetes_workspace_network_policy_for_peers(
            "ai-guard-airgap",
            &rec,
            "ai-guard-airgap",
            "ovpt-aifm-airgap",
        );
        assert_airgap_workspace_network_policy_contract(
            &full_airgap,
            &rec,
            "ai-guard-airgap",
            "ai-guard-airgap",
            "ovpt-aifm-airgap",
            true,
        );
        // Must also pass the fail-closed OPUS-032 NetworkPolicy verifier for its own Pod.
        let airgap_pod = build_kubernetes_workspace_pod(
            "ai-guard-airgap",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            Some("unleash-worker-mtls"),
            "aig-pw-ws-cld011-hmac",
            Some("https://ws-ai-guard-airgap.dev.k8s.home.arpa"),
        )
        .expect("airgap workspace pod");
        verify_workspace_network_policies(&airgap_pod, &json!({ "items": [full_airgap] }))
            .expect("generated Airgap NetworkPolicy must satisfy fail-closed OPUS-032 verifier");

        // 2. Each individual `*-airgap` namespace trigger (including a generic suffix) MUST
        // independently suppress L4 DNS 53.
        for (ns, gw_ns, aifm_ns) in [
            ("ai-guard-airgap", "ai-guard", "ovpt-aifm"),
            ("tenant-x-airgap", "ai-guard", "ovpt-aifm"),
            ("ws-confined", "ai-guard-airgap", "ovpt-aifm"),
            ("ws-confined", "ai-guard", "ovpt-aifm-airgap"),
        ] {
            let np = build_kubernetes_workspace_network_policy_for_peers(ns, &rec, gw_ns, aifm_ns);
            assert_airgap_workspace_network_policy_contract(&np, &rec, ns, gw_ns, aifm_ns, false);
        }

        // Wrapper `build_kubernetes_workspace_network_policy` delegates cleanly for `*-airgap`.
        let wrapper_airgap = build_kubernetes_workspace_network_policy("ai-guard-airgap", &rec);
        assert_airgap_workspace_network_policy_contract(
            &wrapper_airgap,
            &rec,
            "ai-guard-airgap",
            "ai-guard",
            "ovpt-aifm",
            false,
        );

        // 3. Stack 1 Cloud control preserves strict CoreDNS L4 egress (OPUS-107) with zero ipBlock/CIDR.
        let cloud_np = build_kubernetes_workspace_network_policy("ai-guard", &rec);
        assert_no_forbidden_egress_tokens_recursive(&cloud_np, "cloud_netpol", false);
        assert_eq!(
            cloud_np["spec"]["egress"],
            json!([
                {
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ai-guard" } },
                        "podSelector": { "matchLabels": { "app": "gateway" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8443 }]
                },
                {
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ovpt-aifm" } },
                        "podSelector": { "matchLabels": { "app.kubernetes.io/name": "engine-v1" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8447 }]
                },
                {
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "kube-system" } },
                        "podSelector": { "matchLabels": { "k8s-app": "kube-dns" } }
                    }],
                    "ports": [
                        { "protocol": "UDP", "port": 53 },
                        { "protocol": "TCP", "port": 53 }
                    ]
                }
            ]),
            "Stack 1 Cloud workspace NetworkPolicy must preserve exact OPUS-107 CoreDNS egress"
        );
    }

    #[test]
    fn crb_001_kubernetes_workspace_pod_uses_burstable_requests_and_tcp_readiness_probe() {
        let mut rec = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
            workspace_id: Uuid::new_v4(),
            installation_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            data_workspace_id: None,
            data_workspace_slug: None,
            owner_principal_id: "alice@asterive".into(),
            owner_display_name: "Alice Martin".into(),
            label: "CRB-001 Burstable QoS test".into(),
            state: PersistentWorkspaceStateV1::Stopped,
            generation: 1,
            runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
            image_digest: format!("sha256:{}", "c".repeat(64)),
            image_ref: "docker.io/dolicorp/unleash@sha256:cccc".into(),
            volume_name: "aig-pw-vol-crb001".into(),
            workload_name: "aig-pw-ws-crb001".into(),
            internal_ui_endpoint: None,
            ui_base_path: format!("/ui-proxy/workspaces/{}", Uuid::new_v4()),
            resources: PersistentWorkspaceResourcesV1 {
                cpu_millicores: 2000,
                memory_mib: 2048,
                storage_gib: 10,
                pids_limit: 256,
            },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
                relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447".into(),
                model_profile_id: "sovereign-default".into(),
                mtls_secret_name: Some("unleash-worker-mtls".into()),
                guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
                return_url: Some("https://aifm.dev.k8s.home.arpa".into()),
                internal_ui_port: 3000,
            },
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            last_active_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            killed_at: None,
            kill_reason: None,
        };
        let pod = build_kubernetes_workspace_pod(
            "ai-guard",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            Some("unleash-worker-mtls"),
            "aig-pw-ws-crb001-hmac",
            Some("https://ws-ai-guard.dev.k8s.home.arpa"),
        )
        .expect("k8s workspace pod");
        assert_eq!(pod["spec"]["enableServiceLinks"], false);
        let container = &pod["spec"]["containers"][0];
        assert_eq!(container["resources"]["requests"]["cpu"], "100m");
        assert_eq!(container["resources"]["requests"]["memory"], "256Mi");
        assert_eq!(container["resources"]["limits"]["cpu"], "2000m");
        assert_eq!(container["resources"]["limits"]["memory"], "2048Mi");
        assert_eq!(
            container["resources"]["limits"]["ephemeral-storage"],
            "512Mi"
        );
        assert_eq!(container["readinessProbe"]["tcpSocket"]["port"], 3000);

        // Smaller ceilings must never produce requests greater than limits.
        rec.resources.cpu_millicores = 64;
        rec.resources.memory_mib = 128;
        let small_pod = build_kubernetes_workspace_pod(
            "ai-guard",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            Some("unleash-worker-mtls"),
            "aig-pw-ws-crb001-hmac",
            Some("https://ws-ai-guard.dev.k8s.home.arpa"),
        )
        .expect("small k8s workspace pod");
        let small_c = &small_pod["spec"]["containers"][0];
        assert_eq!(small_c["resources"]["requests"]["cpu"], "64m");
        assert_eq!(small_c["resources"]["requests"]["memory"], "128Mi");
        assert_eq!(small_c["resources"]["limits"]["cpu"], "64m");
        assert_eq!(small_c["resources"]["limits"]["memory"], "128Mi");

        // Custom non-root UID/GID (e.g. TrueNAS NFSv4.1 mapall under gVisor directfs) is applied
        // consistently to runAsUser, runAsGroup, and fsGroup while UID/GID 0 is refused fail-closed.
        let nfs_pod = build_kubernetes_workspace_pod_with_ids(
            "ai-guard",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            Some("unleash-worker-mtls"),
            "aig-pw-ws-crb001-hmac",
            Some("https://ws-ai-guard.dev.k8s.home.arpa"),
            3101,
            3001,
        )
        .expect("custom non-root uid/gid workspace pod");
        assert_eq!(nfs_pod["spec"]["securityContext"]["runAsNonRoot"], true);
        assert_eq!(nfs_pod["spec"]["securityContext"]["runAsUser"], 3101);
        assert_eq!(nfs_pod["spec"]["securityContext"]["runAsGroup"], 3001);
        assert_eq!(nfs_pod["spec"]["securityContext"]["fsGroup"], 3001);

        let root_err = build_kubernetes_workspace_pod_with_ids(
            "ai-guard",
            &rec,
            "ai-guard-unleash-workspace-worker",
            "gvisor",
            None,
            "aig-pw-ws-crb001-hmac",
            None,
            0,
            3001,
        )
        .expect_err("UID 0 must be refused fail-closed");
        assert!(root_err.contains("non-root"));
    }

    #[test]
    fn m286_checkpoint_path_confinement_rejects_traversal_and_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("checkpoints");
        std::fs::create_dir_all(&root).expect("create root");

        let ws = Uuid::new_v4();
        let ckpt = Uuid::new_v4();
        let valid = workspace_checkpoint_archive(ws, 1_766_400_000, ckpt);
        let confined = confine_checkpoint_path(&root, &valid).expect("valid archive name confined");
        assert!(confined.starts_with(std::fs::canonicalize(&root).unwrap()));
        assert_eq!(
            confined.file_name().and_then(|n| n.to_str()),
            Some(valid.as_str())
        );

        for evil in [
            "../escape.tar.gz",
            "sub/ws-11111111-1111-4111-8111-111111111111-1-22222222-2222-4222-8222-222222222222.tar.gz",
            "ws-11111111-1111-4111-8111-111111111111-1-22222222-2222-4222-8222-222222222222.tar.gz/..",
            "ws-not-a-uuid-1-also-bad.tar.gz",
            "arbitrary.tar.gz",
            "",
        ] {
            assert!(
                confine_checkpoint_path(&root, evil).is_err(),
                "must refuse invalid or traversal archive name: {evil}"
            );
        }

        #[cfg(unix)]
        {
            let link = dir.path().join("checkpoints-link");
            std::os::unix::fs::symlink(&root, &link).expect("create symlink");
            assert!(
                confine_checkpoint_path(&link, &valid).is_err(),
                "symlink checkpoint root must be refused fail-closed"
            );
            assert!(
                confine_checkpoint_output_path(&link, "docker.archive").is_err(),
                "symlink output root must be refused fail-closed"
            );
        }

        // Backend output path confinement accepts clean single-segment filenames (e.g. astra_179_checkpoint)
        // while still blocking traversal, hidden dotfiles, and path separators.
        let out_ok = confine_checkpoint_output_path(&root, "docker.archive")
            .expect("safe single-segment backend output filename confined");
        assert!(out_ok.starts_with(std::fs::canonicalize(&root).unwrap()));
        for bad_out in ["../escape.archive", "sub/docker.archive", ".hidden", ""] {
            assert!(
                confine_checkpoint_output_path(&root, bad_out).is_err(),
                "must refuse unsafe output filename: {bad_out}"
            );
        }
    }
}
