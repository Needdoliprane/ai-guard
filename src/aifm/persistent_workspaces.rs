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
//! - Hardened Docker (`--pull=never`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`,
//!   `1000:1000`, verified `Internal == true` network, dedicated volume `aig-pw-*`).
//! - Hardened Kubernetes (PSS `restricted`, `ReadWriteOncePod` PVC, strict `NetworkPolicy`
//!   allowing ONLY `gateway -> unleash-web` and `pod -> GuardPort mTLS + AIFM C14 mTLS`).
//! - Single-use `ui-ticket` (stored as SHA-256 hash only) exchanged into a cookie bound
//!   cryptographically to `(tenant_id, owner_principal_id, workspace_id, generation)`.

use crate::egress::browser_profile::verify_worker_zero_llm_secrets;
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentWorkspaceRuntimeObservationV1 {
    #[default]
    Unknown,
    Paused,
    Absent,
}

impl PersistentWorkspaceStateV1 {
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

/// Explicit control-owned driver selection; no engine or Kubernetes context is inferred.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "runtime_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PersistentWorkspaceBackendConfigV1 {
    Docker {
        program: PathBuf,
        internal_network: String,
        #[serde(default)]
        guard_creds_volume: Option<String>,
    },
    Kubernetes {
        program: PathBuf,
        kubeconfig: PathBuf,
        context: String,
        storage_class_name: String,
    },
}

impl PersistentWorkspaceBackendConfigV1 {
    pub fn validate(&self) -> Result<(), String> {
        let valid_name = |name: &str| {
            !name.is_empty()
                && name.len() <= 253
                && !name.chars().any(char::is_whitespace)
                && !name.chars().any(char::is_control)
        };
        let (program, valid) = match self {
            Self::Docker {
                program,
                internal_network,
                guard_creds_volume,
            } => (
                program,
                valid_name(internal_network)
                    && guard_creds_volume.as_deref().is_none_or(valid_name),
            ),
            Self::Kubernetes {
                program,
                kubeconfig,
                context,
                storage_class_name,
            } => (
                program,
                kubeconfig.is_absolute() && valid_name(context) && valid_name(storage_class_name),
            ),
        };
        if !program.is_absolute() || !valid {
            return Err("persistent_workspaces requires explicit absolute paths and nonempty runtime settings".into());
        }
        Ok(())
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
    /// Fresh operation result only; durable reads do not attest a runtime effect.
    #[serde(default)]
    pub runtime_observation: PersistentWorkspaceRuntimeObservationV1,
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkspaceDeleteResponseV1 {
    pub schema_version: String,
    pub workspace_id: Uuid,
    pub state: PersistentWorkspaceStateV1,
    pub runtime_observation: PersistentWorkspaceRuntimeObservationV1,
    pub volume_removed: bool,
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
/// Canonical message:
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
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|_| "invalid_hmac_key")?;
    mac.update(PROXY_IDENTITY_HMAC_DOMAIN);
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
    let Ok(expected) = sign_proxy_identity_headers(
        hmac_key,
        tenant_id,
        owner_principal_id,
        owner_display_name,
        workspace_id,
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

/// Deterministic hardened volume name (`aig-pw-<tenant8>-<workspace8>`).
pub fn workspace_volume_name(tenant_id: Uuid, workspace_id: Uuid) -> String {
    let t = tenant_id.simple().to_string();
    let w = workspace_id.simple().to_string();
    format!("aig-pw-{}-{}", &t[..8], &w[..8])
}

/// Deterministic hardened container/Pod name (`aig-pw-ws-<workspace12>`).
pub fn workspace_workload_name(workspace_id: Uuid) -> String {
    let w = workspace_id.simple().to_string();
    format!("aig-pw-ws-{}", &w[..12])
}

/// Build the strictly Zero-Secret environment map injected into a persistent Unleash worker
/// (validated via `verify_worker_zero_llm_secrets` before emission).
pub fn build_zero_secret_worker_env(
    record: &PersistentWorkspaceRecordV1,
) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    env.insert("UNLEASH_MODE".into(), "persistent_confined_ui".into());
    env.insert("UNLEASH_WEB_BASE_PATH".into(), record.ui_base_path.clone());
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

/// Build the structured `docker run` argv for a hardened persistent Unleash UI container.
/// Zero host shell, zero `-p` port publishing, `--read-only`, `--cap-drop=ALL`,
/// `no-new-privileges:true`, `--user 1000:1000`, verified `--internal` network, dedicated volume.
pub fn build_docker_run_args(
    record: &PersistentWorkspaceRecordV1,
    internal_network: &str,
    proxy_key_host_file: Option<&Path>,
    guard_creds_volume: Option<&str>,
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
    let env = build_zero_secret_worker_env(record)?;
    let cpus = format!("{:.2}", f64::from(record.resources.cpu_millicores) / 1000.0);
    let mut args = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--pull=never".to_owned(),
        "--name".to_owned(),
        record.workload_name.clone(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges:true".to_owned(),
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
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": record.volume_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "ai-guard",
                "ai-guard.ovpt.io/component": "persistent-unleash-workspace",
                "ai-guard.ovpt.io/tenant-id": record.tenant_id.to_string(),
                "ai-guard.ovpt.io/workspace-id": record.workspace_id.to_string(),
            }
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
/// - Egress: ONLY to `gateway` GuardPort mTLS (`8443`), `ovpt-aifm` C14 mTLS (`8443`), and DNS (`53`).
pub fn build_kubernetes_workspace_network_policy(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
) -> Value {
    let ui_port = record.c14_relay_config.internal_ui_port;
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": format!("{}-netpol", record.workload_name),
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "ai-guard",
                "ai-guard.ovpt.io/workspace-id": record.workspace_id.to_string(),
            }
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
                                    "kubernetes.io/metadata.name": "ai-guard"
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
            "egress": [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "ai-guard"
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
                                    "kubernetes.io/metadata.name": "ovpt-aifm"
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
                                    "kubernetes.io/metadata.name": "kube-system"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "UDP", "port": 53 },
                        { "protocol": "TCP", "port": 53 }
                    ]
                }
            ]
        }
    })
}

/// Build the hardened Kubernetes Pod manifest (PSS `restricted`, RuntimeClass verified,
/// Zero-Secret env, dedicated `/workspace` PVC, read-only mTLS + proxy-key mounts).
pub fn build_kubernetes_workspace_pod(
    namespace: &str,
    record: &PersistentWorkspaceRecordV1,
    service_account_name: &str,
    runtime_class_name: &str,
    mtls_secret_name: Option<&str>,
    proxy_key_secret_name: &str,
) -> Result<Value, String> {
    if runtime_class_name.trim().is_empty()
        || !(runtime_class_name.eq_ignore_ascii_case("gvisor")
            || runtime_class_name.starts_with("kata"))
    {
        return Err(format!(
            "runtime_class_name '{runtime_class_name}' is not a qualified kernel-isolation class (gvisor/kata*)"
        ));
    }
    let env_map = build_zero_secret_worker_env(record)?;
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
                "defaultMode": 256
            }
        }));
    }

    Ok(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": record.workload_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "ai-guard",
                "ai-guard.ovpt.io/component": "persistent-unleash-workspace",
                "ai-guard.ovpt.io/tenant-id": record.tenant_id.to_string(),
                "ai-guard.ovpt.io/workspace-id": record.workspace_id.to_string(),
            }
        },
        "spec": {
            "serviceAccountName": service_account_name,
            "automountServiceAccountToken": false,
            "runtimeClassName": runtime_class_name,
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 5,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "fsGroup": 1000,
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
                    "env": env_list,
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "readOnlyRootFilesystem": true,
                        "capabilities": { "drop": ["ALL"] }
                    },
                    "resources": {
                        "requests": {
                            "cpu": format!("{}m", record.resources.cpu_millicores),
                            "memory": format!("{}Mi", record.resources.memory_mib)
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

fn confirm_runtime_absence(
    output: std::io::Result<std::process::Output>,
) -> Result<(), PersistentWorkspaceBackendError> {
    let output = output.map_err(|_| {
        PersistentWorkspaceBackendError::new("runtime observation unavailable", true)
    })?;
    if !output.status.success() || !String::from_utf8_lossy(&output.stdout).trim().is_empty() {
        return Err(PersistentWorkspaceBackendError::new(
            "runtime resource absence was not observed",
            true,
        ));
    }
    Ok(())
}

/// Runtime driver abstraction supporting Docker (local/Compose), Kubernetes (DEV/QA),
/// and deterministic in-process integration harnesses.
pub trait PersistentWorkspaceBackend: Send + Sync {
    fn runtime_kind(&self) -> Option<PersistentWorkspaceRuntimeKindV1> {
        None
    }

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
}

/// Real Docker CLI backend for hardened persistent Unleash UI containers.
pub struct DockerPersistentWorkspaceBackend {
    program: PathBuf,
    internal_network: String,
    key_dir: PathBuf,
    guard_creds_volume: Option<String>,
}

impl DockerPersistentWorkspaceBackend {
    pub fn new(
        program: PathBuf,
        internal_network: String,
        key_dir: PathBuf,
        guard_creds_volume: Option<String>,
    ) -> Self {
        Self {
            program,
            internal_network,
            key_dir,
            guard_creds_volume,
        }
    }

    fn confirm_workload_absent(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        confirm_runtime_absence(
            Command::new(&self.program)
                .args([
                    "container",
                    "ls",
                    "--all",
                    "--filter",
                    &format!("name=^/{}$", record.workload_name),
                    "--format",
                    "{{.ID}}",
                ])
                .output(),
        )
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
        let mut f = std::fs::File::create(&path).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("create proxy key file failed: {e}"), true)
        })?;
        f.write_all(hex::encode(key).as_bytes()).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("write proxy key file failed: {e}"), true)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400));
        }
        Ok(path)
    }
}

impl PersistentWorkspaceBackend for DockerPersistentWorkspaceBackend {
    fn runtime_kind(&self) -> Option<PersistentWorkspaceRuntimeKindV1> {
        Some(PersistentWorkspaceRuntimeKindV1::Docker)
    }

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
            Some(&key_path),
            self.guard_creds_volume.as_deref(),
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
        self.confirm_workload_absent(record)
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
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("docker checkpoint exec failed: {e}"),
                    true,
                )
            })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            PersistentWorkspaceBackendError::new("missing stdout pipe for checkpoint", true)
        })?;
        let mut out_file = std::fs::File::create(output_path).map_err(|e| {
            PersistentWorkspaceBackendError::new(
                format!("create checkpoint file failed: {e}"),
                true,
            )
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = std::io::Read::read(&mut stdout, &mut buf).map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("read checkpoint stream failed: {e}"),
                    true,
                )
            })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_WORKSPACE_SNAPSHOT_BYTES {
                let _ = child.kill();
                let _ = std::fs::remove_file(output_path);
                return Err(PersistentWorkspaceBackendError::new(
                    "workspace checkpoint exceeds 64 MiB limit",
                    false,
                ));
            }
            hasher.update(&buf[..n]);
            out_file.write_all(&buf[..n]).map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("write checkpoint file failed: {e}"),
                    true,
                )
            })?;
        }
        let status = child.wait().map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("wait checkpoint failed: {e}"), true)
        })?;
        if !status.success() {
            let _ = std::fs::remove_file(output_path);
            return Err(PersistentWorkspaceBackendError::new(
                "workspace checkpoint tar exited non-zero",
                true,
            ));
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        let _ = Command::new(&self.program)
            .args(["rm", "-f", &record.workload_name])
            .output();
        self.confirm_workload_absent(record)?;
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
                return Err(PersistentWorkspaceBackendError::new(
                    "volume removal failed",
                    true,
                ));
            }
            confirm_runtime_absence(
                Command::new(&self.program)
                    .args([
                        "volume",
                        "ls",
                        "--filter",
                        &format!("name=^{}$", record.volume_name),
                        "--format",
                        "{{.Name}}",
                    ])
                    .output(),
            )?;
            removed = true;
        }
        Ok(removed)
    }
}

/// Real Kubernetes persistent workspace backend enforcing PSS `restricted`,
/// `ReadWriteOncePod` PVC, strict `NetworkPolicy`, and verified `gvisor`/`kata*` RuntimeClass.
pub struct KubernetesPersistentWorkspaceBackend {
    kubectl_program: PathBuf,
    kubeconfig: Option<PathBuf>,
    kube_context: Option<String>,
    namespace: String,
    storage_class_name: String,
    service_account_name: String,
    runtime_class_name: String,
    mtls_secret_name: Option<String>,
}

impl KubernetesPersistentWorkspaceBackend {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kubectl_program: PathBuf,
        kube_context: Option<String>,
        namespace: String,
        storage_class_name: String,
        service_account_name: String,
        runtime_class_name: String,
        mtls_secret_name: Option<String>,
    ) -> Self {
        Self {
            kubectl_program,
            kubeconfig: None,
            kube_context,
            namespace,
            storage_class_name,
            service_account_name,
            runtime_class_name,
            mtls_secret_name,
        }
    }

    pub fn with_kubeconfig(mut self, kubeconfig: PathBuf) -> Self {
        self.kubeconfig = Some(kubeconfig);
        self
    }

    fn kubectl_cmd(&self) -> Command {
        let mut cmd = Command::new(&self.kubectl_program);
        if let Some(path) = &self.kubeconfig {
            cmd.env_remove("KUBECONFIG").arg("--kubeconfig").arg(path);
        }
        if let Some(ctx) = &self.kube_context {
            cmd.args(["--context", ctx]);
        }
        cmd.args(["--request-timeout=10s", "-n", &self.namespace]);
        cmd
    }

    fn confirm_absent(
        &self,
        kind: &str,
        name: &str,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        confirm_runtime_absence(
            self.kubectl_cmd()
                .args(["get", kind, name, "--ignore-not-found=true", "-o", "name"])
                .output(),
        )
    }

    fn apply_json(&self, manifest: &Value) -> Result<(), PersistentWorkspaceBackendError> {
        let payload = serde_json::to_vec(manifest).map_err(|e| {
            PersistentWorkspaceBackendError::new(
                format!("serialize k8s manifest failed: {e}"),
                false,
            )
        })?;
        let mut child = self
            .kubectl_cmd()
            .args(["apply", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("spawn kubectl apply failed: {e}"),
                    true,
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&payload).map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("write kubectl stdin failed: {e}"),
                    true,
                )
            })?;
        }
        let out = child.wait_with_output().map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("wait kubectl apply failed: {e}"), true)
        })?;
        if !out.status.success() {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "kubectl apply failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                true,
            ));
        }
        Ok(())
    }
}

impl PersistentWorkspaceBackend for KubernetesPersistentWorkspaceBackend {
    fn runtime_kind(&self) -> Option<PersistentWorkspaceRuntimeKindV1> {
        Some(PersistentWorkspaceRuntimeKindV1::Kubernetes)
    }

    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        // Verify qualified RuntimeClass exists on cluster before launching Pod.
        let rc_check = self
            .kubectl_cmd()
            .args(["get", "runtimeclass", &self.runtime_class_name])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("kubectl get runtimeclass failed: {e}"),
                    true,
                )
            })?;
        if !rc_check.status.success() {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "RuntimeClass '{}' not found on cluster (fail-closed)",
                    self.runtime_class_name
                ),
                false,
            ));
        }
        let secret_name = format!("{}-hmac", record.workload_name);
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
            "stringData": {
                "ui-proxy-hmac.key": hex::encode(proxy_hmac_key),
            }
        });
        let pvc = build_kubernetes_workspace_pvc(&self.namespace, record, &self.storage_class_name);
        let netpol = build_kubernetes_workspace_network_policy(&self.namespace, record);
        let pod = build_kubernetes_workspace_pod(
            &self.namespace,
            record,
            &self.service_account_name,
            &self.runtime_class_name,
            self.mtls_secret_name.as_deref(),
            &secret_name,
        )
        .map_err(|e| PersistentWorkspaceBackendError::new(e, false))?;

        self.apply_json(&secret_manifest)?;
        self.apply_json(&pvc)?;
        self.apply_json(&netpol)?;
        let _ = self
            .kubectl_cmd()
            .args([
                "delete",
                "pod",
                &record.workload_name,
                "--ignore-not-found=true",
            ])
            .output();
        self.apply_json(&pod)?;

        let ip_out = self
            .kubectl_cmd()
            .args([
                "get",
                "pod",
                &record.workload_name,
                "-o",
                "jsonpath={.status.podIP}",
            ])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(format!("kubectl get podIP failed: {e}"), true)
            })?;
        let ip = String::from_utf8_lossy(&ip_out.stdout).trim().to_owned();
        if ip.is_empty() {
            return Err(PersistentWorkspaceBackendError::new(
                "workspace pod started without podIP yet",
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
        let out = self
            .kubectl_cmd()
            .args([
                "delete",
                "pod",
                &record.workload_name,
                "--grace-period=5",
                "--wait=false",
                "--ignore-not-found=true",
            ])
            .output()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("kubectl delete pod failed: {e}"),
                    true,
                )
            })?;
        if !out.status.success() {
            return Err(PersistentWorkspaceBackendError::new(
                format!(
                    "kubectl delete pod failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                true,
            ));
        }
        self.confirm_absent("pod", &record.workload_name)
    }

    fn checkpoint_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        let mut child = self
            .kubectl_cmd()
            .args([
                "exec",
                &record.workload_name,
                "--",
                "tar",
                "-czf",
                "-",
                "-C",
                "/workspace",
                ".",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("kubectl exec checkpoint failed: {e}"),
                    true,
                )
            })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            PersistentWorkspaceBackendError::new("missing stdout pipe for k8s checkpoint", true)
        })?;
        let mut out_file = std::fs::File::create(output_path).map_err(|e| {
            PersistentWorkspaceBackendError::new(
                format!("create checkpoint file failed: {e}"),
                true,
            )
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = std::io::Read::read(&mut stdout, &mut buf).map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("read k8s checkpoint stream failed: {e}"),
                    true,
                )
            })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_WORKSPACE_SNAPSHOT_BYTES {
                let _ = child.kill();
                let _ = std::fs::remove_file(output_path);
                return Err(PersistentWorkspaceBackendError::new(
                    "workspace checkpoint exceeds 64 MiB limit",
                    false,
                ));
            }
            hasher.update(&buf[..n]);
            out_file.write_all(&buf[..n]).map_err(|e| {
                PersistentWorkspaceBackendError::new(
                    format!("write checkpoint file failed: {e}"),
                    true,
                )
            })?;
        }
        let status = child.wait().map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("wait k8s checkpoint failed: {e}"), true)
        })?;
        if !status.success() {
            let _ = std::fs::remove_file(output_path);
            return Err(PersistentWorkspaceBackendError::new(
                "k8s workspace checkpoint tar exited non-zero",
                true,
            ));
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        let _ = self
            .kubectl_cmd()
            .args([
                "delete",
                "pod",
                &record.workload_name,
                "--grace-period=0",
                "--force",
                "--wait=false",
                "--ignore-not-found=true",
            ])
            .output();
        self.confirm_absent("pod", &record.workload_name)?;
        let _ = self
            .kubectl_cmd()
            .args([
                "delete",
                "networkpolicy",
                &format!("{}-netpol", record.workload_name),
                "--ignore-not-found=true",
            ])
            .output();
        let _ = self
            .kubectl_cmd()
            .args([
                "delete",
                "secret",
                &format!("{}-hmac", record.workload_name),
                "--ignore-not-found=true",
            ])
            .output();
        let mut removed = false;
        if remove_volume {
            let out = self
                .kubectl_cmd()
                .args([
                    "delete",
                    "pvc",
                    &record.volume_name,
                    "--wait=false",
                    "--ignore-not-found=true",
                ])
                .output()
                .map_err(|e| {
                    PersistentWorkspaceBackendError::new(
                        format!("kubectl delete pvc failed: {e}"),
                        true,
                    )
                })?;
            if !out.status.success() {
                return Err(PersistentWorkspaceBackendError::new(
                    "PVC removal failed",
                    true,
                ));
            }
            self.confirm_absent("pvc", &record.volume_name)?;
            removed = true;
        }
        Ok(removed)
    }
}
