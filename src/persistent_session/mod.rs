//! Long-lived persistent container session manager (`ai-guard`).
//!
//! Provides dedicated, single-tenant, single-owner long-lived worker containers
//! backed by a dedicated named workspace volume, **per-tenant isolated SQLite
//! stores** (`<state_dir>/tenants/tenant-<sha256>.sqlite`, `0o600`, `PRAGMA
//! trusted_schema = OFF`, `PRAGMA integrity_check`), audit-before-effect,
//! per-tenant resource quotas, bounded streaming workspace checkpoints, idle/TTL
//! expiration, and resilient reconciling live Kill-Switch destruction wired to
//! [`crate::guard_v1::kill_switch::KillSwitchCoordinator`].
//!
//! Security invariants (fail-closed, non-negotiable):
//! - **Per-tenant DB isolation**: zero multi-tenant DB fusion; cross-tenant lookups
//!   return uniform `NotFound` with zero victim audit chain pollution.
//! - **Audit-before-effect**: durable `*_requested` audit events are persisted
//!   before container start/exec/checkpoint/stop/reap; failure blocks the action.
//!   **Only exception**: revocation / kill-switch always terminates the container
//!   immediately even under audit outage, keeping an in-memory revocation fence
//!   and queuing durable catch-up audit debt (`audit: unavailable`).
//! - **Zero-Secret strict env allowlist**: only explicitly safe non-secret keys
//!   are allowed, combined with a dynamic-loader/runtime/secret denylist and
//!   secret-shaped value scanner (`sk-`, `eyJ`, `ghp_`, `gho_`, `AIza`, `AKIA`,
//!   `-----BEGIN `, etc.).
//! - **Hardened container**: `--pull=never`, non-root (`uid != 0`), `read_only_root_fs`,
//!   `cap_drop=ALL`, `no-new-privileges`, bounded CPU/RAM/PIDs, operator-allowlisted
//!   volumes/networks, verified `docker network inspect Internal == true`, and
//!   verified container destruction (`docker rm -f` + `docker inspect`).

pub mod cli;
#[cfg(feature = "mysql-storage")]
pub mod mysql_store;
pub mod pagination;
pub mod runtime;
pub mod service;
pub mod store;

pub use cli::{PersistentSessionArgs, run_persistent_session_cli};
#[cfg(feature = "mysql-storage")]
pub use mysql_store::MySqlPersistentSessionStore;
pub use pagination::{
    HttpPersistentSessionPageResponseV2, HttpPersistentSessionSegmentV2,
    PERSISTENT_SESSIONS_DEFAULT_PAGE_ITEMS, PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
    PERSISTENT_SESSIONS_MAX_PAGE_ITEMS, PERSISTENT_SESSIONS_MIN_PAGE_BYTES,
    PersistentSessionPageKeyV2, PersistentSessionPageRequestV2, PersistentSessionPagesSnapshotV2,
    PersistentSessionSegmentSliceV2, pack_persistent_session_page_v2,
};
pub use runtime::{
    CliContainerRuntime, ContainerEngineKind, MAX_SNAPSHOT_BYTES, PersistentContainerRuntime,
};
pub use service::{
    AuthenticatedPersistentCallerV1, HttpCreatePersistentSessionRequestV1,
    HttpExecPersistentSessionRequestV1, HttpRevokePersistentSessionRequestV1,
    HttpStopPersistentSessionRequestV1, PersistentSessionHttpService,
};
pub use store::PersistentSessionStore;

use crate::egress::browser_profile::verify_worker_zero_llm_secrets;
use crate::guard_v1::kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

pub const PERSISTENT_SESSION_SCHEMA_V1: &str = "ai-guard.persistent-session.v1";
pub const MAX_EXEC_OUTPUT_BYTES: usize = 256 * 1024;
pub const MIN_MEMORY_MB: u64 = 64;
pub const MAX_MEMORY_MB: u64 = 8_192;
pub const MIN_PIDS_LIMIT: u32 = 16;
pub const MAX_PIDS_LIMIT: u32 = 512;
pub const MIN_TTL_SECS: u64 = 60;
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;
pub const MIN_IDLE_TIMEOUT_SECS: u64 = 30;
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 24 * 3600;

/// Strict allowlist of non-secret environment variable names permitted inside persistent
/// worker containers (exact matches, ASCII uppercase).
const ALLOWED_EXACT_ENV_KEYS: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "UNLEASH_LOG",
    "UNLEASH_MODE",
    "UNLEASH_PROFILE",
];

/// Safe non-secret key prefixes (still screened against all secret/runtime denylists and value patterns).
const ALLOWED_ENV_KEY_PREFIXES: &[&str] = &["AIGUARD_", "AI_GUARD_"];

/// Exact dangerous dynamic-loader, interpreter, shell, or credential env keys (always forbidden).
const FORBIDDEN_EXACT_ENV_KEYS: &[&str] = &[
    "ENV",
    "BASH_ENV",
    "ZDOTDIR",
    "FPATH",
    "CDPATH",
    "IFS",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "PS4",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "CLASSPATH",
    "RUSTC_WRAPPER",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "KUBECONFIG",
    "DATABASE_URL",
    "PGPASSWORD",
    "PGPASSFILE",
    "MYSQL_PWD",
    "REDIS_PASSWORD",
    "REDIS_URL",
    "MONGO_URI",
    "GITLAB_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "JWT",
    "AUTHORIZATION",
    "COOKIE",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "CONTAINER_HOST",
    "PODMAN_HOST",
];

/// Forbidden dynamic-loader / runtime key prefixes.
const FORBIDDEN_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_"];

/// Forbidden environment key fragments in addition to `verify_worker_zero_llm_secrets`.
const EXTRA_FORBIDDEN_ENV_FRAGMENTS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PGPASS",
    "PRIVATE_KEY",
    "CA_KEY",
    "API_KEY",
    "APIKEY",
    "HMAC",
    "SIGNING_KEY",
    "MASTER_KEY",
    "ENCRYPTION_KEY",
    "AUTHORIZATION",
    "COOKIE",
    "JWT",
    "BEARER",
    "CREDENTIAL",
    "DATABASE_URL",
    "CONNECTION_STRING",
    "DOCKER_HOST",
    "CONTAINER_HOST",
    "KUBECONFIG",
    "SSH_AUTH_SOCK",
];

/// Secret-shaped value prefixes/markers forbidden under ANY env key (even allowlisted keys).
const FORBIDDEN_VALUE_PATTERNS: &[&str] = &[
    "-----BEGIN ",
    "sk-",
    "sk_live_",
    "sk_test_",
    "eyJ",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "AIza",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "npm_",
];

/// Forbidden fragments in any operator-mounted volume name (`guard_creds_volume` / `public_ca_volume`).
const FORBIDDEN_VOLUME_FRAGMENTS: &[&str] = &[
    "secret",
    "jev",
    "audit",
    "installation",
    "sqlite",
    "private",
    "ca-key",
    "ca_key",
    "signing",
    "broker-state",
    "broker_state",
    "control-data",
    "control_data",
    "keychain",
    "oauth",
    "tls-proxy",
    "tls_proxy",
];

#[derive(Debug)]
pub enum PersistentSessionError {
    InvalidConfig(String),
    ForbiddenSecretEnv(String),
    NotFound(Uuid),
    CrossOwnerAccessDenied {
        session_id: Uuid,
    },
    PermissionDenied(String),
    QuotaExceeded(String),
    InvalidState {
        from: &'static str,
        operation: &'static str,
    },
    SessionRevoked(Uuid),
    SessionExpired(Uuid),
    Runtime(String),
    Store(String),
}

impl fmt::Display for PersistentSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => {
                write!(f, "invalid persistent session configuration: {msg}")
            }
            Self::ForbiddenSecretEnv(key) => {
                write!(
                    f,
                    "zero-secret violation: forbidden or non-allowlisted environment key `{key}`"
                )
            }
            Self::NotFound(id) => write!(f, "persistent session `{id}` not found"),
            Self::CrossOwnerAccessDenied { session_id } => {
                write!(f, "cross-owner access denied for session `{session_id}`")
            }
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::QuotaExceeded(msg) => write!(f, "tenant quota exceeded: {msg}"),
            Self::InvalidState { from, operation } => {
                write!(
                    f,
                    "invalid session state transition from `{from}` for operation `{operation}`"
                )
            }
            Self::SessionRevoked(id) => {
                write!(f, "session `{id}` has been revoked by kill-switch")
            }
            Self::SessionExpired(id) => write!(f, "session `{id}` has expired"),
            Self::Runtime(msg) => write!(f, "container runtime error: {msg}"),
            Self::Store(msg) => write!(f, "durable store error: {msg}"),
        }
    }
}

impl std::error::Error for PersistentSessionError {}

/// Lifecycle state of a long-lived persistent container session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentSessionStateV1 {
    /// Active container with an attached operator/client.
    Running,
    /// Active container running in background; workspace preserved; idle clock ticking.
    Detached,
    /// Gracefully stopped and container removed.
    Stopped,
    /// Immediately destroyed by kill-switch revocation (tenant, mission, or session).
    Revoked,
    /// Automatically reaped after absolute TTL or idle timeout expiration.
    Expired,
}

impl PersistentSessionStateV1 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Detached => "detached",
            Self::Stopped => "stopped",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Detached)
    }

    pub fn parse(raw: &str) -> Result<Self, PersistentSessionError> {
        match raw {
            "running" => Ok(Self::Running),
            "detached" => Ok(Self::Detached),
            "stopped" => Ok(Self::Stopped),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            other => Err(PersistentSessionError::Store(format!(
                "unknown persistent session state `{other}`"
            ))),
        }
    }
}

/// Audit persistence outcome for revocation actions (revocation is never blocked by audit outage).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditWriteStatusV1 {
    Durable,
    Unavailable,
}

/// Outcome returned by [`PersistentSessionManager::revoke_session_with_audit_status`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionRevocationOutcomeV1 {
    pub record: PersistentSessionRecordV1,
    pub audit: AuditWriteStatusV1,
}

/// Queued durable revocation closure waiting to be flushed once SQLite recovers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationAuditDebtV1 {
    pub session_id: Uuid,
    pub tenant_id: String,
    pub actor_id: String,
    pub reason: String,
    pub revoked_at_ms: i64,
    pub kill_switch_record: Option<KillSwitchRecord>,
}

/// Operator-configured allowlists for volumes, internal networks, and egress proxy URLs.
/// Defaults to empty sets (strict fail-closed: zero external volumes, networks, or egress
/// proxy URLs allowed unless explicitly allowlisted by the operator).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionPolicyV1 {
    #[serde(default)]
    pub allowed_guard_creds_volumes: BTreeSet<String>,
    #[serde(default)]
    pub allowed_public_ca_volumes: BTreeSet<String>,
    #[serde(default)]
    pub allowed_internal_networks: BTreeSet<String>,
    #[serde(default)]
    pub allowed_egress_proxy_urls: BTreeSet<String>,
}

impl PersistentSessionPolicyV1 {
    pub fn validate(&self) -> Result<(), PersistentSessionError> {
        for vol in &self.allowed_guard_creds_volumes {
            validate_mountable_volume_name("allowed_guard_creds_volumes", vol)?;
        }
        for vol in &self.allowed_public_ca_volumes {
            validate_mountable_volume_name("allowed_public_ca_volumes", vol)?;
        }
        for net in &self.allowed_internal_networks {
            validate_controlled_network_name(net)?;
        }
        for proxy in &self.allowed_egress_proxy_urls {
            validate_egress_proxy_url(proxy)?;
        }
        Ok(())
    }
}

/// Durable revocation source consulted fail-closed on `create`/`exec`/`attach` and
/// reconciled on watcher startup, broadcast `Lagged`, and periodic ticks.
pub trait PersistentRevocationSource: Send + Sync {
    /// Return all currently active durable revocations across tenants.
    /// Returning `Err` causes callers to fail closed (never silently assuming unrevoked).
    fn list_active_revocations(&self) -> Result<Vec<KillSwitchRecord>, PersistentSessionError>;

    /// Point revocation check before `create`, `exec`, or `attach`.
    fn check_revocation(
        &self,
        tenant_id: &str,
        owner_principal_id: &str,
        mission_id: Option<Uuid>,
        session_id: Option<Uuid>,
        container_name: Option<&str>,
    ) -> Result<Option<KillSwitchRecord>, PersistentSessionError> {
        let records = self.list_active_revocations()?;
        Ok(records.into_iter().find(|rec| {
            kill_switch_record_matches_target(
                rec,
                tenant_id,
                owner_principal_id,
                mission_id,
                session_id,
                container_name,
            )
        }))
    }
}

/// Configuration for [`PersistentSessionManager::open_with_config`].
pub struct PersistentSessionManagerConfig {
    pub default_quota: PersistentSessionQuotaV1,
    pub policy: PersistentSessionPolicyV1,
    pub kill_switch: Option<Arc<KillSwitchCoordinator>>,
    pub revocation_source: Option<Arc<dyn PersistentRevocationSource>>,
    pub max_removal_retries: u32,
    pub removal_retry_backoff: Duration,
}

impl Default for PersistentSessionManagerConfig {
    fn default() -> Self {
        Self {
            default_quota: PersistentSessionQuotaV1::default(),
            policy: PersistentSessionPolicyV1::default(),
            kill_switch: None,
            revocation_source: None,
            max_removal_retries: 3,
            removal_retry_backoff: Duration::from_millis(100),
        }
    }
}

/// Configuration for [`PersistentSessionManager::spawn_reconciling_kill_switch_watcher`].
#[derive(Clone, Debug)]
pub struct KillSwitchWatcherConfig {
    pub remove_workspace_volume: bool,
    pub reconcile_interval: Duration,
    pub max_removal_retries: u32,
    pub retry_backoff: Duration,
}

impl Default for KillSwitchWatcherConfig {
    fn default() -> Self {
        Self {
            remove_workspace_volume: true,
            reconcile_interval: Duration::from_secs(5),
            max_removal_retries: 3,
            retry_backoff: Duration::from_millis(100),
        }
    }
}

/// Network / egress policy for a persistent container session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PersistentEgressModeV1 {
    /// Completely disconnected (`--network=none`). Default fail-closed posture.
    #[default]
    None,
    /// Attached strictly to an operator-allowlisted isolated internal Docker/Podman
    /// network (`docker network inspect Internal == true`) with no direct raw internet.
    ControlledInternal {
        /// Existing isolated Docker/Podman internal network name.
        network_name: String,
        /// Optional read-only Docker volume carrying ONLY public CA certificates (must be allowlisted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_ca_volume: Option<String>,
        /// Optional explicit Egress HTTP proxy URL enforced inside the container.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        egress_proxy_url: Option<String>,
    },
}

impl PersistentEgressModeV1 {
    pub fn validate(&self) -> Result<(), PersistentSessionError> {
        match self {
            Self::None => Ok(()),
            Self::ControlledInternal {
                network_name,
                public_ca_volume,
                egress_proxy_url,
            } => {
                validate_controlled_network_name(network_name)?;
                if let Some(vol) = public_ca_volume {
                    validate_mountable_volume_name("public_ca_volume", vol)?;
                }
                if let Some(proxy) = egress_proxy_url {
                    validate_egress_proxy_url(proxy)?;
                }
                Ok(())
            }
        }
    }
}

/// Non-negotiable container hardening settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentContainerHardeningV1 {
    pub user_uid: u32,
    pub user_gid: u32,
    pub read_only_root_fs: bool,
    pub cap_drop_all: bool,
    pub no_new_privileges: bool,
    pub pids_limit: u32,
    pub memory_mb: u64,
    pub cpus_millicores: u32,
    pub tmpfs_size_mb: u32,
}

impl Default for PersistentContainerHardeningV1 {
    fn default() -> Self {
        Self {
            user_uid: 1000,
            user_gid: 1000,
            read_only_root_fs: true,
            cap_drop_all: true,
            no_new_privileges: true,
            pids_limit: 128,
            memory_mb: 512,
            cpus_millicores: 1_000,
            tmpfs_size_mb: 64,
        }
    }
}

impl PersistentContainerHardeningV1 {
    pub fn validate(&self) -> Result<(), PersistentSessionError> {
        if self.user_uid == 0 || self.user_gid == 0 {
            return Err(PersistentSessionError::InvalidConfig(
                "persistent session container must run as non-root (uid/gid != 0)".into(),
            ));
        }
        if !self.read_only_root_fs {
            return Err(PersistentSessionError::InvalidConfig(
                "read_only_root_fs must be true".into(),
            ));
        }
        if !self.cap_drop_all {
            return Err(PersistentSessionError::InvalidConfig(
                "cap_drop_all must be true (cap_drop: [ALL])".into(),
            ));
        }
        if !self.no_new_privileges {
            return Err(PersistentSessionError::InvalidConfig(
                "no_new_privileges must be true".into(),
            ));
        }
        if !(MIN_PIDS_LIMIT..=MAX_PIDS_LIMIT).contains(&self.pids_limit) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "pids_limit must be in {MIN_PIDS_LIMIT}..={MAX_PIDS_LIMIT}"
            )));
        }
        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&self.memory_mb) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "memory_mb must be in {MIN_MEMORY_MB}..={MAX_MEMORY_MB}"
            )));
        }
        if !(100..=8_000).contains(&self.cpus_millicores) {
            return Err(PersistentSessionError::InvalidConfig(
                "cpus_millicores must be in 100..=8000".into(),
            ));
        }
        if !(16..=512).contains(&self.tmpfs_size_mb) {
            return Err(PersistentSessionError::InvalidConfig(
                "tmpfs_size_mb must be in 16..=512".into(),
            ));
        }
        Ok(())
    }
}

/// Per-tenant resource ceilings enforced atomically on session creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionQuotaV1 {
    pub max_active_sessions: u32,
    pub max_total_memory_mb: u64,
    pub max_total_cpus_millicores: u32,
}

impl Default for PersistentSessionQuotaV1 {
    fn default() -> Self {
        Self {
            max_active_sessions: 4,
            max_total_memory_mb: 2_048,
            max_total_cpus_millicores: 4_000,
        }
    }
}

/// Request to create a long-lived persistent container session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionCreateRequestV1 {
    pub tenant_id: String,
    pub owner_principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<Uuid>,
    pub image_ref: String,
    #[serde(default)]
    pub hardening: PersistentContainerHardeningV1,
    #[serde(default)]
    pub egress: PersistentEgressModeV1,
    #[serde(default = "default_ttl_secs")]
    pub absolute_ttl_secs: u64,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Non-secret environment variables (strictly screened by Zero-Secret allowlist + scanner).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional read-only container volume carrying short-lived GuardPort mTLS material
    /// (must be explicitly operator-allowlisted; never a workspace or control secret volume).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_creds_volume: Option<String>,
}

pub(crate) const fn default_ttl_secs() -> u64 {
    3_600
}

pub(crate) const fn default_idle_timeout_secs() -> u64 {
    900
}

impl PersistentSessionCreateRequestV1 {
    pub fn validate(&self) -> Result<(), PersistentSessionError> {
        validate_identifier("tenant_id", &self.tenant_id, 128)?;
        validate_identifier("owner_principal_id", &self.owner_principal_id, 192)?;
        let image = self.image_ref.trim();
        if image.is_empty()
            || image.len() > 256
            || image.starts_with('-')
            || image
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(PersistentSessionError::InvalidConfig(
                "invalid image_ref".into(),
            ));
        }
        self.hardening.validate()?;
        self.egress.validate()?;
        if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&self.absolute_ttl_secs) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "absolute_ttl_secs must be in {MIN_TTL_SECS}..={MAX_TTL_SECS}"
            )));
        }
        if !(MIN_IDLE_TIMEOUT_SECS..=MAX_IDLE_TIMEOUT_SECS).contains(&self.idle_timeout_secs)
            || self.idle_timeout_secs > self.absolute_ttl_secs
        {
            return Err(PersistentSessionError::InvalidConfig(
                "idle_timeout_secs must be in 30..=86400 and <= absolute_ttl_secs".into(),
            ));
        }
        if let Some(vol) = &self.guard_creds_volume {
            validate_mountable_volume_name("guard_creds_volume", vol)?;
        }
        validate_zero_secret_env(&self.env)?;
        Ok(())
    }
}

/// Durable metadata record for a persistent session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionRecordV1 {
    pub schema_version: String,
    pub session_id: Uuid,
    pub tenant_id: String,
    pub owner_principal_id: String,
    pub mission_id: Option<Uuid>,
    pub image_ref: String,
    pub container_name: String,
    pub workspace_volume: String,
    pub state: PersistentSessionStateV1,
    pub hardening: PersistentContainerHardeningV1,
    pub egress: PersistentEgressModeV1,
    pub created_at_ms: i64,
    pub last_activity_at_ms: i64,
    pub expires_at_ms: i64,
    pub idle_timeout_secs: u64,
    pub exec_count: u64,
    pub checkpoint_count: u64,
    pub termination_reason: Option<String>,
    pub terminated_at_ms: Option<i64>,
}

/// Recorded workspace snapshot/checkpoint receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionCheckpointV1 {
    pub checkpoint_id: Uuid,
    pub session_id: Uuid,
    pub tenant_id: String,
    pub generation: u64,
    pub archive_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: i64,
}

/// Bounded result of one structured command execution inside a persistent container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionExecResultV1 {
    pub session_id: Uuid,
    pub exec_seq: u64,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration_ms: u64,
}

/// Hash-chained durable audit event for persistent sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentSessionAuditEventV1 {
    pub seq: i64,
    pub session_id: Option<Uuid>,
    pub tenant_id: String,
    pub actor_id: String,
    pub event_kind: String,
    pub detail: String,
    pub created_at_ms: i64,
    pub prev_hash: String,
    pub hash: String,
}

/// Summary returned by `reap_expired`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReapSummaryV1 {
    pub expired_sessions: Vec<Uuid>,
}

/// Coordinator combining per-tenant SQLite stores, hardened container runtime, quotas,
/// operator allowlists, audit-before-effect, and reconciling live kill-switch.
pub struct PersistentSessionManager {
    store: PersistentSessionStore,
    runtime: Arc<dyn PersistentContainerRuntime>,
    checkpoint_dir: PathBuf,
    default_quota: PersistentSessionQuotaV1,
    policy: PersistentSessionPolicyV1,
    kill_switch: Option<Arc<KillSwitchCoordinator>>,
    revocation_source: Option<Arc<dyn PersistentRevocationSource>>,
    max_removal_retries: u32,
    removal_retry_backoff: Duration,
    /// In-memory cache of active session metadata so revocation can still destroy containers
    /// immediately even if SQLite becomes unavailable at revocation time.
    active_cache: Mutex<BTreeMap<Uuid, PersistentSessionRecordV1>>,
    /// In-memory revocation fence so revoked sessions remain blocked even during SQLite outage.
    revoked_fence: Mutex<BTreeSet<Uuid>>,
    /// In-memory scope revocation fence (tenant/mission/subject/egress) so revocations arriving
    /// during SQLite outage (including when 0 active sessions exist) remain enforced fail-closed.
    revoked_records: Mutex<Vec<KillSwitchRecord>>,
    /// Queued durable revocation closure debt to drain once SQLite recovers.
    audit_debt: Mutex<Vec<RevocationAuditDebtV1>>,
    /// Queued durable scope revocation records that failed SQLite persistence during outage.
    scope_revocation_debt: Mutex<Vec<KillSwitchRecord>>,
}

impl PersistentSessionManager {
    /// Open with default fail-closed allowlist policy (no external volumes or internal
    /// networks mounted unless configured via [`Self::open_with_config`] or builder methods).
    pub fn open(
        state_dir: &Path,
        runtime: Arc<dyn PersistentContainerRuntime>,
        default_quota: PersistentSessionQuotaV1,
    ) -> Result<Self, PersistentSessionError> {
        Self::open_with_config(
            state_dir,
            runtime,
            PersistentSessionManagerConfig {
                default_quota,
                ..PersistentSessionManagerConfig::default()
            },
        )
    }

    /// Open with full operator configuration (quotas, volume/network allowlists, live
    /// `KillSwitchCoordinator`, and durable `PersistentRevocationSource`).
    pub fn open_with_config(
        state_dir: &Path,
        runtime: Arc<dyn PersistentContainerRuntime>,
        config: PersistentSessionManagerConfig,
    ) -> Result<Self, PersistentSessionError> {
        config.policy.validate()?;
        ensure_private_dir(state_dir)?;
        let checkpoint_dir = state_dir.join("checkpoints");
        ensure_private_dir(&checkpoint_dir)?;
        let store = PersistentSessionStore::open(state_dir)?;
        let existing_active = store.list_all_active()?;
        let mut active_cache = BTreeMap::new();
        for rec in existing_active {
            active_cache.insert(rec.session_id, rec);
        }
        Ok(Self {
            store,
            runtime,
            checkpoint_dir,
            default_quota: config.default_quota,
            policy: config.policy,
            kill_switch: config.kill_switch,
            revocation_source: config.revocation_source,
            max_removal_retries: config.max_removal_retries.max(1),
            removal_retry_backoff: config.removal_retry_backoff,
            active_cache: Mutex::new(active_cache),
            revoked_fence: Mutex::new(BTreeSet::new()),
            revoked_records: Mutex::new(Vec::new()),
            audit_debt: Mutex::new(Vec::new()),
            scope_revocation_debt: Mutex::new(Vec::new()),
        })
    }

    /// Attach an operator volume/network allowlist policy (validated fail-closed).
    pub fn with_policy(
        mut self,
        policy: PersistentSessionPolicyV1,
    ) -> Result<Self, PersistentSessionError> {
        policy.validate()?;
        self.policy = policy;
        Ok(self)
    }

    /// Attach a live [`KillSwitchCoordinator`] consulted fail-closed before every
    /// `create`, `exec`, and `attach`.
    pub fn with_kill_switch(mut self, kill_switch: Arc<KillSwitchCoordinator>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Attach a durable [`PersistentRevocationSource`] consulted fail-closed before every
    /// `create`, `exec`, and `attach`.
    pub fn with_revocation_source(mut self, source: Arc<dyn PersistentRevocationSource>) -> Self {
        self.revocation_source = Some(source);
        self
    }

    pub fn store(&self) -> &PersistentSessionStore {
        &self.store
    }

    pub fn policy(&self) -> &PersistentSessionPolicyV1 {
        &self.policy
    }

    /// Number of queued revocation closure & scope-persistence events waiting for SQLite recovery.
    pub fn pending_audit_debt_len(&self) -> usize {
        let session_debt = self.audit_debt.lock().map(|guard| guard.len()).unwrap_or(0);
        let scope_debt = self
            .scope_revocation_debt
            .lock()
            .map(|guard| guard.len())
            .unwrap_or(0);
        session_debt.saturating_add(scope_debt)
    }

    /// Drain queued revocation closure events and scope revocations into per-tenant SQLite
    /// stores once audit storage recovers (race-free pop + re-append of failed items).
    pub fn drain_audit_catchup(&self) -> Result<usize, PersistentSessionError> {
        let pending_sessions: Vec<RevocationAuditDebtV1> = {
            let mut guard = self
                .audit_debt
                .lock()
                .map_err(|_| PersistentSessionError::Store("audit_debt lock poisoned".into()))?;
            std::mem::take(&mut *guard)
        };
        let pending_scopes: Vec<KillSwitchRecord> = {
            let mut guard = self.scope_revocation_debt.lock().map_err(|_| {
                PersistentSessionError::Store("scope_revocation_debt lock poisoned".into())
            })?;
            std::mem::take(&mut *guard)
        };
        if pending_sessions.is_empty() && pending_scopes.is_empty() {
            return Ok(0);
        }

        let mut drained = 0usize;

        let mut remaining_scopes = Vec::new();
        for ks_rec in pending_scopes {
            if self.store.record_durable_revocation(&ks_rec).is_ok() {
                drained = drained.saturating_add(1);
            } else {
                remaining_scopes.push(ks_rec);
            }
        }
        if !remaining_scopes.is_empty()
            && let Ok(mut guard) = self.scope_revocation_debt.lock()
        {
            guard.extend(remaining_scopes);
        }

        let mut remaining_sessions = Vec::new();
        for item in pending_sessions {
            let mut failed = false;
            if let Some(ks_rec) = &item.kill_switch_record
                && self.store.record_durable_revocation(ks_rec).is_err()
            {
                failed = true;
            }
            if !failed {
                let catchup_reason = format!("audit_catchup:{}", item.reason);
                if self
                    .store
                    .mark_terminated(
                        &item.tenant_id,
                        item.session_id,
                        PersistentSessionStateV1::Revoked,
                        &catchup_reason,
                        &item.actor_id,
                        item.revoked_at_ms,
                    )
                    .is_err()
                {
                    failed = true;
                }
            }
            if failed {
                remaining_sessions.push(item);
            } else {
                drained = drained.saturating_add(1);
            }
        }
        if !remaining_sessions.is_empty()
            && let Ok(mut guard) = self.audit_debt.lock()
        {
            guard.extend(remaining_sessions);
        }
        Ok(drained)
    }

    /// Create and start a new hardened persistent container session bound exclusively
    /// to `(req.tenant_id, req.owner_principal_id)`.
    pub fn create_session(
        &self,
        req: PersistentSessionCreateRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        req.validate()?;
        self.enforce_policy_allowlists(&req)?;
        self.check_revocations_fail_closed(
            &req.tenant_id,
            &req.owner_principal_id,
            req.mission_id,
            None,
            None,
        )?;

        if let PersistentEgressModeV1::ControlledInternal { network_name, .. } = &req.egress {
            // Verify dynamically with the container engine that the network is ACTUALLY Internal == true.
            self.runtime.verify_internal_network(network_name)?;
        }

        let session_id = Uuid::new_v4();
        let tenant_tag = short_sha256_hex(req.tenant_id.as_bytes());
        let short_sid = &session_id.simple().to_string()[..16];
        let container_name = format!("aig-ps-{tenant_tag}-{short_sid}");
        let workspace_volume = format!("aig-ps-{tenant_tag}-{short_sid}-work");

        let record = PersistentSessionRecordV1 {
            schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
            session_id,
            tenant_id: req.tenant_id.clone(),
            owner_principal_id: req.owner_principal_id.clone(),
            mission_id: req.mission_id,
            image_ref: req.image_ref.clone(),
            container_name: container_name.clone(),
            workspace_volume: workspace_volume.clone(),
            state: PersistentSessionStateV1::Running,
            hardening: req.hardening.clone(),
            egress: req.egress.clone(),
            created_at_ms: now_ms,
            last_activity_at_ms: now_ms,
            expires_at_ms: now_ms
                .saturating_add((req.absolute_ttl_secs as i64).saturating_mul(1_000)),
            idle_timeout_secs: req.idle_timeout_secs,
            exec_count: 0,
            checkpoint_count: 0,
            termination_reason: None,
            terminated_at_ms: None,
        };

        // 1. Audit-BEFORE-effect: atomically reserve quota and persist `create_requested`
        //    in the tenant's isolated SQLite store BEFORE creating volume or container.
        self.store.reserve_and_insert(&record, self.default_quota)?;

        // 2. Create dedicated workspace volume & start hardened persistent container.
        let labels = BTreeMap::from([
            (
                "ai-guard.managed".to_owned(),
                "persistent-session".to_owned(),
            ),
            ("ai-guard.session_id".to_owned(), session_id.to_string()),
            ("ai-guard.tenant_hash".to_owned(), tenant_tag),
        ]);
        if let Err(err) = self.runtime.create_volume(&workspace_volume, &labels) {
            if let Err(audit_err) = self.store.mark_terminated(
                &req.tenant_id,
                session_id,
                PersistentSessionStateV1::Stopped,
                "volume_create_failed",
                &req.owner_principal_id,
                now_ms,
            ) {
                let safe_err = crate::redaction::Redactor::new(vec![]).text(&audit_err.to_string());
                crate::observability::gateway_warn_with(
                    &format!(
                        "persistent_session: failed to record volume_create_failed for container={container_name}: {safe_err}"
                    ),
                    Some(&req.tenant_id),
                    None,
                );
            }
            return Err(err);
        }
        if let Err(err) =
            self.runtime
                .start_container(&container_name, &workspace_volume, &req, &labels)
        {
            let _ = self.runtime.force_remove_container(&container_name);
            let _ = self.runtime.remove_volume(&workspace_volume);
            if let Err(audit_err) = self.store.mark_terminated(
                &req.tenant_id,
                session_id,
                PersistentSessionStateV1::Stopped,
                "container_start_failed",
                &req.owner_principal_id,
                now_ms,
            ) {
                let safe_err = crate::redaction::Redactor::new(vec![]).text(&audit_err.to_string());
                crate::observability::gateway_warn_with(
                    &format!(
                        "persistent_session: failed to record container_start_failed for container={container_name}: {safe_err}"
                    ),
                    Some(&req.tenant_id),
                    None,
                );
            }
            return Err(err);
        }

        // 3. CDX-GUARD-012: Re-verify revocations & durable state AFTER `start_container`
        //    returns so a concurrent kill-switch/revocation cannot leave a newly-started
        //    orphan container running!
        let fenced_now = self
            .revoked_fence
            .lock()
            .is_ok_and(|fence| fence.contains(&session_id));
        let revoked_in_flight = fenced_now
            || self
                .check_revocations_fail_closed(
                    &req.tenant_id,
                    &req.owner_principal_id,
                    req.mission_id,
                    Some(session_id),
                    Some(&container_name),
                )
                .is_err()
            || self
                .store
                .get_session_for_tenant(&req.tenant_id, session_id)
                .map(|opt| opt.is_none_or(|r| r.state != PersistentSessionStateV1::Running))
                .unwrap_or(true);
        if revoked_in_flight {
            let _ = self.remove_container_verified(&container_name);
            let _ = self.runtime.remove_volume(&workspace_volume);
            let _ = self.store.mark_terminated(
                &req.tenant_id,
                session_id,
                PersistentSessionStateV1::Revoked,
                "revoked_during_container_start",
                &req.owner_principal_id,
                now_ms,
            );
            return Err(PersistentSessionError::SessionRevoked(session_id));
        }

        // 4. Record durable `started` event; if audit write fails, destroy the newly started
        //    container fail-closed so no unaudited container survives.
        if let Err(audit_err) = self.store.append_audit(
            Some(session_id),
            &req.tenant_id,
            &req.owner_principal_id,
            "started",
            &format!("container={container_name} volume={workspace_volume}"),
            now_ms,
        ) {
            let _ = self.runtime.force_remove_container(&container_name);
            let _ = self.runtime.remove_volume(&workspace_volume);
            return Err(audit_err);
        }

        if let Ok(mut cache) = self.active_cache.lock() {
            let still_fenced = self
                .revoked_fence
                .lock()
                .is_ok_and(|fence| fence.contains(&session_id));
            if still_fenced {
                drop(cache);
                let _ = self.remove_container_verified(&container_name);
                let _ = self.runtime.remove_volume(&workspace_volume);
                return Err(PersistentSessionError::SessionRevoked(session_id));
            }
            cache.insert(session_id, record.clone());
        }
        Ok(record)
    }

    /// Execute a structured command (`argv`, never a host shell) inside an active
    /// persistent container, enforcing tenant & owner isolation, revocations, TTL/idle,
    /// and audit-before-effect.
    #[allow(clippy::too_many_arguments)]
    pub fn exec_in_session(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        argv: &[String],
        workdir: &str,
        timeout_secs: u64,
        now_ms: i64,
    ) -> Result<PersistentSessionExecResultV1, PersistentSessionError> {
        if argv.is_empty() || argv[0].trim().is_empty() {
            return Err(PersistentSessionError::InvalidConfig(
                "exec argv must be non-empty".into(),
            ));
        }
        if !workdir.starts_with('/') || workdir.contains("..") {
            return Err(PersistentSessionError::InvalidConfig(
                "exec workdir must be a clean absolute path inside container".into(),
            ));
        }
        let rec = self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "exec",
            now_ms,
        )?;
        self.ensure_not_expired_or_revoked(&rec, caller_principal_id, now_ms)?;
        if rec.state != PersistentSessionStateV1::Running {
            return Err(PersistentSessionError::InvalidState {
                from: rec.state.as_str(),
                operation: "exec",
            });
        }

        // Audit-BEFORE-effect: durably record `exec_requested` BEFORE touching the container.
        let exec_seq = self.store.record_exec_requested(
            &rec.tenant_id,
            session_id,
            caller_principal_id,
            &argv[0],
            workdir,
            now_ms,
        )?;

        let started = std::time::Instant::now();
        let output = self.runtime.exec_in_container(
            &rec.container_name,
            rec.hardening.user_uid,
            rec.hardening.user_gid,
            argv,
            workdir,
            timeout_secs.clamp(1, 600),
        )?;
        let duration_ms = started.elapsed().as_millis() as u64;

        self.store.record_exec_completed(
            &rec.tenant_id,
            session_id,
            caller_principal_id,
            exec_seq,
            &argv[0],
            output.exit_code,
            duration_ms,
            now_ms,
        )?;
        Ok(PersistentSessionExecResultV1 {
            session_id,
            exec_seq,
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            stdout_truncated: output.stdout_truncated,
            stderr_truncated: output.stderr_truncated,
            duration_ms,
        })
    }

    /// Snapshot `/workspace` of a persistent session into a per-tenant private `0600` `.tar.gz`
    /// archive (streaming bounded <= 64 MiB + timeout) and record its SHA-256 digest in SQLite.
    pub fn checkpoint_session(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionCheckpointV1, PersistentSessionError> {
        let rec = self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "checkpoint",
            now_ms,
        )?;
        self.ensure_not_expired_or_revoked(&rec, caller_principal_id, now_ms)?;
        if !rec.state.is_active() {
            return Err(PersistentSessionError::InvalidState {
                from: rec.state.as_str(),
                operation: "checkpoint",
            });
        }

        let checkpoint_id = Uuid::new_v4();

        // Audit-BEFORE-effect: persist durable `checkpoint_requested` BEFORE reading `/workspace`.
        self.store.record_checkpoint_requested(
            &rec.tenant_id,
            session_id,
            caller_principal_id,
            checkpoint_id,
            now_ms,
        )?;

        let tenant_ckpt_dir = self.checkpoint_dir.join(format!(
            "tenant-{}",
            short_sha256_hex(rec.tenant_id.as_bytes())
        ));
        ensure_private_dir(&tenant_ckpt_dir)?;
        let archive_path = tenant_ckpt_dir.join(format!("ckpt-{checkpoint_id}.tar.gz"));

        let (sha256, size_bytes) = self.runtime.snapshot_workspace(
            &rec.container_name,
            rec.hardening.user_uid,
            rec.hardening.user_gid,
            &archive_path,
        )?;

        let mut ckpt = PersistentSessionCheckpointV1 {
            checkpoint_id,
            session_id,
            tenant_id: rec.tenant_id,
            generation: 0, // Assigned atomically when SQLite registers the archive.
            archive_path: archive_path.to_string_lossy().into_owned(),
            sha256,
            size_bytes,
            created_at_ms: now_ms,
        };
        ckpt.generation = match self
            .store
            .record_checkpoint_completed(&ckpt, caller_principal_id)
        {
            Ok(generation) => generation,
            Err(err) => {
                let _ = std::fs::remove_file(&archive_path);
                return Err(err);
            }
        };
        Ok(ckpt)
    }

    /// Detach the current operator while keeping the persistent container and workspace alive.
    pub fn detach_session(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let rec = self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "detach",
            now_ms,
        )?;
        self.ensure_not_expired_or_revoked(&rec, caller_principal_id, now_ms)?;
        if rec.state != PersistentSessionStateV1::Running {
            return Err(PersistentSessionError::InvalidState {
                from: rec.state.as_str(),
                operation: "detach",
            });
        }
        self.store.transition_active_state(
            &rec.tenant_id,
            session_id,
            PersistentSessionStateV1::Detached,
            caller_principal_id,
            "detached",
            now_ms,
        )?;
        let updated = self
            .store
            .get_session_for_tenant(&rec.tenant_id, session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        if let Ok(mut cache) = self.active_cache.lock() {
            cache.insert(session_id, updated.clone());
        }
        Ok(updated)
    }

    /// Re-attach to a `Detached` (or `Running`) persistent session after verifying
    /// tenant ownership, owner principal, fail-closed revocations, non-expiration, and live container.
    pub fn attach_session(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let rec = self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "attach",
            now_ms,
        )?;
        self.ensure_not_expired_or_revoked(&rec, caller_principal_id, now_ms)?;
        if !rec.state.is_active() {
            return Err(PersistentSessionError::InvalidState {
                from: rec.state.as_str(),
                operation: "attach",
            });
        }
        if !self.runtime.is_container_running(&rec.container_name)? {
            self.store.mark_terminated(
                &rec.tenant_id,
                session_id,
                PersistentSessionStateV1::Stopped,
                "container_exited_unexpectedly",
                caller_principal_id,
                now_ms,
            )?;
            if let Ok(mut cache) = self.active_cache.lock() {
                cache.remove(&session_id);
            }
            return Err(PersistentSessionError::Runtime(format!(
                "container `{}` is no longer running",
                rec.container_name
            )));
        }
        self.store.transition_active_state(
            &rec.tenant_id,
            session_id,
            PersistentSessionStateV1::Running,
            caller_principal_id,
            "attached",
            now_ms,
        )?;
        let updated = self
            .store
            .get_session_for_tenant(&rec.tenant_id, session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        if let Ok(mut cache) = self.active_cache.lock() {
            cache.insert(session_id, updated.clone());
        }
        Ok(updated)
    }

    /// Inspect a session's status (enforcing tenant & owner isolation; uniform `NotFound` cross-tenant).
    pub fn get_session_status(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "status",
            now_ms,
        )
    }

    /// List all sessions strictly scoped to `caller_tenant_id`.
    pub fn list_tenant_sessions(
        &self,
        caller_tenant_id: &str,
    ) -> Result<Vec<PersistentSessionRecordV1>, PersistentSessionError> {
        validate_identifier("tenant_id", caller_tenant_id, 128)?;
        self.store.list_sessions_for_tenant(caller_tenant_id)
    }

    /// Keyset-paginated consistent snapshot read of `active` and `history` persistent sessions
    /// strictly scoped to `caller_tenant_id` (`FIAB-046`).
    pub fn list_tenant_sessions_page(
        &self,
        caller_tenant_id: &str,
        req: &PersistentSessionPageRequestV2,
    ) -> Result<PersistentSessionPagesSnapshotV2, PersistentSessionError> {
        validate_identifier("tenant_id", caller_tenant_id, 128)?;
        req.validate()?;
        self.store
            .list_sessions_page_for_tenant(caller_tenant_id, req)
    }

    /// Gracefully stop and remove a persistent container (audit-before-effect + verified removal).
    pub fn stop_session(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let rec = self.authorize_owner_access(
            session_id,
            caller_tenant_id,
            caller_principal_id,
            "stop",
            now_ms,
        )?;

        // Audit-BEFORE-effect: record `stop_requested` durably BEFORE touching container/volume.
        self.store.append_audit(
            Some(session_id),
            &rec.tenant_id,
            caller_principal_id,
            "stop_requested",
            &format!("remove_volume={remove_workspace_volume}"),
            now_ms,
        )?;

        self.remove_container_verified(&rec.container_name)?;
        if remove_workspace_volume {
            self.runtime.remove_volume(&rec.workspace_volume)?;
        }
        if rec.state.is_active() {
            self.store.mark_terminated(
                &rec.tenant_id,
                session_id,
                PersistentSessionStateV1::Stopped,
                "operator_stopped",
                caller_principal_id,
                now_ms,
            )?;
        }
        if let Ok(mut cache) = self.active_cache.lock() {
            cache.remove(&session_id);
        }
        self.store
            .get_session_for_tenant(&rec.tenant_id, session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))
    }

    /// Instant kill-switch revocation of a single session (convenience wrapper returning the
    /// updated record; see [`Self::revoke_session_with_audit_status`] for explicit audit status).
    pub fn revoke_session(
        &self,
        session_id: Uuid,
        expected_tenant_id: Option<&str>,
        actor_id: &str,
        reason: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        self.revoke_session_with_audit_status(
            session_id,
            expected_tenant_id,
            actor_id,
            reason,
            remove_workspace_volume,
            now_ms,
        )
        .map(|outcome| outcome.record)
    }

    /// Instant kill-switch revocation of a single session honoring BOTH security invariants:
    /// 1. **Revocation under audit outage**: even if SQLite audit is unavailable, the session is
    ///    immediately fenced in memory, the container is destroyed and verified absent, catch-up
    ///    audit debt is queued, and [`AuditWriteStatusV1::Unavailable`] is returned.
    /// 2. **Verified destruction**: `docker rm -f` exit status AND `docker inspect` non-existence
    ///    MUST succeed before marking `Revoked` in SQLite (returns `Err` on failure so watchers retry).
    /// 3. **Uniform `NotFound` cross-tenant**: when `expected_tenant_id` is `Some(tid)`, only
    ///    `tid`'s isolated store is consulted — zero cross-tenant oracle or victim pollution.
    pub fn revoke_session_with_audit_status(
        &self,
        session_id: Uuid,
        expected_tenant_id: Option<&str>,
        actor_id: &str,
        reason: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
    ) -> Result<PersistentSessionRevocationOutcomeV1, PersistentSessionError> {
        self.revoke_session_inner(
            session_id,
            expected_tenant_id,
            None,
            actor_id,
            reason,
            remove_workspace_volume,
            now_ms,
            None,
        )
    }

    /// Owner-scoped revocation honoring revocation-under-audit-outage: verifies BOTH
    /// `expected_tenant_id` (uniform `NotFound` cross-tenant) AND `expected_owner_principal_id`
    /// (`CrossOwnerAccessDenied` within the same tenant) against SQLite OR `active_cache`
    /// so non-admin owners can still immediately destroy their own container even when
    /// SQLite audit is unavailable.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_owned_session_with_audit_status(
        &self,
        session_id: Uuid,
        expected_tenant_id: &str,
        expected_owner_principal_id: &str,
        actor_id: &str,
        reason: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
    ) -> Result<PersistentSessionRevocationOutcomeV1, PersistentSessionError> {
        self.revoke_session_inner(
            session_id,
            Some(expected_tenant_id),
            Some(expected_owner_principal_id),
            actor_id,
            reason,
            remove_workspace_volume,
            now_ms,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn revoke_session_inner(
        &self,
        session_id: Uuid,
        expected_tenant_id: Option<&str>,
        expected_owner_principal_id: Option<&str>,
        actor_id: &str,
        reason: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
        ks_record: Option<&KillSwitchRecord>,
    ) -> Result<PersistentSessionRevocationOutcomeV1, PersistentSessionError> {
        let mut audit_unavailable = false;

        // 1. Locate session strictly within expected_tenant_id (uniform NotFound cross-tenant),
        //    falling back to in-memory active_cache if SQLite is currently unavailable!
        let rec = match expected_tenant_id {
            Some(tid) => {
                validate_identifier("tenant_id", tid, 128)?;
                match self.store.get_session_for_tenant(tid, session_id) {
                    Ok(Some(r)) => r,
                    Ok(None) => return Err(PersistentSessionError::NotFound(session_id)),
                    Err(_) => {
                        audit_unavailable = true;
                        let cached = self
                            .active_cache
                            .lock()
                            .ok()
                            .and_then(|c| c.get(&session_id).cloned())
                            .filter(|r| r.tenant_id == tid);
                        cached.ok_or(PersistentSessionError::NotFound(session_id))?
                    }
                }
            }
            None => match self.store.find_session_across_tenants(session_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    let cached = self
                        .active_cache
                        .lock()
                        .ok()
                        .and_then(|c| c.get(&session_id).cloned());
                    cached.ok_or(PersistentSessionError::NotFound(session_id))?
                }
                Err(_) => {
                    audit_unavailable = true;
                    let cached = self
                        .active_cache
                        .lock()
                        .ok()
                        .and_then(|c| c.get(&session_id).cloned());
                    cached.ok_or(PersistentSessionError::NotFound(session_id))?
                }
            },
        };

        if let Some(expected_owner) = expected_owner_principal_id {
            validate_identifier("owner_principal_id", expected_owner, 192)?;
            if rec.owner_principal_id != expected_owner {
                // Best-effort audit of cross-owner attempt in the tenant's own store;
                // never mask CrossOwnerAccessDenied with a store error.
                let _ = self.store.append_audit(
                    Some(session_id),
                    &rec.tenant_id,
                    actor_id,
                    "access_denied",
                    "cross_owner:revoke",
                    now_ms,
                );
                return Err(PersistentSessionError::CrossOwnerAccessDenied { session_id });
            }
        }

        // 2. Fence session immediately in memory BEFORE container kill so no concurrent
        //    exec/attach can slip in even during audit outage or container removal retries.
        if let Ok(mut fence) = self.revoked_fence.lock() {
            fence.insert(session_id);
        }

        // 3. Best-effort pre-kill `revoke_requested` audit (NEVER blocks container destruction!).
        if !audit_unavailable
            && self
                .store
                .append_audit(
                    Some(session_id),
                    &rec.tenant_id,
                    actor_id,
                    "revoke_requested",
                    reason,
                    now_ms,
                )
                .is_err()
        {
            audit_unavailable = true;
        }

        // 4. Immediately destroy container and verify absence via `docker inspect` BEFORE
        //    marking `Revoked` in SQLite! If container still exists after retries, return Err.
        self.remove_container_verified(&rec.container_name)?;

        if remove_workspace_volume {
            self.runtime.remove_volume(&rec.workspace_volume)?;
        }

        if let Ok(mut cache) = self.active_cache.lock() {
            cache.remove(&session_id);
        }

        // 5. Persist durable `Revoked` state & revocation scope. If audit is unavailable,
        //    queue durable catch-up debt and return `audit: unavailable` (never failing revocation).
        let mut final_rec = rec.clone();
        final_rec.state = PersistentSessionStateV1::Revoked;
        final_rec.termination_reason = Some(reason.chars().take(256).collect());
        final_rec.terminated_at_ms = Some(now_ms);

        let persist_res = (|| -> Result<PersistentSessionRecordV1, PersistentSessionError> {
            if let Some(ks) = ks_record {
                self.store.record_durable_revocation(ks)?;
            }
            self.store.mark_terminated(
                &rec.tenant_id,
                session_id,
                PersistentSessionStateV1::Revoked,
                reason,
                actor_id,
                now_ms,
            )?;
            self.store
                .get_session_for_tenant(&rec.tenant_id, session_id)?
                .ok_or(PersistentSessionError::NotFound(session_id))
        })();

        match persist_res {
            Ok(stored_rec) => {
                let _ = self.drain_audit_catchup();
                Ok(PersistentSessionRevocationOutcomeV1 {
                    record: stored_rec,
                    audit: if audit_unavailable {
                        AuditWriteStatusV1::Unavailable
                    } else {
                        AuditWriteStatusV1::Durable
                    },
                })
            }
            Err(_) => {
                if let Ok(mut debt) = self.audit_debt.lock() {
                    debt.push(RevocationAuditDebtV1 {
                        session_id,
                        tenant_id: rec.tenant_id.clone(),
                        actor_id: actor_id.to_owned(),
                        reason: reason.to_owned(),
                        revoked_at_ms: now_ms,
                        kill_switch_record: ks_record.cloned(),
                    });
                }
                Ok(PersistentSessionRevocationOutcomeV1 {
                    record: final_rec,
                    audit: AuditWriteStatusV1::Unavailable,
                })
            }
        }
    }

    /// React synchronously to a live [`KillSwitchRecord`] from GuardPort `/v1/revocations`
    /// or AIFM cancel, immediately destroying every matching active persistent container
    /// (verifying `docker rm -f` + `docker inspect` absence).
    pub fn handle_kill_switch_record(
        &self,
        record: &KillSwitchRecord,
        remove_workspace_volume: bool,
    ) -> Result<Vec<Uuid>, PersistentSessionError> {
        let now_ms = record.revoked_at_ms.max(1);
        let tenant_id = record.scope.tenant_id();

        // Always fence the revocation scope in memory first so even if SQLite is unavailable
        // and 0 active sessions exist right now, future `create`/`exec`/`attach` calls fail closed!
        if let Ok(mut fenced) = self.revoked_records.lock()
            && !fenced
                .iter()
                .any(|existing| existing.revocation_id == record.revocation_id)
        {
            fenced.push(record.clone());
        }

        // Persist revocation scope durably; on SQLite outage, queue durable catch-up debt
        // (never silently dropping a scope revocation when candidates is empty).
        if let Err(err) = self.store.record_durable_revocation(record) {
            crate::observability::gateway_warn_with(
                &format!(
                    "persistent_session: durable revocation persist failed for `{}` (queued for catch-up): {err}",
                    record.revocation_id
                ),
                Some(tenant_id),
                record.scope.data_workspace_id(),
            );
            if let Ok(mut debt) = self.scope_revocation_debt.lock()
                && !debt
                    .iter()
                    .any(|existing| existing.revocation_id == record.revocation_id)
            {
                debt.push(record.clone());
            }
        }

        // Collect active sessions from store (falling back to in-memory cache on audit outage!).
        let active_for_tenant = match self.store.list_active_for_tenant(tenant_id) {
            Ok(list) => list,
            Err(_) => self
                .active_cache
                .lock()
                .map(|cache| {
                    cache
                        .values()
                        .filter(|s| s.tenant_id == tenant_id && s.state.is_active())
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
        };

        let candidates: Vec<PersistentSessionRecordV1> = active_for_tenant
            .into_iter()
            .filter(|s| kill_switch_record_matches_session(record, s))
            .collect();

        let mut revoked_ids = Vec::with_capacity(candidates.len());
        let mut first_err: Option<PersistentSessionError> = None;
        let reason = format!("kill_switch:{}:{}", record.revocation_id, record.reason);
        for session in candidates {
            match self.revoke_session_inner(
                session.session_id,
                Some(&session.tenant_id),
                None,
                &record.actor_id,
                &reason,
                remove_workspace_volume,
                now_ms,
                Some(record),
            ) {
                Ok(_) => revoked_ids.push(session.session_id),
                Err(err) => {
                    crate::observability::gateway_warn_with(
                        &format!(
                            "persistent_session: kill-switch failed to destroy session {}: {err}",
                            session.session_id
                        ),
                        Some(&session.tenant_id),
                        record.scope.data_workspace_id(),
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(revoked_ids)
    }

    /// Reconcile all active persistent sessions against a durable [`PersistentRevocationSource`]
    /// (used on startup for cold-restart safety, on broadcast `Lagged`, and on periodic ticks).
    pub fn reconcile_against_revocation_source(
        &self,
        revocation_source: &dyn PersistentRevocationSource,
        remove_workspace_volume: bool,
    ) -> Result<Vec<Uuid>, PersistentSessionError> {
        let _ = self.drain_audit_catchup();
        let mut records = revocation_source.list_active_revocations()?;
        if let Ok(local_records) = self.store.list_all_durable_revocations() {
            records.extend(local_records);
        }
        let mut killed = Vec::new();
        let mut first_err: Option<PersistentSessionError> = None;
        for record in &records {
            match self.handle_kill_switch_record(record, remove_workspace_volume) {
                Ok(ids) => killed.extend(ids),
                Err(err) => {
                    crate::observability::gateway_warn_with(
                        &format!(
                            "persistent_session: reconciliation failed for revocation `{}`: {err}",
                            record.revocation_id
                        ),
                        Some(record.scope.tenant_id()),
                        record.scope.data_workspace_id(),
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(killed)
    }

    /// Spawn a resilient background Tokio task wired to [`KillSwitchCoordinator::subscribe`]
    /// AND a durable [`PersistentRevocationSource`]:
    /// 1. Subscribes FIRST, then immediately reconciles all active sessions against durable
    ///    revocations on startup (cold-restart safety, zero gap).
    /// 2. Never swallows errors with `let _ =`: logs & retries failures with bounded backoff
    ///    and re-attempts on periodic reconciliation ticks.
    /// 3. On `RecvError::Lagged(_)`, immediately performs full reconciliation against the
    ///    durable revocation source so no revocation is ever dropped.
    /// 4. Periodically drains any queued `audit: unavailable` catch-up debt.
    pub fn spawn_reconciling_kill_switch_watcher(
        self: &Arc<Self>,
        kill_switch: &Arc<KillSwitchCoordinator>,
        revocation_source: Arc<dyn PersistentRevocationSource>,
        config: KillSwitchWatcherConfig,
    ) -> tokio::task::JoinHandle<()> {
        let manager = Arc::clone(self);
        // Subscribe BEFORE startup reconciliation so no revocation occurring during startup is missed.
        let mut rx = kill_switch.subscribe();
        tokio::spawn(async move {
            let mut pending_retries: Vec<KillSwitchRecord> = Vec::new();

            // 1. Immediate cold-restart startup reconciliation.
            {
                let mgr = Arc::clone(&manager);
                let src = Arc::clone(&revocation_source);
                let remove_vol = config.remove_workspace_volume;
                match tokio::task::spawn_blocking(move || {
                    mgr.reconcile_against_revocation_source(src.as_ref(), remove_vol)
                })
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        crate::observability::gateway_warn(&format!(
                            "persistent_session: startup kill-switch reconciliation error (will retry): {err}"
                        ));
                    }
                    Err(join_err) => {
                        crate::observability::gateway_error(&format!(
                            "persistent_session: startup reconciliation task panicked: {join_err}"
                        ));
                    }
                }
            }

            let mut ticker =
                tokio::time::interval(config.reconcile_interval.max(Duration::from_millis(50)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume the immediate first tick since startup reconciliation just ran.
            ticker.tick().await;

            loop {
                tokio::select! {
                    recv_res = rx.recv() => {
                        match recv_res {
                            Ok((record, _)) => {
                                let mgr = Arc::clone(&manager);
                                let rec_clone = record.clone();
                                let remove_vol = config.remove_workspace_volume;
                                let max_retries = config.max_removal_retries.max(1);
                                let backoff = config.retry_backoff;
                                let outcome = tokio::task::spawn_blocking(move || {
                                    let mut last_err = None;
                                    for attempt in 0..max_retries {
                                        match mgr.handle_kill_switch_record(&rec_clone, remove_vol) {
                                            Ok(ids) => return Ok(ids),
                                            Err(err) => {
                                                last_err = Some(err);
                                                if attempt + 1 < max_retries {
                                                    std::thread::sleep(backoff);
                                                }
                                            }
                                        }
                                    }
                                    Err(last_err.unwrap_or_else(|| {
                                        PersistentSessionError::Runtime("unknown kill-switch failure".into())
                                    }))
                                })
                                .await;
                                match outcome {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(err)) => {
                                        crate::observability::gateway_warn_with(
                                            &format!(
                                                "persistent_session: kill-switch `{}` failed after retries (queued for reconcile): {err}",
                                                record.revocation_id
                                            ),
                                            Some(record.scope.tenant_id()),
                                            record.scope.data_workspace_id(),
                                        );
                                        pending_retries.push(record);
                                    }
                                    Err(join_err) => {
                                        crate::observability::gateway_error_with(
                                            &format!(
                                                "persistent_session: kill-switch handler task panicked: {join_err}"
                                            ),
                                            Some(record.scope.tenant_id()),
                                            record.scope.data_workspace_id(),
                                        );
                                        pending_retries.push(record);
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                crate::observability::gateway_warn(&format!(
                                    "persistent_session: kill-switch broadcast lagged by {skipped} events; forcing immediate durable reconciliation"
                                ));
                                let mgr = Arc::clone(&manager);
                                let src = Arc::clone(&revocation_source);
                                let remove_vol = config.remove_workspace_volume;
                                match tokio::task::spawn_blocking(move || {
                                    mgr.reconcile_against_revocation_source(src.as_ref(), remove_vol)
                                })
                                .await
                                {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(err)) => {
                                        crate::observability::gateway_warn(&format!(
                                            "persistent_session: lag-triggered reconciliation error (will retry): {err}"
                                        ));
                                    }
                                    Err(join_err) => {
                                        crate::observability::gateway_error(&format!(
                                            "persistent_session: lag-triggered reconciliation task panicked: {join_err}"
                                        ));
                                    }
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                let mgr = Arc::clone(&manager);
                                let src = Arc::clone(&revocation_source);
                                let remove_vol = config.remove_workspace_volume;
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = mgr.reconcile_against_revocation_source(src.as_ref(), remove_vol);
                                    let _ = mgr.drain_audit_catchup();
                                })
                                .await;
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        let retries = std::mem::take(&mut pending_retries);
                        let mgr = Arc::clone(&manager);
                        let src = Arc::clone(&revocation_source);
                        let remove_vol = config.remove_workspace_volume;
                        let still_failed = tokio::task::spawn_blocking(move || {
                            let mut failed = Vec::new();
                            for rec in retries {
                                if let Err(err) = mgr.handle_kill_switch_record(&rec, remove_vol) {
                                    crate::observability::gateway_warn_with(
                                        &format!(
                                            "persistent_session: retry failed for `{}`: {err}",
                                            rec.revocation_id
                                        ),
                                        Some(rec.scope.tenant_id()),
                                        rec.scope.data_workspace_id(),
                                    );
                                    failed.push(rec);
                                }
                            }
                            if let Err(err) = mgr.reconcile_against_revocation_source(src.as_ref(), remove_vol) {
                                crate::observability::gateway_warn(&format!(
                                    "persistent_session: periodic kill-switch reconciliation error: {err}"
                                ));
                            }
                            if let Err(err) = mgr.drain_audit_catchup() {
                                crate::observability::gateway_warn(&format!(
                                    "persistent_session: audit catch-up drain error: {err}"
                                ));
                            }
                            failed
                        })
                        .await
                        .unwrap_or_default();
                        pending_retries.extend(still_failed);
                    }
                }
            }
        })
    }

    /// Reap all active sessions whose absolute TTL or idle timeout has elapsed,
    /// auditing before effect and verifying container destruction before marking `Expired`.
    pub fn reap_expired(
        &self,
        now_ms: i64,
        remove_workspace_volume: bool,
    ) -> Result<ReapSummaryV1, PersistentSessionError> {
        let active = self.store.list_all_active()?;
        let mut summary = ReapSummaryV1::default();
        for rec in active {
            let idle_deadline = rec
                .last_activity_at_ms
                .saturating_add((rec.idle_timeout_secs as i64).saturating_mul(1_000));
            let reason = if now_ms >= rec.expires_at_ms {
                Some("absolute_ttl_expired")
            } else if now_ms >= idle_deadline {
                Some("idle_timeout_expired")
            } else {
                None
            };
            if let Some(reason) = reason {
                // Audit-BEFORE-effect: record `expire_requested` BEFORE container teardown.
                self.store.append_audit(
                    Some(rec.session_id),
                    &rec.tenant_id,
                    "system:reaper",
                    "expire_requested",
                    reason,
                    now_ms,
                )?;
                self.remove_container_verified(&rec.container_name)?;
                if remove_workspace_volume {
                    self.runtime.remove_volume(&rec.workspace_volume)?;
                }
                let committed = self.store.record_termination(
                    &rec.tenant_id,
                    rec.session_id,
                    PersistentSessionStateV1::Expired,
                    reason,
                    "system:reaper",
                    now_ms,
                )?;
                if let Ok(mut cache) = self.active_cache.lock() {
                    cache.remove(&rec.session_id);
                }
                if committed {
                    summary.expired_sessions.push(rec.session_id);
                }
            }
        }
        Ok(summary)
    }

    fn enforce_policy_allowlists(
        &self,
        req: &PersistentSessionCreateRequestV1,
    ) -> Result<(), PersistentSessionError> {
        if let Some(creds_vol) = &req.guard_creds_volume
            && !self.policy.allowed_guard_creds_volumes.contains(creds_vol)
        {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "guard_creds_volume `{creds_vol}` is not in operator allowlist"
            )));
        }
        if let PersistentEgressModeV1::ControlledInternal {
            network_name,
            public_ca_volume,
            egress_proxy_url,
        } = &req.egress
        {
            if !self.policy.allowed_internal_networks.contains(network_name) {
                return Err(PersistentSessionError::InvalidConfig(format!(
                    "controlled internal network `{network_name}` is not in operator allowlist"
                )));
            }
            if let Some(ca_vol) = public_ca_volume
                && !self.policy.allowed_public_ca_volumes.contains(ca_vol)
            {
                return Err(PersistentSessionError::InvalidConfig(format!(
                    "public_ca_volume `{ca_vol}` is not in operator allowlist"
                )));
            }
            if let Some(proxy_url) = egress_proxy_url
                && !self.policy.allowed_egress_proxy_urls.contains(proxy_url)
            {
                return Err(PersistentSessionError::InvalidConfig(format!(
                    "egress_proxy_url `{proxy_url}` is not in operator allowlist"
                )));
            }
        }
        Ok(())
    }

    fn remove_container_verified(
        &self,
        container_name: &str,
    ) -> Result<(), PersistentSessionError> {
        let mut last_err = None;
        for attempt in 0..self.max_removal_retries {
            match self.runtime.force_remove_container(container_name) {
                Ok(()) => match self.runtime.container_exists(container_name) {
                    Ok(false) => return Ok(()),
                    Ok(true) => {
                        last_err = Some(PersistentSessionError::Runtime(format!(
                            "container `{container_name}` still exists after force_remove_container"
                        )));
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                },
                Err(err) => {
                    last_err = Some(err);
                }
            }
            if attempt + 1 < self.max_removal_retries {
                std::thread::sleep(self.removal_retry_backoff);
            }
        }
        Err(last_err.unwrap_or_else(|| {
            PersistentSessionError::Runtime(format!(
                "failed to verify container removal for `{container_name}`"
            ))
        }))
    }

    fn check_revocations_fail_closed(
        &self,
        tenant_id: &str,
        owner_principal_id: &str,
        mission_id: Option<Uuid>,
        session_id: Option<Uuid>,
        container_name: Option<&str>,
    ) -> Result<(), PersistentSessionError> {
        let err_id = session_id.unwrap_or_else(Uuid::nil);

        // 1. In-memory outage fences (session-level AND scope-level; fail-closed if lock poisoned).
        if let Some(sid) = session_id {
            let fence = self
                .revoked_fence
                .lock()
                .map_err(|_| PersistentSessionError::SessionRevoked(err_id))?;
            if fence.contains(&sid) {
                return Err(PersistentSessionError::SessionRevoked(sid));
            }
        }
        {
            let fenced_records = self
                .revoked_records
                .lock()
                .map_err(|_| PersistentSessionError::SessionRevoked(err_id))?;
            if fenced_records.iter().any(|rec| {
                kill_switch_record_matches_target(
                    rec,
                    tenant_id,
                    owner_principal_id,
                    mission_id,
                    session_id,
                    container_name,
                )
            }) {
                return Err(PersistentSessionError::SessionRevoked(err_id));
            }
        }

        // 2. Live KillSwitchCoordinator (if attached).
        if let Some(ks) = &self.kill_switch {
            if ks.is_tenant_revoked(tenant_id).is_some() {
                return Err(PersistentSessionError::SessionRevoked(err_id));
            }
            if let Some(mid) = mission_id
                && ks.is_mission_revoked(tenant_id, mid).is_some()
            {
                return Err(PersistentSessionError::SessionRevoked(err_id));
            }
            let mut subject_keys = vec![
                owner_principal_id.to_owned(),
                format!("principal:{owner_principal_id}"),
            ];
            if let Some(mid) = mission_id {
                subject_keys.push(mid.to_string());
                subject_keys.push(format!("mission:{mid}"));
            }
            if let Some(sid) = session_id {
                subject_keys.push(sid.to_string());
                subject_keys.push(format!("session:{sid}"));
            }
            if let Some(cname) = container_name {
                subject_keys.push(cname.to_owned());
            }
            if ks.is_subject_revoked(tenant_id, &subject_keys).is_some() {
                return Err(PersistentSessionError::SessionRevoked(err_id));
            }
            if let (Some(sid), Some(cname)) = (session_id, container_name)
                && ks.is_egress_revoked(tenant_id, &sid.to_string(), cname, None)
            {
                return Err(PersistentSessionError::SessionRevoked(sid));
            }
        }

        // 3. Per-tenant durable revocation ledger inside SQLite (fail-closed on store error!).
        let local_revs = self.store.list_durable_revocations_for_tenant(tenant_id)?;
        if local_revs.iter().any(|rec| {
            kill_switch_record_matches_target(
                rec,
                tenant_id,
                owner_principal_id,
                mission_id,
                session_id,
                container_name,
            )
        }) {
            return Err(PersistentSessionError::SessionRevoked(err_id));
        }

        // 4. External durable revocation source (if attached; fail-closed on source error!).
        if let Some(source) = &self.revocation_source
            && source
                .check_revocation(
                    tenant_id,
                    owner_principal_id,
                    mission_id,
                    session_id,
                    container_name,
                )?
                .is_some()
        {
            return Err(PersistentSessionError::SessionRevoked(err_id));
        }

        Ok(())
    }

    /// Strict per-tenant lookup + owner authorization:
    /// - Queries ONLY `caller_tenant_id`'s isolated SQLite database.
    /// - Cross-tenant UUID lookups always return uniform [`PersistentSessionError::NotFound`]
    ///   with zero victim audit chain pollution.
    /// - Cross-owner access within the SAME tenant is refused and audited in that tenant's DB.
    fn authorize_owner_access(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        operation: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        validate_identifier("tenant_id", caller_tenant_id, 128)?;
        validate_identifier("owner_principal_id", caller_principal_id, 192)?;
        let rec = self
            .store
            .get_session_for_tenant(caller_tenant_id, session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        if rec.owner_principal_id != caller_principal_id {
            self.store.append_audit(
                Some(session_id),
                &rec.tenant_id,
                caller_principal_id,
                "access_denied",
                &format!("cross_owner:{operation}"),
                now_ms,
            )?;
            return Err(PersistentSessionError::CrossOwnerAccessDenied { session_id });
        }
        Ok(rec)
    }

    fn ensure_not_expired_or_revoked(
        &self,
        rec: &PersistentSessionRecordV1,
        actor_id: &str,
        now_ms: i64,
    ) -> Result<(), PersistentSessionError> {
        if rec.state == PersistentSessionStateV1::Revoked {
            return Err(PersistentSessionError::SessionRevoked(rec.session_id));
        }
        // Fail-closed live + durable revocation check before every exec/attach/checkpoint/detach.
        self.check_revocations_fail_closed(
            &rec.tenant_id,
            &rec.owner_principal_id,
            rec.mission_id,
            Some(rec.session_id),
            Some(&rec.container_name),
        )?;
        if rec.state == PersistentSessionStateV1::Expired {
            return Err(PersistentSessionError::SessionExpired(rec.session_id));
        }
        let idle_deadline = rec
            .last_activity_at_ms
            .saturating_add((rec.idle_timeout_secs as i64).saturating_mul(1_000));
        if rec.state.is_active() && (now_ms >= rec.expires_at_ms || now_ms >= idle_deadline) {
            let reason = if now_ms >= rec.expires_at_ms {
                "absolute_ttl_expired"
            } else {
                "idle_timeout_expired"
            };
            self.store.append_audit(
                Some(rec.session_id),
                &rec.tenant_id,
                actor_id,
                "expire_requested",
                reason,
                now_ms,
            )?;
            self.remove_container_verified(&rec.container_name)?;
            self.store.mark_terminated(
                &rec.tenant_id,
                rec.session_id,
                PersistentSessionStateV1::Expired,
                reason,
                actor_id,
                now_ms,
            )?;
            if let Ok(mut cache) = self.active_cache.lock() {
                cache.remove(&rec.session_id);
            }
            return Err(PersistentSessionError::SessionExpired(rec.session_id));
        }
        Ok(())
    }
}

/// Deterministic match of a [`KillSwitchRecord`] against an existing persistent session.
pub fn kill_switch_record_matches_session(
    record: &KillSwitchRecord,
    session: &PersistentSessionRecordV1,
) -> bool {
    kill_switch_record_matches_target(
        record,
        &session.tenant_id,
        &session.owner_principal_id,
        session.mission_id,
        Some(session.session_id),
        Some(&session.container_name),
    )
}

/// Deterministic match of a [`KillSwitchRecord`] against a target `(tenant, owner, mission, session, container)`.
pub fn kill_switch_record_matches_target(
    record: &KillSwitchRecord,
    tenant_id: &str,
    owner_principal_id: &str,
    mission_id: Option<Uuid>,
    session_id: Option<Uuid>,
    container_name: Option<&str>,
) -> bool {
    match &record.scope {
        KillSwitchScope::Tenant {
            tenant_id: rev_tenant,
        } => rev_tenant == tenant_id,
        KillSwitchScope::Mission {
            tenant_id: rev_tenant,
            mission_id: rev_mission,
        } => rev_tenant == tenant_id && mission_id == Some(*rev_mission),
        KillSwitchScope::DataWorkspace { .. } => false,
        KillSwitchScope::WorkerEgress {
            tenant_id: rev_tenant,
            session_id: rev_sid,
            worker_id: rev_wid,
        } => {
            if rev_tenant != tenant_id {
                return false;
            }
            session_id.is_some_and(|s| s.to_string() == *rev_sid)
                || container_name.is_some_and(|c| c == rev_wid)
        }
        KillSwitchScope::Subject {
            tenant_id: rev_tenant,
            subject_kind,
            subject_key,
        } => {
            if rev_tenant != tenant_id {
                return false;
            }
            match subject_kind.as_str() {
                "principal" => {
                    owner_principal_id == subject_key
                        || format!("principal:{owner_principal_id}") == *subject_key
                }
                "mission" => mission_id.is_some_and(|mid| {
                    mid.to_string() == *subject_key || format!("mission:{mid}") == *subject_key
                }),
                "tenant" => {
                    tenant_id == subject_key || format!("tenant:{tenant_id}") == *subject_key
                }
                "control_plane" => true,
                _ => {
                    session_id.is_some_and(|s| {
                        s.to_string() == *subject_key || format!("session:{s}") == *subject_key
                    }) || container_name.is_some_and(|c| c == subject_key)
                }
            }
        }
        KillSwitchScope::ProjectSubject { .. } => false,
    }
}

/// Validate that a volume name is syntactically clean AND never references a persistent
/// workspace (`aig-ps-*`) or control/secret/audit/database volume.
pub fn validate_mountable_volume_name(
    field: &str,
    vol: &str,
) -> Result<(), PersistentSessionError> {
    let v = vol.trim();
    if v.is_empty()
        || v != vol
        || v.len() > 128
        || v.starts_with('-')
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(PersistentSessionError::InvalidConfig(format!(
            "invalid {field} `{vol}`"
        )));
    }
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("aig-ps-") {
        return Err(PersistentSessionError::InvalidConfig(format!(
            "{field} `{vol}` cannot mount a persistent session workspace volume (`aig-ps-*`)"
        )));
    }
    for forbidden in FORBIDDEN_VOLUME_FRAGMENTS {
        if lower.contains(forbidden) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "{field} `{vol}` is forbidden (matches sensitive volume pattern `{forbidden}`)"
            )));
        }
    }
    Ok(())
}

/// Validate controlled internal network name syntax & static blocklist.
pub fn validate_controlled_network_name(network_name: &str) -> Result<(), PersistentSessionError> {
    let net = network_name.trim();
    let lower = net.to_ascii_lowercase();
    if net.is_empty()
        || net != network_name
        || net.len() > 128
        || net.starts_with('-')
        || lower.starts_with("container:")
        || matches!(
            lower.as_str(),
            "host"
                | "bridge"
                | "default"
                | "container"
                | "slirp4netns"
                | "pasta"
                | "ovtp-identity"
                | "jev_egress"
        )
        || !net
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(PersistentSessionError::InvalidConfig(format!(
            "forbidden or invalid controlled network name `{network_name}`"
        )));
    }
    Ok(())
}

/// Strict Zero-Secret & injection-resistant environment filter:
/// 1. Validates syntax and bounds (`<= 64` entries, `<= 4096` bytes/value, no NUL).
/// 2. Enforces `verify_worker_zero_llm_secrets`.
/// 3. Blocks dynamic-loader (`LD_*`, `DYLD_*`), runtime injection (`PYTHONPATH`, `NODE_OPTIONS`,
///    `BASH_ENV`, `ENV`, etc.), and secret/credential keys (`DATABASE_URL`, `PGPASSWORD`,
///    `REDIS_PASSWORD`, `KUBECONFIG`, `SSH_AUTH_SOCK`, `GITLAB_TOKEN`, `NPM_TOKEN`, `JWT`,
///    `AUTHORIZATION`, `COOKIE`, etc.).
/// 4. Scans ALL values for secret-shaped patterns (`sk-`, `eyJ`, `ghp_`, `gho_`, `AIza`, `AKIA`,
///    `-----BEGIN `, embedded URL credentials, `Bearer `, `Basic `).
/// 5. Enforces a strict key allowlist (`ALLOWED_EXACT_ENV_KEYS` / `ALLOWED_ENV_KEY_PREFIXES`).
pub fn validate_zero_secret_env(
    env: &BTreeMap<String, String>,
) -> Result<(), PersistentSessionError> {
    if env.len() > 64 {
        return Err(PersistentSessionError::InvalidConfig(
            "too many environment variables (max 64)".into(),
        ));
    }
    let keys: Vec<&str> = env.keys().map(String::as_str).collect();
    if let Err(err) = verify_worker_zero_llm_secrets(&keys) {
        return Err(PersistentSessionError::ForbiddenSecretEnv(format!(
            "{err:?}"
        )));
    }
    for (key, value) in env {
        let trimmed = key.trim();
        if trimmed.is_empty()
            || trimmed != key
            || trimmed.len() > 128
            || trimmed.as_bytes()[0].is_ascii_digit()
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "invalid environment variable key `{key}`"
            )));
        }
        if value.len() > 4_096 || value.bytes().any(|b| b == 0) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "invalid environment variable value for `{key}`"
            )));
        }
        let upper = trimmed.to_ascii_uppercase();
        if FORBIDDEN_EXACT_ENV_KEYS.contains(&upper.as_str())
            || FORBIDDEN_ENV_PREFIXES
                .iter()
                .any(|prefix| upper.starts_with(prefix))
            || EXTRA_FORBIDDEN_ENV_FRAGMENTS
                .iter()
                .any(|fragment| upper.contains(fragment))
        {
            return Err(PersistentSessionError::ForbiddenSecretEnv(key.clone()));
        }
        if value_looks_like_secret(value) {
            return Err(PersistentSessionError::ForbiddenSecretEnv(key.clone()));
        }
        // Strict allowlist enforcement (defense-in-depth): reject any unapproved key.
        let allowlisted = ALLOWED_EXACT_ENV_KEYS.contains(&upper.as_str())
            || ALLOWED_ENV_KEY_PREFIXES
                .iter()
                .any(|prefix| upper.starts_with(prefix));
        if !allowlisted {
            return Err(PersistentSessionError::ForbiddenSecretEnv(key.clone()));
        }
    }
    Ok(())
}

fn value_looks_like_secret(value: &str) -> bool {
    if FORBIDDEN_VALUE_PATTERNS
        .iter()
        .any(|pattern| value.contains(pattern))
    {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.contains("authorization:")
    {
        return true;
    }
    // Reject embedded URL credentials (`scheme://user:pass@host`).
    if let Some(after_scheme) = value.split_once("://").map(|(_, rest)| rest) {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return true;
        }
    }
    false
}

pub(crate) fn validate_identifier(
    field: &str,
    raw: &str,
    max_len: usize,
) -> Result<(), PersistentSessionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed != raw
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@' | b'/')
        })
    {
        return Err(PersistentSessionError::InvalidConfig(format!(
            "invalid {field}"
        )));
    }
    Ok(())
}

pub(crate) fn short_sha256_hex(input: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    const TENANT_TAG_DOMAIN: &[u8] = b"ai-guard.persistent-session.tenant-tag.v1";
    let mut mac =
        HmacSha256::new_from_slice(TENANT_TAG_DOMAIN).expect("domain key is valid for HMAC-SHA256");
    mac.update(input);
    let tag = mac.finalize().into_bytes();
    hex::encode(&tag[..6])
}

/// Validate an explicit Egress HTTP/HTTPS proxy URL (clean URL without embedded credentials).
pub fn validate_egress_proxy_url(proxy: &str) -> Result<(), PersistentSessionError> {
    let p = proxy.trim();
    if p != proxy
        || !(p.starts_with("http://") || p.starts_with("https://"))
        || p.len() > 256
        || p.contains('@')
        || p.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PersistentSessionError::InvalidConfig(
            "invalid egress_proxy_url (must be clean http/https URL without credentials)".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), PersistentSessionError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // SAFETY: libc::geteuid() has no preconditions and is always safe to call.
    let euid = unsafe { libc::geteuid() };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(PersistentSessionError::Store(format!(
                "private directory `{}` must be a regular directory (not a symlink)",
                path.display()
            )));
        }
        if meta.uid() != euid {
            return Err(PersistentSessionError::Store(format!(
                "private directory `{}` is owned by uid {}, refusing access as uid {euid}",
                path.display(),
                meta.uid()
            )));
        }
    }
    std::fs::create_dir_all(path)
        .map_err(|e| PersistentSessionError::Store(format!("create_dir_all: {e}")))?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| PersistentSessionError::Store(format!("stat private dir: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(PersistentSessionError::Store(format!(
            "private directory `{}` must not be a symlink",
            path.display()
        )));
    }
    if meta.uid() != euid {
        return Err(PersistentSessionError::Store(format!(
            "private directory `{}` is owned by uid {}, refusing access as uid {euid}",
            path.display(),
            meta.uid()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| PersistentSessionError::Store(format!("chmod 0700: {e}")))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), PersistentSessionError> {
    std::fs::create_dir_all(path)
        .map_err(|e| PersistentSessionError::Store(format!("create_dir_all: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeContainerRuntime {
        running: Mutex<BTreeMap<String, Vec<String>>>,
        volumes: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
        removed_containers: Mutex<Vec<String>>,
        exec_uids: Mutex<Vec<(u32, u32)>>,
        snapshot_uids: Mutex<Vec<(u32, u32)>>,
        internal_networks: Mutex<BTreeSet<String>>,
        fail_remove: Mutex<bool>,
    }

    impl PersistentContainerRuntime for FakeContainerRuntime {
        fn create_volume(
            &self,
            volume_name: &str,
            _labels: &BTreeMap<String, String>,
        ) -> Result<(), PersistentSessionError> {
            self.volumes
                .lock()
                .unwrap()
                .entry(volume_name.to_owned())
                .or_default();
            Ok(())
        }

        fn verify_internal_network(
            &self,
            network_name: &str,
        ) -> Result<(), PersistentSessionError> {
            if self
                .internal_networks
                .lock()
                .unwrap()
                .contains(network_name)
            {
                Ok(())
            } else {
                Err(PersistentSessionError::InvalidConfig(format!(
                    "network `{network_name}` is not internal"
                )))
            }
        }

        fn start_container(
            &self,
            container_name: &str,
            volume_name: &str,
            _req: &PersistentSessionCreateRequestV1,
            _labels: &BTreeMap<String, String>,
        ) -> Result<(), PersistentSessionError> {
            self.running
                .lock()
                .unwrap()
                .insert(container_name.to_owned(), vec![volume_name.to_owned()]);
            Ok(())
        }

        fn exec_in_container(
            &self,
            container_name: &str,
            user_uid: u32,
            user_gid: u32,
            argv: &[String],
            _workdir: &str,
            _timeout_secs: u64,
        ) -> Result<runtime::RawExecOutput, PersistentSessionError> {
            self.exec_uids.lock().unwrap().push((user_uid, user_gid));
            let guard = self.running.lock().unwrap();
            if !guard.contains_key(container_name) {
                return Err(PersistentSessionError::Runtime(
                    "container not running".into(),
                ));
            }
            Ok(runtime::RawExecOutput {
                exit_code: 0,
                stdout: format!("exec:{}", argv.join(" ")),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }

        fn snapshot_workspace(
            &self,
            container_name: &str,
            user_uid: u32,
            user_gid: u32,
            output_path: &Path,
        ) -> Result<(String, u64), PersistentSessionError> {
            self.snapshot_uids
                .lock()
                .unwrap()
                .push((user_uid, user_gid));
            let bytes = format!("tar-snapshot:{container_name}").into_bytes();
            std::fs::write(output_path, &bytes)
                .map_err(|e| PersistentSessionError::Runtime(e.to_string()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok((format!("sha256:{digest}"), bytes.len() as u64))
        }

        fn is_container_running(
            &self,
            container_name: &str,
        ) -> Result<bool, PersistentSessionError> {
            Ok(self.running.lock().unwrap().contains_key(container_name))
        }

        fn container_exists(&self, container_name: &str) -> Result<bool, PersistentSessionError> {
            Ok(self.running.lock().unwrap().contains_key(container_name))
        }

        fn force_remove_container(
            &self,
            container_name: &str,
        ) -> Result<(), PersistentSessionError> {
            if *self.fail_remove.lock().unwrap() {
                return Err(PersistentSessionError::Runtime(
                    "simulated removal failure".into(),
                ));
            }
            self.running.lock().unwrap().remove(container_name);
            self.removed_containers
                .lock()
                .unwrap()
                .push(container_name.to_owned());
            Ok(())
        }

        fn remove_volume(&self, volume_name: &str) -> Result<(), PersistentSessionError> {
            self.volumes.lock().unwrap().remove(volume_name);
            Ok(())
        }
    }

    fn base_req(
        tenant: &str,
        owner: &str,
        mission_id: Option<Uuid>,
    ) -> PersistentSessionCreateRequestV1 {
        PersistentSessionCreateRequestV1 {
            tenant_id: tenant.to_owned(),
            owner_principal_id: owner.to_owned(),
            mission_id,
            image_ref: "agentsandbox-worker:local".to_owned(),
            hardening: PersistentContainerHardeningV1::default(),
            egress: PersistentEgressModeV1::None,
            absolute_ttl_secs: 600,
            idle_timeout_secs: 120,
            env: BTreeMap::new(),
            guard_creds_volume: None,
        }
    }

    #[test]
    fn lifecycle_per_tenant_isolation_quota_checkpoint_reopen_and_kill_switch() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::new(FakeContainerRuntime::default());
        let quota = PersistentSessionQuotaV1 {
            max_active_sessions: 1,
            max_total_memory_mb: 1024,
            max_total_cpus_millicores: 2000,
        };
        let mgr = PersistentSessionManager::open(dir.path(), Arc::clone(&rt) as _, quota).unwrap();
        let mission_id = Uuid::new_v4();
        let now = 1_700_000_000_000i64;

        // 1. Zero-secret env & root hardening refused fail-closed.
        let mut bad_secret = base_req("tenant-a", "user:alice", Some(mission_id));
        bad_secret
            .env
            .insert("OPENAI_API_KEY".into(), "sk-forbidden".into());
        assert!(matches!(
            mgr.create_session(bad_secret, now),
            Err(PersistentSessionError::ForbiddenSecretEnv(_))
        ));
        let mut bad_root = base_req("tenant-a", "user:alice", Some(mission_id));
        bad_root.hardening.user_uid = 0;
        assert!(matches!(
            mgr.create_session(bad_root, now),
            Err(PersistentSessionError::InvalidConfig(_))
        ));

        // 2. Create session for tenant-a / user:alice with custom non-root uid/gid 2001:2002.
        let mut req_a = base_req("tenant-a", "user:alice", Some(mission_id));
        req_a.hardening.user_uid = 2001;
        req_a.hardening.user_gid = 2002;
        let rec = mgr.create_session(req_a, now).unwrap();
        assert_eq!(rec.state, PersistentSessionStateV1::Running);

        // 3. Tenant quota (max 1 active) blocks second session for tenant-a, allows tenant-b!
        assert!(matches!(
            mgr.create_session(base_req("tenant-a", "user:alice", None), now + 100),
            Err(PersistentSessionError::QuotaExceeded(_))
        ));
        let rec_b = mgr
            .create_session(base_req("tenant-b", "user:bob", None), now + 100)
            .unwrap();
        assert_eq!(rec_b.tenant_id, "tenant-b");

        // Verify physical per-tenant DB isolation (separate 0600 files, zero fused DB).
        assert!(!dir.path().join("persistent_sessions.sqlite").exists());
        let db_a = mgr.store().tenant_db_path("tenant-a");
        let db_b = mgr.store().tenant_db_path("tenant-b");
        assert_ne!(db_a, db_b);
        assert!(db_a.is_file());
        assert!(db_b.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&db_a).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&db_b).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // 4. Multi-step exec + checkpoint honor configured 2001:2002 UID/GID.
        let e1 = mgr
            .exec_in_session(
                rec.session_id,
                "tenant-a",
                "user:alice",
                &["echo".into(), "step-1".into()],
                "/workspace",
                30,
                now + 1_000,
            )
            .unwrap();
        assert_eq!(e1.exec_seq, 1);
        assert_eq!(*rt.exec_uids.lock().unwrap(), vec![(2001, 2002)]);

        let ckpt = mgr
            .checkpoint_session(rec.session_id, "tenant-a", "user:alice", now + 2_000)
            .unwrap();
        assert_eq!(ckpt.generation, 1);
        assert!(ckpt.sha256.starts_with("sha256:"));
        assert_eq!(*rt.snapshot_uids.lock().unwrap(), vec![(2001, 2002)]);

        let detached = mgr
            .detach_session(rec.session_id, "tenant-a", "user:alice", now + 3_000)
            .unwrap();
        assert_eq!(detached.state, PersistentSessionStateV1::Detached);

        // Cross-tenant attach returns UNIFORM NotFound and leaves victim tenant-a audit chain untouched!
        let audit_len_before = mgr
            .store()
            .list_audit_events_for_tenant("tenant-a")
            .unwrap()
            .len();
        assert!(matches!(
            mgr.attach_session(rec.session_id, "tenant-b", "user:bob", now + 3_500),
            Err(PersistentSessionError::NotFound(_))
        ));
        let audit_len_after = mgr
            .store()
            .list_audit_events_for_tenant("tenant-a")
            .unwrap()
            .len();
        assert_eq!(
            audit_len_before, audit_len_after,
            "cross-tenant probe must NOT pollute victim audit chain"
        );

        // Cross-owner within same tenant is still refused & audited in tenant-a.
        assert!(matches!(
            mgr.attach_session(rec.session_id, "tenant-a", "user:eve", now + 3_500),
            Err(PersistentSessionError::CrossOwnerAccessDenied { .. })
        ));

        let reattached = mgr
            .attach_session(rec.session_id, "tenant-a", "user:alice", now + 4_000)
            .unwrap();
        assert_eq!(reattached.state, PersistentSessionStateV1::Running);

        // 5. Live kill-switch revocation for mission_id immediately destroys tenant-a container
        //    WITHOUT touching tenant-b!
        let ks_rec = KillSwitchRecord {
            revocation_id: "rev-ps-001".into(),
            scope: KillSwitchScope::Mission {
                tenant_id: "tenant-a".into(),
                mission_id,
            },
            reason: "emergency_stop".into(),
            actor_id: "user:secops".into(),
            revoked_at_ms: now + 5_000,
        };
        let killed = mgr.handle_kill_switch_record(&ks_rec, true).unwrap();
        assert_eq!(killed, vec![rec.session_id]);
        assert!(!rt.is_container_running(&rec.container_name).unwrap());
        assert!(rt.is_container_running(&rec_b.container_name).unwrap());

        // Subsequent exec on revoked session AND new create for revoked mission fail closed!
        assert!(matches!(
            mgr.exec_in_session(
                rec.session_id,
                "tenant-a",
                "user:alice",
                &["id".into()],
                "/workspace",
                10,
                now + 6_000,
            ),
            Err(PersistentSessionError::SessionRevoked(_))
        ));
        assert!(matches!(
            mgr.create_session(
                base_req("tenant-a", "user:alice", Some(mission_id)),
                now + 6_500
            ),
            Err(PersistentSessionError::SessionRevoked(_))
        ));

        // 6. Idle timeout reap destroys tenant-b cleanly after 120s idle.
        let reaped = mgr.reap_expired(now + 200_000, true).unwrap();
        assert_eq!(reaped.expired_sessions, vec![rec_b.session_id]);
        assert!(!rt.is_container_running(&rec_b.container_name).unwrap());

        // 7. Verify chained audit integrity across cold SQLite reopen!
        drop(mgr);
        let reopened = PersistentSessionManager::open(dir.path(), rt, quota).unwrap();
        let chain_len = reopened.store().verify_audit_chain().unwrap();
        assert!(
            chain_len >= 12,
            "expected full audit-before-effect chained trail across both tenants, got {chain_len}"
        );
    }

    #[test]
    fn refuses_legacy_fused_sqlite_file_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("persistent_sessions.sqlite"), b"legacy").unwrap();
        let rt = Arc::new(FakeContainerRuntime::default());
        let err =
            PersistentSessionManager::open(dir.path(), rt, PersistentSessionQuotaV1::default())
                .err()
                .expect("legacy fused store must be rejected");
        assert!(err.to_string().contains("legacy fused"));
    }

    #[test]
    fn container_removal_failure_does_not_mark_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::new(FakeContainerRuntime::default());
        let mgr = PersistentSessionManager::open_with_config(
            dir.path(),
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                max_removal_retries: 2,
                removal_retry_backoff: Duration::from_millis(5),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap();
        let now = 1_700_000_000_000i64;
        let rec = mgr
            .create_session(base_req("tenant-a", "user:alice", None), now)
            .unwrap();

        *rt.fail_remove.lock().unwrap() = true;
        let err = mgr
            .revoke_session(
                rec.session_id,
                Some("tenant-a"),
                "user:secops",
                "test",
                false,
                now + 10,
            )
            .unwrap_err();
        assert!(matches!(err, PersistentSessionError::Runtime(_)));

        // Record in SQLite MUST NOT be marked Revoked while container still exists!
        let stored = mgr
            .store()
            .get_session_for_tenant("tenant-a", rec.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.state, PersistentSessionStateV1::Running);

        // Yet in-memory revocation fence blocks any exec fail-closed immediately!
        assert!(matches!(
            mgr.exec_in_session(
                rec.session_id,
                "tenant-a",
                "user:alice",
                &["id".into()],
                "/workspace",
                5,
                now + 20,
            ),
            Err(PersistentSessionError::SessionRevoked(_))
        ));

        // Once runtime recovers, retry succeeds and transitions to Revoked.
        *rt.fail_remove.lock().unwrap() = false;
        let revoked = mgr
            .revoke_session(
                rec.session_id,
                Some("tenant-a"),
                "user:secops",
                "test",
                false,
                now + 30,
            )
            .unwrap();
        assert_eq!(revoked.state, PersistentSessionStateV1::Revoked);
    }

    #[test]
    fn volume_and_network_allowlist_and_internal_verification() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::new(FakeContainerRuntime::default());
        let mgr = PersistentSessionManager::open(
            dir.path(),
            Arc::clone(&rt) as _,
            PersistentSessionQuotaV1::default(),
        )
        .unwrap();
        let now = 1_700_000_000_000i64;

        // Mounting another tenant's workspace or gateway secret volume is refused!
        for bad_vol in [
            "aig-ps-abcdef-1234-work",
            "ai-guard-live_jev_secret_vol",
            "installation_data",
            "audit_ledger_vol",
        ] {
            let mut req = base_req("tenant-a", "user:alice", None);
            req.guard_creds_volume = Some(bad_vol.into());
            assert!(
                matches!(
                    mgr.create_session(req, now),
                    Err(PersistentSessionError::InvalidConfig(_))
                ),
                "bad volume `{bad_vol}` must be rejected"
            );
        }

        // Even a clean volume name fails if not operator-allowlisted!
        let mut unallowlisted = base_req("tenant-a", "user:alice", None);
        unallowlisted.guard_creds_volume = Some("worker-mtls-creds-a".into());
        assert!(matches!(
            mgr.create_session(unallowlisted, now),
            Err(PersistentSessionError::InvalidConfig(_))
        ));

        // Allowlisted network that fails `docker network inspect Internal == true` fails closed!
        let mut policy = PersistentSessionPolicyV1::default();
        policy
            .allowed_internal_networks
            .insert("egress-internal-net".into());
        policy
            .allowed_guard_creds_volumes
            .insert("worker-mtls-creds-a".into());
        let mgr_allow = mgr.with_policy(policy).unwrap();
        let mut req_net = base_req("tenant-a", "user:alice", None);
        req_net.guard_creds_volume = Some("worker-mtls-creds-a".into());
        req_net.egress = PersistentEgressModeV1::ControlledInternal {
            network_name: "egress-internal-net".into(),
            public_ca_volume: None,
            egress_proxy_url: None,
        };
        assert!(matches!(
            mgr_allow.create_session(req_net.clone(), now),
            Err(PersistentSessionError::InvalidConfig(_))
        ));

        // Once engine reports Internal == true, creation succeeds.
        rt.internal_networks
            .lock()
            .unwrap()
            .insert("egress-internal-net".into());
        let created = mgr_allow.create_session(req_net, now).unwrap();
        assert_eq!(created.state, PersistentSessionStateV1::Running);
    }

    /// CDX-GUARD-012: If a Kill-Switch / revocation fires while `start_container` is in-flight,
    /// `create_session` MUST fail closed with `SessionRevoked` and immediately destroy the
    /// just-started container and its volume so zero orphan survives.
    #[test]
    fn cdx_guard_012_concurrent_launch_and_revocation_leaves_zero_orphan_container() {
        struct BarrierStartRuntime {
            inner: Arc<FakeContainerRuntime>,
            entered: Arc<std::sync::Barrier>,
            release: Arc<std::sync::Barrier>,
        }
        impl PersistentContainerRuntime for BarrierStartRuntime {
            fn create_volume(
                &self,
                v: &str,
                l: &BTreeMap<String, String>,
            ) -> Result<(), PersistentSessionError> {
                self.inner.create_volume(v, l)
            }
            fn verify_internal_network(&self, n: &str) -> Result<(), PersistentSessionError> {
                self.inner.verify_internal_network(n)
            }
            fn start_container(
                &self,
                c: &str,
                v: &str,
                r: &PersistentSessionCreateRequestV1,
                l: &BTreeMap<String, String>,
            ) -> Result<(), PersistentSessionError> {
                self.inner.start_container(c, v, r, l)?;
                self.entered.wait();
                self.release.wait();
                Ok(())
            }
            fn exec_in_container(
                &self,
                c: &str,
                u: u32,
                g: u32,
                a: &[String],
                w: &str,
                t: u64,
            ) -> Result<runtime::RawExecOutput, PersistentSessionError> {
                self.inner.exec_in_container(c, u, g, a, w, t)
            }
            fn snapshot_workspace(
                &self,
                c: &str,
                u: u32,
                g: u32,
                p: &Path,
            ) -> Result<(String, u64), PersistentSessionError> {
                self.inner.snapshot_workspace(c, u, g, p)
            }
            fn is_container_running(&self, c: &str) -> Result<bool, PersistentSessionError> {
                self.inner.is_container_running(c)
            }
            fn container_exists(&self, c: &str) -> Result<bool, PersistentSessionError> {
                self.inner.container_exists(c)
            }
            fn force_remove_container(&self, c: &str) -> Result<(), PersistentSessionError> {
                self.inner.force_remove_container(c)
            }
            fn remove_volume(&self, v: &str) -> Result<(), PersistentSessionError> {
                self.inner.remove_volume(v)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let inner = Arc::new(FakeContainerRuntime::default());
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let ks = Arc::new(crate::guard_v1::kill_switch::KillSwitchCoordinator::new());
        let mgr = Arc::new(
            PersistentSessionManager::open(
                dir.path(),
                Arc::new(BarrierStartRuntime {
                    inner: Arc::clone(&inner),
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
                PersistentSessionQuotaV1::default(),
            )
            .unwrap()
            .with_kill_switch(Arc::clone(&ks)),
        );
        let now = 1_700_000_000_000i64;
        let mgr_launch = Arc::clone(&mgr);
        let handle = std::thread::spawn(move || {
            mgr_launch.create_session(base_req("tenant-race", "user:alice", None), now)
        });

        // Wait until `start_container` has created the container and paused mid-flight.
        entered.wait();
        assert_eq!(inner.running.lock().unwrap().len(), 1);

        // Fire tenant kill-switch while `create_session` is in-flight!
        let _ = ks.activate(crate::guard_v1::kill_switch::KillSwitchRecord {
            revocation_id: "rev-race-012".into(),
            scope: crate::guard_v1::kill_switch::KillSwitchScope::Tenant {
                tenant_id: "tenant-race".into(),
            },
            reason: "concurrent_launch_revoked".into(),
            actor_id: "user:secops".into(),
            revoked_at_ms: now + 1,
        });
        release.wait();

        let outcome = handle.join().unwrap();
        assert!(
            matches!(outcome, Err(PersistentSessionError::SessionRevoked(_))),
            "expected SessionRevoked on concurrent launch/revocation race, got: {outcome:?}"
        );
        assert!(
            inner.running.lock().unwrap().is_empty(),
            "zero orphan container may remain running after revocation race"
        );
        assert!(
            inner.volumes.lock().unwrap().is_empty(),
            "workspace volume must also be cleaned up when aborted mid-launch"
        );
        assert_eq!(inner.removed_containers.lock().unwrap().len(), 1);
    }

    #[test]
    fn opus_113_kill_switch_destroy_failure_is_canonical_ndjson_warn() {
        let capture = crate::observability::LogCaptureGuard::install();
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::new(FakeContainerRuntime::default());
        let mgr = PersistentSessionManager::open_with_config(
            dir.path(),
            Arc::clone(&rt) as _,
            PersistentSessionManagerConfig {
                max_removal_retries: 1,
                removal_retry_backoff: Duration::from_millis(1),
                ..PersistentSessionManagerConfig::default()
            },
        )
        .unwrap();
        let now = 1_700_000_000_000i64;
        let rec = mgr
            .create_session(base_req("tenant-a", "user:alice", None), now)
            .unwrap();
        *rt.fail_remove.lock().unwrap() = true;
        let ks_rec = KillSwitchRecord {
            revocation_id: format!("rev-opus-113-{}", Uuid::new_v4()),
            scope: KillSwitchScope::Tenant {
                tenant_id: "tenant-a".into(),
            },
            reason: "emergency_stop".into(),
            actor_id: "user:secops".into(),
            revoked_at_ms: now + 10,
        };
        assert!(mgr.handle_kill_switch_record(&ks_rec, false).is_err());

        let session_id = rec.session_id.to_string();
        let line = capture
            .snapshot()
            .into_iter()
            .find(|line| line.contains(&session_id))
            .expect(
                "OPUS-113: kill-switch destroy failure must be a canonical NDJSON line, not raw stderr text",
            );
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["level"], "warn");
        assert_eq!(event["service"], crate::observability::SERVICE_GATEWAY);
        assert_eq!(event["tenant_id"], "tenant-a");
        assert!(
            event["message"]
                .as_str()
                .is_some_and(|m| m.contains("kill-switch failed to destroy session"))
        );

        // Also verify structured `tenant_id` + `data_workspace_id` emission on a
        // DataWorkspace-scoped kill-switch whose durable store write fails.
        drop(dir);
        let dws_id = Uuid::new_v4();
        let dws_rev_id = format!("rev-opus-113-dws-{}", Uuid::new_v4());
        let dws_rec = KillSwitchRecord {
            revocation_id: dws_rev_id.clone(),
            scope: KillSwitchScope::DataWorkspace {
                tenant_id: "tenant-dws".into(),
                data_workspace_id: dws_id,
            },
            reason: "workspace_quarantine".into(),
            actor_id: "user:secops".into(),
            revoked_at_ms: now + 20,
        };
        let _ = mgr.handle_kill_switch_record(&dws_rec, false);
        let dws_line = capture
            .snapshot()
            .into_iter()
            .find(|line| line.contains(&dws_rev_id))
            .expect(
                "OPUS-113: data_workspace durable revocation persist failure must be canonical NDJSON",
            );
        let dws_event: serde_json::Value = serde_json::from_str(&dws_line).unwrap();
        assert_eq!(dws_event["level"], "warn");
        assert_eq!(dws_event["service"], crate::observability::SERVICE_GATEWAY);
        assert_eq!(dws_event["tenant_id"], "tenant-dws");
        assert_eq!(dws_event["data_workspace_id"], dws_id.to_string());
        assert!(
            dws_event["message"]
                .as_str()
                .is_some_and(|m| m.contains("durable revocation persist failed"))
        );
    }
}
