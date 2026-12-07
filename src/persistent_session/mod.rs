//! Long-lived persistent container session manager (`ai-guard`).
//!
//! Provides dedicated, single-tenant, single-owner long-lived worker containers
//! backed by a dedicated named workspace volume, durable SQLite state + chained
//! audit trail, per-tenant resource quotas, workspace checkpoints, idle/TTL
//! expiration, and instant live Kill-Switch destruction wired to
//! [`crate::guard_v1::kill_switch::KillSwitchCoordinator`].
//!
//! Security invariants (fail-closed, non-negotiable):
//! - **1 persistent container = 1 tenant + 1 owner principal**: cross-tenant or
//!   cross-owner access is refused and durably audited.
//! - **Zero-Secret**: no LLM API keys, OAuth tokens, CA private keys, or control
//!   secrets may be injected into the persistent container environment.
//! - **Hardened container**: non-root (`uid != 0`), `read_only_root_fs = true`,
//!   `cap_drop = ["ALL"]`, `no_new_privileges = true`, bounded CPU/RAM/PIDs,
//!   no host bind mounts or container engine sockets, network `--network=none`
//!   by default (or explicitly controlled internal egress/GuardPort network).
//! - **Instant kill-switch**: subscribing to `KillSwitchCoordinator` immediately
//!   terminates and removes live containers upon tenant/mission/session revocation.

pub mod cli;
pub mod runtime;
pub mod store;

pub use cli::{PersistentSessionArgs, run_persistent_session_cli};
pub use runtime::{CliContainerRuntime, ContainerEngineKind, PersistentContainerRuntime};
pub use store::PersistentSessionStore;

use crate::egress::browser_profile::verify_worker_zero_llm_secrets;
use crate::guard_v1::kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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

/// Forbidden environment key fragments in addition to `verify_worker_zero_llm_secrets`.
const EXTRA_FORBIDDEN_ENV_FRAGMENTS: &[&str] = &[
    "CLIENT_SECRET",
    "CA_PRIVATE_KEY",
    "PRIVATE_KEY",
    "OIDC_TOKEN",
    "REFRESH_TOKEN",
    "ACCESS_TOKEN",
    "ID_TOKEN",
    "SESSION_SECRET",
    "HMAC_KEY",
    "RUNNER_TOKEN",
    "VIEWER_TOKEN",
    "ADMIN_PASSWORD",
    "POSTGRES_PASSWORD",
    "MYSQL_PASSWORD",
    "DB_PASSWORD",
    "DOCKER_HOST",
    "CONTAINER_HOST",
];

#[derive(Debug)]
pub enum PersistentSessionError {
    InvalidConfig(String),
    ForbiddenSecretEnv(String),
    NotFound(Uuid),
    CrossTenantAccessDenied {
        session_id: Uuid,
    },
    CrossOwnerAccessDenied {
        session_id: Uuid,
    },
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
                    "zero-secret violation: forbidden environment key `{key}`"
                )
            }
            Self::NotFound(id) => write!(f, "persistent session `{id}` not found"),
            Self::CrossTenantAccessDenied { session_id } => {
                write!(f, "cross-tenant access denied for session `{session_id}`")
            }
            Self::CrossOwnerAccessDenied { session_id } => {
                write!(f, "cross-owner access denied for session `{session_id}`")
            }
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

/// Network / egress policy for a persistent container session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PersistentEgressModeV1 {
    /// Completely disconnected (`--network=none`). Default fail-closed posture.
    #[default]
    None,
    /// Attached strictly to an isolated internal Docker/Podman network (e.g.
    /// GuardPort / Egress Control Plane internal bridge) with no direct raw internet.
    ControlledInternal {
        /// Existing isolated Docker/Podman network name (must not be `host` or default `bridge`).
        network_name: String,
        /// Optional read-only Docker volume carrying ONLY public CA certificates (e.g. `ca.crt`).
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
                let net = network_name.trim();
                if net.is_empty()
                    || net.len() > 128
                    || matches!(
                        net.to_ascii_lowercase().as_str(),
                        "host" | "bridge" | "default" | "container" | "slirp4netns" | "pasta"
                    )
                    || !net
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(PersistentSessionError::InvalidConfig(format!(
                        "forbidden or invalid controlled network name `{network_name}`"
                    )));
                }
                if let Some(vol) = public_ca_volume {
                    let v = vol.trim();
                    if v.is_empty()
                        || v.len() > 128
                        || !v.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
                        })
                    {
                        return Err(PersistentSessionError::InvalidConfig(format!(
                            "invalid public_ca_volume `{vol}`"
                        )));
                    }
                }
                if let Some(proxy) = egress_proxy_url {
                    let p = proxy.trim();
                    if !(p.starts_with("http://") || p.starts_with("https://"))
                        || p.len() > 256
                        || p.contains('@')
                        || p.bytes()
                            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                    {
                        return Err(PersistentSessionError::InvalidConfig(
                            "invalid egress_proxy_url (must be clean http/https URL without credentials)"
                                .into(),
                        ));
                    }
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
    /// Non-secret environment variables (strictly screened by Zero-Secret filter).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional read-only container volume carrying short-lived GuardPort mTLS material
    /// (never a CA private key or LLM provider key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_creds_volume: Option<String>,
}

const fn default_ttl_secs() -> u64 {
    3_600
}

const fn default_idle_timeout_secs() -> u64 {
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
            let v = vol.trim();
            if v.is_empty()
                || v.len() > 128
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return Err(PersistentSessionError::InvalidConfig(format!(
                    "invalid guard_creds_volume `{vol}`"
                )));
            }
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

/// Coordinator combining durable SQLite state, container runtime, quotas, and kill-switch.
pub struct PersistentSessionManager {
    store: PersistentSessionStore,
    runtime: Arc<dyn PersistentContainerRuntime>,
    checkpoint_dir: PathBuf,
    default_quota: PersistentSessionQuotaV1,
}

impl PersistentSessionManager {
    pub fn open(
        state_dir: &Path,
        runtime: Arc<dyn PersistentContainerRuntime>,
        default_quota: PersistentSessionQuotaV1,
    ) -> Result<Self, PersistentSessionError> {
        ensure_private_dir(state_dir)?;
        let checkpoint_dir = state_dir.join("checkpoints");
        ensure_private_dir(&checkpoint_dir)?;
        let db_path = state_dir.join("persistent_sessions.sqlite");
        let store = PersistentSessionStore::open(&db_path)?;
        Ok(Self {
            store,
            runtime,
            checkpoint_dir,
            default_quota,
        })
    }

    pub fn store(&self) -> &PersistentSessionStore {
        &self.store
    }

    /// Create and start a new hardened persistent container session bound exclusively
    /// to `(req.tenant_id, req.owner_principal_id)`.
    pub fn create_session(
        &self,
        req: PersistentSessionCreateRequestV1,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        req.validate()?;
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

        // 1. Atomically reserve quota and persist session record BEFORE runtime side effects
        //    (audit-before-effect invariant).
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
            let _ = self.store.mark_terminated(
                session_id,
                PersistentSessionStateV1::Stopped,
                "volume_create_failed",
                &req.owner_principal_id,
                now_ms,
            );
            return Err(err);
        }
        if let Err(err) =
            self.runtime
                .start_container(&container_name, &workspace_volume, &req, &labels)
        {
            let _ = self.runtime.force_remove_container(&container_name);
            let _ = self.runtime.remove_volume(&workspace_volume);
            let _ = self.store.mark_terminated(
                session_id,
                PersistentSessionStateV1::Stopped,
                "container_start_failed",
                &req.owner_principal_id,
                now_ms,
            );
            return Err(err);
        }

        Ok(record)
    }

    /// Execute a structured command (`argv`, never a host shell) inside an active
    /// persistent container, enforcing tenant & owner isolation and TTL/idle checks.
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

        let started = std::time::Instant::now();
        let output = self.runtime.exec_in_container(
            &rec.container_name,
            argv,
            workdir,
            timeout_secs.clamp(1, 600),
        )?;
        let duration_ms = started.elapsed().as_millis() as u64;
        let exec_seq = self.store.record_exec(
            session_id,
            caller_principal_id,
            &argv[0],
            output.exit_code,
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

    /// Snapshot `/workspace` of a persistent session into a private `0600` `.tar.gz`
    /// archive and record its SHA-256 digest in SQLite.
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
        let generation = rec.checkpoint_count.saturating_add(1);
        let archive_path = self
            .checkpoint_dir
            .join(format!("ckpt-{}-{generation}.tar.gz", session_id.simple()));
        let (sha256, size_bytes) = self
            .runtime
            .snapshot_workspace(&rec.container_name, &archive_path)?;

        let ckpt = PersistentSessionCheckpointV1 {
            checkpoint_id,
            session_id,
            tenant_id: rec.tenant_id,
            generation,
            archive_path: archive_path.to_string_lossy().into_owned(),
            sha256,
            size_bytes,
            created_at_ms: now_ms,
        };
        self.store.record_checkpoint(&ckpt, caller_principal_id)?;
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
            session_id,
            PersistentSessionStateV1::Detached,
            caller_principal_id,
            "detached",
            now_ms,
        )?;
        self.store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))
    }

    /// Re-attach to a `Detached` (or `Running`) persistent session after verifying
    /// tenant ownership, owner principal, non-revocation, non-expiration, and live container.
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
                session_id,
                PersistentSessionStateV1::Stopped,
                "container_exited_unexpectedly",
                caller_principal_id,
                now_ms,
            )?;
            return Err(PersistentSessionError::Runtime(format!(
                "container `{}` is no longer running",
                rec.container_name
            )));
        }
        self.store.transition_active_state(
            session_id,
            PersistentSessionStateV1::Running,
            caller_principal_id,
            "attached",
            now_ms,
        )?;
        self.store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))
    }

    /// Inspect a session's status (enforcing tenant & owner isolation).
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

    /// Gracefully stop and remove a persistent container (and optionally remove its workspace volume).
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
        let _ = self.runtime.force_remove_container(&rec.container_name);
        if remove_workspace_volume {
            let _ = self.runtime.remove_volume(&rec.workspace_volume);
        }
        if rec.state.is_active() {
            self.store.mark_terminated(
                session_id,
                PersistentSessionStateV1::Stopped,
                "operator_stopped",
                caller_principal_id,
                now_ms,
            )?;
        }
        self.store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))
    }

    /// Instant kill-switch revocation of a single session: marks `Revoked` in SQLite
    /// and immediately destroys the live container (and optionally workspace volume).
    pub fn revoke_session(
        &self,
        session_id: Uuid,
        expected_tenant_id: Option<&str>,
        actor_id: &str,
        reason: &str,
        remove_workspace_volume: bool,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let rec = self
            .store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        if let Some(tid) = expected_tenant_id
            && rec.tenant_id != tid
        {
            self.store.append_audit(
                Some(session_id),
                tid,
                actor_id,
                "access_denied",
                "cross_tenant_revoke_refused",
                now_ms,
            )?;
            return Err(PersistentSessionError::CrossTenantAccessDenied { session_id });
        }
        // Mark revoked durably FIRST (so even concurrent execs see revoked immediately),
        // then forcibly destroy container & optional workspace.
        self.store.mark_terminated(
            session_id,
            PersistentSessionStateV1::Revoked,
            reason,
            actor_id,
            now_ms,
        )?;
        let _ = self.runtime.force_remove_container(&rec.container_name);
        if remove_workspace_volume {
            let _ = self.runtime.remove_volume(&rec.workspace_volume);
        }
        self.store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))
    }

    /// React synchronously to a live [`KillSwitchRecord`] from GuardPort `/v1/revocations`
    /// or AIFM cancel, immediately destroying every matching active persistent container.
    pub fn handle_kill_switch_record(
        &self,
        record: &KillSwitchRecord,
        remove_workspace_volume: bool,
    ) -> Result<Vec<Uuid>, PersistentSessionError> {
        let now_ms = record.revoked_at_ms.max(1);
        let candidates: Vec<PersistentSessionRecordV1> = match &record.scope {
            KillSwitchScope::Tenant { tenant_id } => {
                self.store.list_active_for_tenant(tenant_id)?
            }
            KillSwitchScope::Mission {
                tenant_id,
                mission_id,
            } => self
                .store
                .list_active_for_tenant(tenant_id)?
                .into_iter()
                .filter(|s| s.mission_id == Some(*mission_id))
                .collect(),
            KillSwitchScope::WorkerEgress {
                tenant_id,
                session_id,
                worker_id,
            } => self
                .store
                .list_active_for_tenant(tenant_id)?
                .into_iter()
                .filter(|s| {
                    s.session_id.to_string() == *session_id || s.container_name == *worker_id
                })
                .collect(),
            KillSwitchScope::Subject {
                tenant_id,
                subject_kind,
                subject_key,
                ..
            } => self
                .store
                .list_active_for_tenant(tenant_id)?
                .into_iter()
                .filter(|s| match subject_kind.as_str() {
                    "principal" => {
                        s.owner_principal_id == *subject_key
                            || format!("principal:{}", s.owner_principal_id) == *subject_key
                    }
                    "mission" => s.mission_id.is_some_and(|mid| {
                        mid.to_string() == *subject_key || format!("mission:{mid}") == *subject_key
                    }),
                    "control_plane" => true,
                    _ => {
                        s.session_id.to_string() == *subject_key || s.container_name == *subject_key
                    }
                })
                .collect(),
            KillSwitchScope::ProjectSubject { .. } => Vec::new(),
        };

        let mut revoked_ids = Vec::with_capacity(candidates.len());
        let reason = format!("kill_switch:{}:{}", record.revocation_id, record.reason);
        for session in candidates {
            self.revoke_session(
                session.session_id,
                Some(&session.tenant_id),
                &record.actor_id,
                &reason,
                remove_workspace_volume,
                now_ms,
            )?;
            revoked_ids.push(session.session_id);
        }
        Ok(revoked_ids)
    }

    /// Spawn a background Tokio task subscribing to [`KillSwitchCoordinator::subscribe`]
    /// so every live GuardPort `/v1/revocations` immediately kills matching persistent containers.
    pub fn spawn_kill_switch_watcher(
        self: &Arc<Self>,
        kill_switch: &Arc<KillSwitchCoordinator>,
        remove_workspace_volume: bool,
    ) -> tokio::task::JoinHandle<()> {
        let manager = Arc::clone(self);
        let mut rx = kill_switch.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok((record, _)) => {
                        let mgr = Arc::clone(&manager);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = mgr.handle_kill_switch_record(&record, remove_workspace_volume);
                        })
                        .await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    /// Reap all active sessions whose absolute TTL or idle timeout has elapsed,
    /// forcibly destroying their containers and releasing tenant quota.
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
                self.store.mark_terminated(
                    rec.session_id,
                    PersistentSessionStateV1::Expired,
                    reason,
                    "system:reaper",
                    now_ms,
                )?;
                let _ = self.runtime.force_remove_container(&rec.container_name);
                if remove_workspace_volume {
                    let _ = self.runtime.remove_volume(&rec.workspace_volume);
                }
                summary.expired_sessions.push(rec.session_id);
            }
        }
        Ok(summary)
    }

    fn authorize_owner_access(
        &self,
        session_id: Uuid,
        caller_tenant_id: &str,
        caller_principal_id: &str,
        operation: &str,
        now_ms: i64,
    ) -> Result<PersistentSessionRecordV1, PersistentSessionError> {
        let rec = self
            .store
            .get_session(session_id)?
            .ok_or(PersistentSessionError::NotFound(session_id))?;
        if rec.tenant_id != caller_tenant_id {
            self.store.append_audit(
                Some(session_id),
                &rec.tenant_id,
                caller_principal_id,
                "access_denied",
                &format!("cross_tenant:{operation}"),
                now_ms,
            )?;
            return Err(PersistentSessionError::CrossTenantAccessDenied { session_id });
        }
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
            self.store.mark_terminated(
                rec.session_id,
                PersistentSessionStateV1::Expired,
                reason,
                actor_id,
                now_ms,
            )?;
            let _ = self.runtime.force_remove_container(&rec.container_name);
            return Err(PersistentSessionError::SessionExpired(rec.session_id));
        }
        Ok(())
    }
}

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
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "invalid environment variable key `{key}`"
            )));
        }
        let upper = trimmed.to_ascii_uppercase();
        for forbidden in EXTRA_FORBIDDEN_ENV_FRAGMENTS {
            if upper.contains(forbidden) {
                return Err(PersistentSessionError::ForbiddenSecretEnv(key.clone()));
            }
        }
        if value.contains("-----BEGIN") && value.contains("PRIVATE KEY") {
            return Err(PersistentSessionError::ForbiddenSecretEnv(key.clone()));
        }
        if value.len() > 4_096 || value.bytes().any(|b| b == 0) {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "invalid environment variable value for `{key}`"
            )));
        }
    }
    Ok(())
}

fn validate_identifier(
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
    let digest = Sha256::digest(input);
    hex::encode(&digest[..6])
}

#[cfg(unix)]
pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), PersistentSessionError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)
        .map_err(|e| PersistentSessionError::Store(format!("create_dir_all: {e}")))?;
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
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeContainerRuntime {
        running: Mutex<BTreeMap<String, Vec<String>>>,
        volumes: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
        removed_containers: Mutex<Vec<String>>,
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
            argv: &[String],
            _workdir: &str,
            _timeout_secs: u64,
        ) -> Result<runtime::RawExecOutput, PersistentSessionError> {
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
            output_path: &Path,
        ) -> Result<(String, u64), PersistentSessionError> {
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

        fn force_remove_container(
            &self,
            container_name: &str,
        ) -> Result<(), PersistentSessionError> {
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
    fn lifecycle_isolation_quota_checkpoint_reopen_and_kill_switch() {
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

        // 2. Create session for tenant-a / user:alice.
        let rec = mgr
            .create_session(base_req("tenant-a", "user:alice", Some(mission_id)), now)
            .unwrap();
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

        // 4. Multi-step exec + checkpoint + detach + re-attach.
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
        let ckpt = mgr
            .checkpoint_session(rec.session_id, "tenant-a", "user:alice", now + 2_000)
            .unwrap();
        assert_eq!(ckpt.generation, 1);
        assert!(ckpt.sha256.starts_with("sha256:"));

        let detached = mgr
            .detach_session(rec.session_id, "tenant-a", "user:alice", now + 3_000)
            .unwrap();
        assert_eq!(detached.state, PersistentSessionStateV1::Detached);

        // Cross-tenant & cross-owner attach/exec strictly refused!
        assert!(matches!(
            mgr.attach_session(rec.session_id, "tenant-b", "user:bob", now + 3_500),
            Err(PersistentSessionError::CrossTenantAccessDenied { .. })
        ));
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

        // Subsequent exec on revoked session fails closed.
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

        // 6. Idle timeout reap destroys tenant-b cleanly after 120s idle.
        let reaped = mgr.reap_expired(now + 200_000, true).unwrap();
        assert_eq!(reaped.expired_sessions, vec![rec_b.session_id]);
        assert!(!rt.is_container_running(&rec_b.container_name).unwrap());

        // 7. Verify chained audit integrity across cold SQLite reopen!
        drop(mgr);
        let reopened = PersistentSessionManager::open(dir.path(), rt, quota).unwrap();
        let chain_len = reopened.store().verify_audit_chain().unwrap();
        assert!(
            chain_len >= 9,
            "expected full chained audit trail, got {chain_len}"
        );
    }
}
