//! CLI subcommands for `agentsandbox persistent-session`.
//!
//! Security gating:
//! - Direct CLI invocation accepts `--tenant-id` / `--owner` ONLY when `--trusted-control-local`
//!   is explicitly specified by the local OS operator against a private `0700` owner-matched
//!   state directory (preventing unauthenticated `--tenant-id` spoofing).
//! - Consults the local durable per-tenant revocation ledger (and optional GuardPort SQLite
//!   revocation store via `--revocation-store-sqlite`) fail-closed before `create`, `exec`,
//!   and `attach`.

use super::{
    CliContainerRuntime, ContainerEngineKind, PersistentContainerHardeningV1,
    PersistentEgressModeV1, PersistentRevocationSource, PersistentSessionCreateRequestV1,
    PersistentSessionError, PersistentSessionManager, PersistentSessionManagerConfig,
    PersistentSessionPolicyV1, PersistentSessionQuotaV1,
};
use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliEngine {
    Docker,
    Podman,
}

impl From<CliEngine> for ContainerEngineKind {
    fn from(value: CliEngine) -> Self {
        match value {
            CliEngine::Docker => Self::Docker,
            CliEngine::Podman => Self::Podman,
        }
    }
}

#[derive(Debug, Args)]
pub struct PersistentSessionArgs {
    /// Private state directory (`0700`, owned by current OS user) holding per-tenant SQLite stores and checkpoints.
    #[arg(long)]
    pub state_dir: PathBuf,
    /// Explicit local trusted-control mode attestation (required; refuses unauthenticated raw `--tenant-id` spoofing when omitted).
    #[arg(long, default_value_t = false)]
    pub trusted_control_local: bool,
    /// Optional read-only GuardPort SQLite database (`guard_v1_revocations`) verified fail-closed before create/exec/attach.
    #[arg(long)]
    pub revocation_store_sqlite: Option<PathBuf>,
    /// Explicitly allowlisted internal Docker/Podman network(s) for `ControlledInternal` egress.
    #[arg(long = "allow-internal-network")]
    pub allow_internal_networks: Vec<String>,
    /// Explicitly allowlisted read-only GuardPort client credential volume(s).
    #[arg(long = "allow-guard-creds-volume")]
    pub allow_guard_creds_volumes: Vec<String>,
    /// Explicitly allowlisted read-only public CA certificate volume(s).
    #[arg(long = "allow-public-ca-volume")]
    pub allow_public_ca_volumes: Vec<String>,
    /// Explicitly allowlisted Egress Control Plane proxy URL(s).
    #[arg(long = "allow-egress-proxy-url")]
    pub allow_egress_proxy_urls: Vec<String>,
    /// Container engine to drive (`docker` or `podman`).
    #[arg(long, value_enum, default_value_t = CliEngine::Docker)]
    pub engine: CliEngine,
    /// Max active persistent sessions per tenant.
    #[arg(long, default_value_t = 4)]
    pub max_active_sessions: u32,
    /// Max total memory (MiB) across active sessions per tenant.
    #[arg(long, default_value_t = 2048)]
    pub max_total_memory_mb: u64,
    #[command(subcommand)]
    pub command: PersistentSessionCommand,
}

#[derive(Debug, Subcommand)]
pub enum PersistentSessionCommand {
    /// Create and start a hardened persistent container session bound to a single tenant and owner.
    Create {
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        mission_id: Option<Uuid>,
        #[arg(long)]
        image: String,
        #[arg(long, default_value_t = 1000)]
        user_uid: u32,
        #[arg(long, default_value_t = 1000)]
        user_gid: u32,
        #[arg(long, default_value_t = 512)]
        memory_mb: u64,
        #[arg(long, default_value_t = 1000)]
        cpus_millicores: u32,
        #[arg(long, default_value_t = 128)]
        pids_limit: u32,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        #[arg(long, default_value_t = 900)]
        idle_timeout_secs: u64,
        /// Optional isolated internal Docker/Podman network (omitted => `--network=none`).
        #[arg(long)]
        network: Option<String>,
        /// Optional read-only public CA volume name mounted at `/run/ai-guard-ca` (requires `--network`).
        #[arg(long, requires = "network")]
        public_ca_volume: Option<String>,
        /// Optional Egress Control Plane proxy URL (requires `--network`).
        #[arg(long, requires = "network")]
        egress_proxy_url: Option<String>,
        /// Optional read-only GuardPort client credential volume mounted at `/run/guard-creds`.
        #[arg(long)]
        guard_creds_volume: Option<String>,
    },
    /// Execute a structured command (`-- <argv...>`) inside an active persistent session.
    Exec {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
        #[arg(long, default_value = "/workspace")]
        workdir: String,
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    /// Snapshot `/workspace` into a private SHA-256 verified checkpoint archive.
    Checkpoint {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
    },
    /// Detach operator while keeping the persistent container & workspace alive.
    Detach {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
    },
    /// Re-attach operator to an existing active/detached persistent session.
    Attach {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
    },
    /// Inspect status of a single persistent session (owner-checked).
    Status {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
    },
    /// Stop and remove a persistent container (optionally removing its workspace volume).
    Stop {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        remove_volume: bool,
    },
    /// Trigger immediate kill-switch revocation of a persistent session.
    Revoke {
        #[arg(long)]
        session_id: Uuid,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        remove_volume: bool,
    },
    /// List persistent sessions belonging strictly to one tenant.
    List {
        #[arg(long)]
        tenant_id: String,
    },
    /// Reap all active sessions whose TTL or idle timeout has elapsed.
    Reap {
        #[arg(long)]
        remove_volume: bool,
    },
}

/// Read-only fail-closed revocation source backed by a GuardPort SQLite store's
/// `guard_v1_revocations` table (used when local trusted-control CLI is bound to a
/// gateway SQLite store).
pub struct GuardPortSqliteRevocationSource {
    db_path: PathBuf,
    tenant_id_hint: Option<String>,
}

impl GuardPortSqliteRevocationSource {
    pub fn new(db_path: PathBuf, tenant_id_hint: Option<String>) -> Self {
        Self {
            db_path,
            tenant_id_hint,
        }
    }
}

impl PersistentRevocationSource for GuardPortSqliteRevocationSource {
    fn list_active_revocations(&self) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        let meta = std::fs::symlink_metadata(&self.db_path).map_err(|e| {
            PersistentSessionError::Store(format!(
                "inspect local revocation store `{}` failed (fail-closed): {e}",
                self.db_path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PersistentSessionError::Store(format!(
                "local revocation store `{}` must be a regular file (not a symlink)",
                self.db_path.display()
            )));
        }
        let open_path = self
            .db_path
            .parent()
            .and_then(|p| std::fs::canonicalize(p).ok())
            .and_then(|cp| self.db_path.file_name().map(|f| cp.join(f)))
            .unwrap_or_else(|| self.db_path.clone());
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(&open_path, flags).map_err(|e| {
            PersistentSessionError::Store(format!(
                "open local revocation store `{}` failed (fail-closed): {e}",
                self.db_path.display()
            ))
        })?;
        conn.execute_batch("PRAGMA trusted_schema = OFF;")
            .map_err(|e| PersistentSessionError::Store(format!("revocation store pragma: {e}")))?;

        let mut stmt = conn
            .prepare(
                "SELECT revocation_id, subject_kind, subject_key, scope, project_id, reason, actor_id, revoked_at_ms
                 FROM guard_v1_revocations",
            )
            .map_err(|e| {
                PersistentSessionError::Store(format!(
                    "query guard_v1_revocations in `{}` failed (fail-closed): {e}",
                    self.db_path.display()
                ))
            })?;
        let tenant_id = self
            .tenant_id_hint
            .clone()
            .or_else(|| read_store_tenant_id(&conn))
            .ok_or_else(|| {
                PersistentSessionError::Store(format!(
                    "unable to determine bound tenant_id from `{}` (fail-closed)",
                    self.db_path.display()
                ))
            })?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })
            .map_err(|e| PersistentSessionError::Store(format!("read revocations: {e}")))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                revocation_id,
                subject_kind,
                subject_key,
                scope_kind,
                project_id,
                reason,
                actor_id,
                revoked_at_ms,
            ) = row.map_err(|e| PersistentSessionError::Store(e.to_string()))?;
            let scope = if scope_kind == "project" {
                KillSwitchScope::ProjectSubject {
                    tenant_id: tenant_id.clone(),
                    project_id: project_id.unwrap_or_default(),
                    subject_kind,
                    subject_key,
                }
            } else if subject_kind == "tenant" {
                KillSwitchScope::Tenant {
                    tenant_id: tenant_id.clone(),
                }
            } else if subject_kind == "mission" {
                let raw = subject_key.strip_prefix("mission:").unwrap_or(&subject_key);
                if let Ok(mission_id) = Uuid::parse_str(raw) {
                    KillSwitchScope::Mission {
                        tenant_id: tenant_id.clone(),
                        mission_id,
                    }
                } else {
                    KillSwitchScope::Subject {
                        tenant_id: tenant_id.clone(),
                        subject_kind,
                        subject_key,
                    }
                }
            } else {
                KillSwitchScope::Subject {
                    tenant_id: tenant_id.clone(),
                    subject_kind,
                    subject_key,
                }
            };
            out.push(KillSwitchRecord {
                revocation_id,
                scope,
                reason,
                actor_id,
                revoked_at_ms,
            });
        }
        Ok(out)
    }
}

fn read_store_tenant_id(conn: &Connection) -> Option<String> {
    conn.query_row(
        "SELECT value FROM store_meta WHERE key = 'tenant_id'",
        [],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .or_else(|| {
        conn.query_row(
            "SELECT value FROM tenant_meta WHERE key = 'tenant_id'",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
    })
}

#[cfg(unix)]
fn verify_trusted_local_state_dir(state_dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::symlink_metadata(state_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!(
                "state_dir `{}` must be a regular directory (not a symlink)",
                state_dir.display()
            );
        }
        // SAFETY: libc::geteuid() is always safe to call and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "state_dir `{}` is owned by uid {}, refusing trusted-control-local access as uid {euid}",
                state_dir.display(),
                meta.uid()
            );
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "state_dir `{}` has permissive mode {:04o} (must be 0700 for trusted-control-local mode)",
                state_dir.display(),
                mode
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_trusted_local_state_dir(_state_dir: &Path) -> Result<()> {
    Ok(())
}

pub fn run_persistent_session_cli(args: PersistentSessionArgs) -> Result<()> {
    if !args.trusted_control_local {
        bail!(
            "refusing unauthenticated raw `--tenant-id` CLI access: use the authenticated gateway control plane API, or explicitly opt into local OS operator control with `--trusted-control-local` on a private 0700 state directory"
        );
    }
    verify_trusted_local_state_dir(&args.state_dir)?;

    let runtime = Arc::new(CliContainerRuntime::new(args.engine.into()));
    let policy = PersistentSessionPolicyV1 {
        allowed_internal_networks: args.allow_internal_networks.into_iter().collect(),
        allowed_guard_creds_volumes: args.allow_guard_creds_volumes.into_iter().collect(),
        allowed_public_ca_volumes: args.allow_public_ca_volumes.into_iter().collect(),
        allowed_egress_proxy_urls: args.allow_egress_proxy_urls.into_iter().collect(),
    };
    let tenant_hint = match &args.command {
        PersistentSessionCommand::Create { tenant_id, .. }
        | PersistentSessionCommand::Exec { tenant_id, .. }
        | PersistentSessionCommand::Checkpoint { tenant_id, .. }
        | PersistentSessionCommand::Detach { tenant_id, .. }
        | PersistentSessionCommand::Attach { tenant_id, .. }
        | PersistentSessionCommand::Status { tenant_id, .. }
        | PersistentSessionCommand::Stop { tenant_id, .. }
        | PersistentSessionCommand::Revoke { tenant_id, .. }
        | PersistentSessionCommand::List { tenant_id } => Some(tenant_id.clone()),
        PersistentSessionCommand::Reap { .. } => None,
    };
    let revocation_source: Option<Arc<dyn PersistentRevocationSource>> = args
        .revocation_store_sqlite
        .map(|path| Arc::new(GuardPortSqliteRevocationSource::new(path, tenant_hint)) as _);

    let config = PersistentSessionManagerConfig {
        default_quota: PersistentSessionQuotaV1 {
            max_active_sessions: args.max_active_sessions,
            max_total_memory_mb: args.max_total_memory_mb,
            max_total_cpus_millicores: 4_000,
        },
        policy,
        kill_switch: None,
        revocation_source,
        ..PersistentSessionManagerConfig::default()
    };
    let manager = PersistentSessionManager::open_with_config(&args.state_dir, runtime, config)?;
    let now_ms = chrono::Utc::now().timestamp_millis();

    let output = match args.command {
        PersistentSessionCommand::Create {
            tenant_id,
            owner,
            mission_id,
            image,
            user_uid,
            user_gid,
            memory_mb,
            cpus_millicores,
            pids_limit,
            ttl_secs,
            idle_timeout_secs,
            network,
            public_ca_volume,
            egress_proxy_url,
            guard_creds_volume,
        } => {
            let egress = match network {
                Some(network_name) => PersistentEgressModeV1::ControlledInternal {
                    network_name,
                    public_ca_volume,
                    egress_proxy_url,
                },
                None => {
                    anyhow::ensure!(
                        public_ca_volume.is_none() && egress_proxy_url.is_none(),
                        "--public-ca-volume and --egress-proxy-url require --network"
                    );
                    PersistentEgressModeV1::None
                }
            };
            let req = PersistentSessionCreateRequestV1 {
                tenant_id,
                owner_principal_id: owner,
                mission_id,
                image_ref: image,
                hardening: PersistentContainerHardeningV1 {
                    user_uid,
                    user_gid,
                    memory_mb,
                    cpus_millicores,
                    pids_limit,
                    ..PersistentContainerHardeningV1::default()
                },
                egress,
                absolute_ttl_secs: ttl_secs,
                idle_timeout_secs,
                env: BTreeMap::new(),
                guard_creds_volume,
            };
            serde_json::to_value(manager.create_session(req, now_ms)?)?
        }
        PersistentSessionCommand::Exec {
            session_id,
            tenant_id,
            owner,
            workdir,
            timeout_secs,
            argv,
        } => serde_json::to_value(manager.exec_in_session(
            session_id,
            &tenant_id,
            &owner,
            &argv,
            &workdir,
            timeout_secs,
            now_ms,
        )?)?,
        PersistentSessionCommand::Checkpoint {
            session_id,
            tenant_id,
            owner,
        } => serde_json::to_value(
            manager.checkpoint_session(session_id, &tenant_id, &owner, now_ms)?,
        )?,
        PersistentSessionCommand::Detach {
            session_id,
            tenant_id,
            owner,
        } => serde_json::to_value(manager.detach_session(session_id, &tenant_id, &owner, now_ms)?)?,
        PersistentSessionCommand::Attach {
            session_id,
            tenant_id,
            owner,
        } => serde_json::to_value(manager.attach_session(session_id, &tenant_id, &owner, now_ms)?)?,
        PersistentSessionCommand::Status {
            session_id,
            tenant_id,
            owner,
        } => serde_json::to_value(
            manager.get_session_status(session_id, &tenant_id, &owner, now_ms)?,
        )?,
        PersistentSessionCommand::Stop {
            session_id,
            tenant_id,
            owner,
            remove_volume,
        } => serde_json::to_value(manager.stop_session(
            session_id,
            &tenant_id,
            &owner,
            remove_volume,
            now_ms,
        )?)?,
        PersistentSessionCommand::Revoke {
            session_id,
            tenant_id,
            actor,
            reason,
            remove_volume,
        } => serde_json::to_value(manager.revoke_session_with_audit_status(
            session_id,
            Some(&tenant_id),
            &actor,
            &reason,
            remove_volume,
            now_ms,
        )?)?,
        PersistentSessionCommand::List { tenant_id } => {
            serde_json::to_value(manager.list_tenant_sessions(&tenant_id)?)?
        }
        PersistentSessionCommand::Reap { remove_volume } => {
            serde_json::to_value(manager.reap_expired(now_ms, remove_volume)?)?
        }
    };

    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_unauthenticated_raw_tenant_spoofing_without_trusted_control_local() {
        let dir = tempfile::tempdir().unwrap();
        let args = PersistentSessionArgs {
            state_dir: dir.path().to_path_buf(),
            trusted_control_local: false,
            revocation_store_sqlite: None,
            allow_internal_networks: Vec::new(),
            allow_guard_creds_volumes: Vec::new(),
            allow_public_ca_volumes: Vec::new(),
            allow_egress_proxy_urls: Vec::new(),
            engine: CliEngine::Docker,
            max_active_sessions: 4,
            max_total_memory_mb: 2048,
            command: PersistentSessionCommand::List {
                tenant_id: "spoofed-tenant".into(),
            },
        };
        let err = run_persistent_session_cli(args).unwrap_err();
        assert!(
            err.to_string().contains("--trusted-control-local"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_rejects_permissive_state_dir_in_trusted_control_local_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let args = PersistentSessionArgs {
            state_dir: dir.path().to_path_buf(),
            trusted_control_local: true,
            revocation_store_sqlite: None,
            allow_internal_networks: Vec::new(),
            allow_guard_creds_volumes: Vec::new(),
            allow_public_ca_volumes: Vec::new(),
            allow_egress_proxy_urls: Vec::new(),
            engine: CliEngine::Docker,
            max_active_sessions: 4,
            max_total_memory_mb: 2048,
            command: PersistentSessionCommand::List {
                tenant_id: "tenant-a".into(),
            },
        };
        let err = run_persistent_session_cli(args).unwrap_err();
        assert!(
            err.to_string().contains("0700"),
            "permissive state_dir must be rejected: {err}"
        );
    }

    #[test]
    fn cli_fails_closed_when_configured_revocation_store_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let missing_db = dir.path().join("nonexistent-guard.sqlite");
        let src = GuardPortSqliteRevocationSource::new(missing_db, Some("tenant-a".into()));
        assert!(src.list_active_revocations().is_err());
    }

    #[test]
    fn cli_rejects_public_ca_volume_or_egress_proxy_without_network() {
        use clap::Parser;

        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            args: PersistentSessionArgs,
        }

        // Clap parser rejects --public-ca-volume without --network (RT-06).
        let ca_only = TestCli::try_parse_from([
            "agentsandbox",
            "--state-dir",
            "/tmp/ps-test",
            "--trusted-control-local",
            "create",
            "--tenant-id",
            "tenant-a",
            "--owner",
            "local:alice",
            "--image",
            "agentsandbox-unleash-worker:307c3350",
            "--public-ca-volume",
            "ai-guard-live_jev_secret_vol",
        ]);
        assert!(
            ca_only.is_err(),
            "--public-ca-volume without --network must fail closed in clap"
        );

        // Clap parser rejects --egress-proxy-url without --network (RT-06).
        let proxy_only = TestCli::try_parse_from([
            "agentsandbox",
            "--state-dir",
            "/tmp/ps-test",
            "--trusted-control-local",
            "create",
            "--tenant-id",
            "tenant-a",
            "--owner",
            "local:alice",
            "--image",
            "agentsandbox-unleash-worker:307c3350",
            "--egress-proxy-url",
            "http://egress:3128",
        ]);
        assert!(
            proxy_only.is_err(),
            "--egress-proxy-url without --network must fail closed in clap"
        );

        // Programmatic runner also fails closed if invoked directly without clap.
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let args = PersistentSessionArgs {
            state_dir: dir.path().to_path_buf(),
            trusted_control_local: true,
            revocation_store_sqlite: None,
            allow_internal_networks: Vec::new(),
            allow_guard_creds_volumes: Vec::new(),
            allow_public_ca_volumes: Vec::new(),
            allow_egress_proxy_urls: Vec::new(),
            engine: CliEngine::Docker,
            max_active_sessions: 4,
            max_total_memory_mb: 2048,
            command: PersistentSessionCommand::Create {
                tenant_id: "tenant-a".into(),
                owner: "local:alice".into(),
                mission_id: None,
                image: "agentsandbox-unleash-worker:307c3350".into(),
                user_uid: 1000,
                user_gid: 1000,
                memory_mb: 512,
                cpus_millicores: 1000,
                pids_limit: 128,
                ttl_secs: 3600,
                idle_timeout_secs: 900,
                network: None,
                public_ca_volume: Some("ai-guard-live_jev_secret_vol".into()),
                egress_proxy_url: None,
                guard_creds_volume: None,
            },
        };
        let err = run_persistent_session_cli(args).unwrap_err();
        assert!(
            err.to_string().contains("require --network"),
            "programmatic call must fail closed: {err}"
        );
    }
}
