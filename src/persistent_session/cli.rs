//! CLI subcommands for `agentsandbox persistent-session`.

use super::{
    CliContainerRuntime, ContainerEngineKind, PersistentContainerHardeningV1,
    PersistentEgressModeV1, PersistentSessionCreateRequestV1, PersistentSessionManager,
    PersistentSessionQuotaV1,
};
use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use std::collections::BTreeMap;
use std::path::PathBuf;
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
    /// Private state directory (`0700`) holding `persistent_sessions.sqlite` and checkpoints.
    #[arg(long)]
    pub state_dir: PathBuf,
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
        /// Optional read-only public CA volume name mounted at `/run/ai-guard-ca`.
        #[arg(long)]
        public_ca_volume: Option<String>,
        /// Optional Egress Control Plane proxy URL.
        #[arg(long)]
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

pub fn run_persistent_session_cli(args: PersistentSessionArgs) -> Result<()> {
    let runtime = Arc::new(CliContainerRuntime::new(args.engine.into()));
    let quota = PersistentSessionQuotaV1 {
        max_active_sessions: args.max_active_sessions,
        max_total_memory_mb: args.max_total_memory_mb,
        max_total_cpus_millicores: 4_000,
    };
    let manager = PersistentSessionManager::open(&args.state_dir, runtime, quota)?;
    let now_ms = chrono::Utc::now().timestamp_millis();

    let output = match args.command {
        PersistentSessionCommand::Create {
            tenant_id,
            owner,
            mission_id,
            image,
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
                None => PersistentEgressModeV1::None,
            };
            let req = PersistentSessionCreateRequestV1 {
                tenant_id,
                owner_principal_id: owner,
                mission_id,
                image_ref: image,
                hardening: PersistentContainerHardeningV1 {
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
        } => serde_json::to_value(manager.revoke_session(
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
