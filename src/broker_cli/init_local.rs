//! Turnkey local owned-broker initialization (`broker init-local`).
//!
//! Creates an isolated `0700`/`0600` local native Store15 installation, verified
//! offline backup, enrolled `owned_execution` broker (`docker_minimal` or
//! `podman_minimal`), `providers.json` (`codex-api` + `claude-api`), broker v2
//! `registry.json` (`network: none` + `observe` + `broker_proxy_v1` +
//! `egress_resolver`), and two ready-to-launch native targets (`Codex API local`
//! and `Claude Code API local`). Preserves existing state on re-run.
#![cfg(unix)]

use crate::gateway_config::{
    human_sources::initialize_native_owned_sqlite, load_owned_sources, load_owned_tenants,
};
use agentsandbox::{
    broker::service::native_launch_source_identity,
    broker_registry::BrokerRuntimeKindV1,
    control::{
        EgressLaunchV1, NetworkV1, RestartPolicyV1, RuntimeKindV1, SecurityPresetV1,
        session_control::{ProvisionSessionLaunchTargetV1, SessionLaunchTargetRecordV1},
        session_execution::{SessionExecutionTargetV1, SessionLaunchTemplateV1},
    },
    control_fs::absolute_path,
    human_authority::broker_identity::{
        BrokerEnrollmentRequestV1, BrokerIdentityBackupV1, BrokerIdentityMaintenance,
        BrokerSelectionV1,
    },
    identity::{HumanCapabilityV1, IdentityChangeV1, LocalHumanProvisionV1, PrincipalRefV1},
    model::CommandSpec,
    operations::{InitialOwnedOperator, provision_native_session_target},
    provider::{
        AuthMode, BOOTSTRAP_ENV, ChoiceSource, ClientKind, ClientTransport, CredentialSourceV1,
        ProviderChoiceProvenanceV1, ProviderConfigV1, ProviderProfileV1, ProviderResolutionV1,
        bootstrap_argv,
    },
    redaction::Redactor,
    runtime::RuntimeKind,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const DEFAULT_MAX_EVENTS: u64 = 100_000;
const PROFILE_ID: &str = "local";
const SUMMARY_FILE: &str = "local-broker-summary.json";

#[derive(Args)]
pub(super) struct InitLocalArgs {
    /// Private 0700 directory for this local broker installation (outside the repository).
    #[arg(long)]
    dir: PathBuf,
    /// Target container engine (`docker` or `podman`).
    #[arg(long, value_enum)]
    runtime: RuntimeKind,
    /// Absolute path to the container runtime CLI binary.
    #[arg(long)]
    runtime_program: PathBuf,
    /// Explicit Unix endpoint (`unix:///...`) for the container engine.
    #[arg(long)]
    runtime_endpoint: String,
    /// Local worker image reference (e.g. `agentsandbox-worker:local`).
    #[arg(long, default_value = "agentsandbox-worker:local")]
    image: String,
    /// Exact local worker image ID (`sha256:<64hex>`).
    #[arg(long)]
    image_id: String,
    /// Loopback gateway origin (e.g. `http://127.0.0.1:8787`).
    #[arg(long)]
    gateway: String,
    /// Local tenant identifier.
    #[arg(long, default_value = "tenant-local")]
    tenant_id: String,
    /// Initial nominative operator display name.
    #[arg(long, default_value = "Local Admin")]
    operator_name: String,
    /// Initial nominative operator organization scope.
    #[arg(long, default_value = "Local Org")]
    operator_organization: String,
    /// Private 0600 `.env` file referenced by `providers.json` (never read or printed here).
    #[arg(long)]
    env_file: PathBuf,
    /// Optional existing workspace source directory (defaults to `<dir>/sources/project`).
    #[arg(long)]
    source_dir: Option<PathBuf>,
    /// Loopback proxy port inside held workers (`broker_proxy_v1`).
    #[arg(long, default_value_t = 3128)]
    proxy_port: u16,
    /// Codex API model pinned in the local launch target.
    #[arg(long, default_value = "gpt-6-luna")]
    codex_model: String,
    /// Claude Code API model pinned in the local launch target.
    #[arg(long, default_value = "claude-haiku-5-5")]
    claude_model: String,
    /// Initial batch prompt for the local Codex API target.
    #[arg(
        long,
        default_value = "Inspect /workspace/README.md and create /workspace/codex-result.txt with a one-line summary, then reply DONE."
    )]
    codex_prompt: String,
    /// Initial batch prompt for the local Claude Code API target.
    #[arg(
        long,
        default_value = "Use the Write tool to create /workspace/claude-result.txt with a one-line summary of /workspace/README.md, then reply DONE."
    )]
    claude_prompt: String,
    /// Worker timeout in seconds for the generated local launch targets (15..=300, default 180).
    #[arg(long, default_value_t = 180, value_parser = clap::value_parser!(u32).range(15..=300))]
    timeout_seconds: u32,
    /// Allow a rootful container daemon (required on macOS Docker Desktop).
    #[arg(long)]
    allow_rootful_runtime: bool,
}

#[derive(Serialize, Deserialize)]
struct LocalBrokerSummary {
    version: u32,
    state: String,
    runtime: String,
    tenant_id: String,
    installation_id: String,
    control_namespace_uuid: String,
    broker_id: String,
    gateway: String,
    tenants_file: PathBuf,
    human_sources_manifest: PathBuf,
    human_control_config_revision: u64,
    operator_credential_file: PathBuf,
    registry_file: PathBuf,
    providers_file: PathBuf,
    source_dir: PathBuf,
    exports_dir: PathBuf,
    codex_target_id: String,
    claude_target_id: String,
    proxy_port: u16,
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create private file {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn backup_sqlite(store: &Path, target: &Path) -> Result<BrokerIdentityBackupV1> {
    ensure!(!target.exists(), "backup file already exists");
    {
        let from = rusqlite::Connection::open_with_flags(
            store,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut to = rusqlite::Connection::open(target)?;
        rusqlite::backup::Backup::new(&from, &mut to)?.run_to_completion(
            1024,
            std::time::Duration::ZERO,
            None,
        )?;
        to.pragma_update(None, "journal_mode", "DELETE")?;
    }
    fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
    Ok(BrokerIdentityBackupV1 {
        path: target.to_owned(),
        sha256: hex::encode(Sha256::digest(fs::read(target)?)),
    })
}

fn all_operator_capabilities() -> Vec<HumanCapabilityV1> {
    vec![
        HumanCapabilityV1::ReadMetadata,
        HumanCapabilityV1::ReadContent,
        HumanCapabilityV1::Export,
        HumanCapabilityV1::ReadTenantMetadata,
        HumanCapabilityV1::ManageMemberships,
        HumanCapabilityV1::ManageGrants,
        HumanCapabilityV1::ReadBrokerRegistry,
        HumanCapabilityV1::ReadWorkerRegistry,
        HumanCapabilityV1::ApproveLaunch,
        HumanCapabilityV1::ReadMemberships,
        HumanCapabilityV1::ReadConfiguration,
        HumanCapabilityV1::LaunchSession,
        HumanCapabilityV1::SendSessionMessage,
        HumanCapabilityV1::ApproveEgress,
        HumanCapabilityV1::StopSession,
        HumanCapabilityV1::SettleExecution,
    ]
}

struct ProviderTargetSpec<'a> {
    display_name: &'a str,
    target_id: Uuid,
    tenant_id: &'a str,
    org: &'a str,
    operator_principal: &'a PrincipalRefV1,
    broker_id: Uuid,
    source_identity_hash: &'a str,
    runtime_kind: RuntimeKindV1,
    image_ref: &'a str,
    image_id: &'a str,
    egress: &'a EgressLaunchV1,
    client: ClientKind,
    profile_id: &'a str,
    model: &'a str,
    prompt: &'a str,
    timeout_seconds: u32,
}

fn build_provider_target(spec: ProviderTargetSpec<'_>) -> Result<ProvisionSessionLaunchTargetV1> {
    let resolution = ProviderResolutionV1 {
        version: 1,
        client: spec.client,
        auth_mode: AuthMode::Api,
        transport: ClientTransport::Batch,
        profile_id: spec.profile_id.into(),
        profile_revision: 1,
        model: Some(spec.model.into()),
        credential_binding_id: Uuid::new_v4(),
        credential_names: vec![BOOTSTRAP_ENV.into()],
        invocation_preset_version: 1,
        provenance: ProviderChoiceProvenanceV1 {
            client: ChoiceSource::Cli,
            auth_mode: ChoiceSource::Cli,
            profile: ChoiceSource::Profile,
            model: ChoiceSource::Cli,
        },
    };
    let argv = bootstrap_argv(&resolution, Some(spec.prompt))?;
    let provider = resolution.provider_name().to_owned();
    Ok(ProvisionSessionLaunchTargetV1 {
        version: 1,
        operation_id: Uuid::new_v4(),
        expected_revision: 0,
        target: SessionLaunchTargetRecordV1 {
            display_name: Some(spec.display_name.into()),
            version: 2,
            launch_target_id: spec.target_id,
            revision: 1,
            tenant_id: spec.tenant_id.into(),
            organization_scope: spec.org.into(),
            active: true,
            launchers: vec![spec.operator_principal.clone()],
            execution: Some(SessionExecutionTargetV1 {
                version: 1,
                broker_id: spec.broker_id,
                broker_profile_id: PROFILE_ID.into(),
                source_identity_hash: spec.source_identity_hash.into(),
                template: SessionLaunchTemplateV1 {
                    conversation: None,
                    version: 1,
                    command: CommandSpec {
                        argv,
                        cwd: "/workspace".into(),
                    },
                    profile: "observe".into(),
                    runtime_kind: spec.runtime_kind,
                    image_ref: spec.image_ref.into(),
                    image_id: spec.image_id.into(),
                    network: NetworkV1::None,
                    cpu_millis: 2000,
                    memory_bytes: 1_073_741_824,
                    pids_limit: 256,
                    timeout_seconds: spec.timeout_seconds,
                    security_preset: SecurityPresetV1::FixedSandboxV2,
                    restart_policy: RestartPolicyV1::No,
                    workspace_import_policy_version: 1,
                    provider,
                    capture_output: false,
                    egress: Some(spec.egress.clone()),
                    provider_resolution: Some(resolution),
                },
            }),
        },
    })
}

pub(super) fn execute(args: InitLocalArgs) -> Result<()> {
    ensure_private_dir(&args.dir)?;
    let root = fs::canonicalize(&args.dir)?;
    let summary_path = root.join(SUMMARY_FILE);
    if summary_path.exists() {
        let mut summary: LocalBrokerSummary = serde_json::from_slice(&fs::read(&summary_path)?)
            .context("existing local-broker-summary.json is invalid")?;
        summary.state = "preserved".into();
        println!("{}", serde_json::to_string(&summary)?);
        return Ok(());
    }

    let env_file = fs::canonicalize(&args.env_file)
        .with_context(|| format!("providers env file is missing: {}", args.env_file.display()))?;
    ensure!(
        env_file.is_file(),
        "providers env file is missing: {}",
        env_file.display()
    );
    let runtime_program = fs::canonicalize(&args.runtime_program).unwrap_or_else(|_| {
        absolute_path(&args.runtime_program).unwrap_or_else(|_| args.runtime_program.clone())
    });
    let egress = EgressLaunchV1::broker_proxy(args.proxy_port)?;

    let native_dir = root.join("native");
    let broker_root = root.join("broker-root");
    let broker_cfg_dir = root.join("broker-config");
    let presence_state = root.join("presence-state");
    let exports_root = root.join("exports");
    let backup_dir = root.join("backup-init");
    let run_dir = root.join("run");
    for d in [
        &broker_root,
        &broker_cfg_dir,
        &presence_state,
        &exports_root,
        &backup_dir,
        &run_dir,
    ] {
        ensure_private_dir(d)?;
    }

    let (source_root, source_dir) = match &args.source_dir {
        Some(custom) => {
            let resolved = fs::canonicalize(custom)
                .with_context(|| format!("source_dir does not exist: {}", custom.display()))?;
            ensure!(resolved.is_dir(), "source_dir must be a directory");
            let parent = resolved
                .parent()
                .context("source_dir must have a parent directory")?
                .to_path_buf();
            ensure!(
                !parent.starts_with(&exports_root) && !exports_root.starts_with(&parent),
                "source_dir parent and exports_dir must be disjoint"
            );
            (parent, resolved)
        }
        None => {
            let sources_root = root.join("sources");
            let sample_proj = sources_root.join("project");
            ensure_private_dir(&sources_root)?;
            ensure_private_dir(&sample_proj)?;
            let readme = sample_proj.join("README.md");
            if !readme.exists() {
                write_private_file(
                    &readme,
                    b"# ai-guard local sandbox workspace\nSample workspace provisioned for owned broker + mediated P1/G05 egress.\n",
                )?;
            }
            (sources_root, sample_proj)
        }
    };

    // 1. Initialize Store15 SQLite with full 16/16 nominative operator capabilities.
    let mut operator =
        InitialOwnedOperator::administrator(&args.operator_name, &args.operator_organization);
    operator.capabilities = all_operator_capabilities().into_iter().collect();
    let installation =
        initialize_native_owned_sqlite(&native_dir, &args.tenant_id, Some(operator))?;
    let initial_op = installation
        .initial_operator
        .context("initial operator missing")?;
    let receipt_json: Value = serde_json::from_slice(&fs::read(&initial_op.receipt_file)?)?;
    let installation_id_str = receipt_json["installation_id"]
        .as_str()
        .context("installation_id missing in operator receipt")?
        .to_owned();
    let provision_path = initial_op
        .receipt_file
        .parent()
        .context("operator receipt parent")?
        .join("provision.json");
    let provision: LocalHumanProvisionV1 = serde_json::from_slice(&fs::read(&provision_path)?)?;
    let operator_principal = match &provision.mutations[0].change {
        IdentityChangeV1::Account { account, .. } => account.principal.clone(),
        _ => anyhow::bail!("initial operator provision missing account mutation"),
    };

    // 2. Create verified offline backup and enroll owned broker.
    let db_path = native_dir.join("events.sqlite");
    let backup = backup_sqlite(&db_path, &backup_dir.join("tenant.sqlite"))?;
    let tenants = load_owned_tenants(&installation.registry)?;
    let prepared = load_owned_sources(
        &installation.manifest,
        &installation.registry,
        None,
        &tenants,
        DEFAULT_MAX_EVENTS,
        installation.control_revision,
        None,
        Redactor::new(vec![]),
    )?;
    let maintenance = BrokerIdentityMaintenance::open(prepared.bundle, Vec::new())?;
    let plan_dir = root.join("broker-plan");
    let broker_runtime_kind = match args.runtime {
        RuntimeKind::Docker => BrokerRuntimeKindV1::Docker,
        RuntimeKind::Podman => BrokerRuntimeKindV1::Podman,
    };
    let not_after = (chrono::Utc::now() + chrono::Duration::days(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let enrolled = maintenance.enroll(BrokerEnrollmentRequestV1 {
        tenant_id: args.tenant_id.clone(),
        broker: BrokerSelectionV1::New,
        authority_id: Uuid::new_v4().to_string(),
        runtime_kind: broker_runtime_kind,
        lease_seconds: 60,
        grant_not_after: not_after,
        credential_expires_at: None,
        gateway_origin: args.gateway.clone(),
        replace_active_grant: false,
        backup,
        plan_dir: plan_dir.clone(),
    })?;
    let enrolled_json: Value = serde_json::from_slice(enrolled.bytes())?;
    let broker_id = Uuid::parse_str(
        enrolled_json["broker_id"]
            .as_str()
            .context("enrolled broker_id missing")?,
    )?;
    drop(maintenance);

    let enrollment_file = plan_dir.join("enrollment.json");
    let bearer_file = plan_dir.join("bearer");
    let enrollment_json: Value = serde_json::from_slice(&fs::read(&enrollment_file)?)?;
    let control_namespace_uuid = enrollment_json["subject"]["control_namespace_uuid"]
        .as_str()
        .context("control_namespace_uuid missing in enrollment.json")?
        .to_owned();

    // 3. Write providers.json (0600) referencing env_file without reading secrets.
    let providers = ProviderConfigV1 {
        version: 1,
        default_profile: None,
        auto_priority: vec!["codex-api".into(), "claude-api".into()],
        profiles: vec![
            ProviderProfileV1 {
                id: "codex-api".into(),
                revision: 1,
                client: ClientKind::Codex,
                auth_mode: AuthMode::Api,
                model: None,
                credential: CredentialSourceV1::ApiEnvFile {
                    path: env_file.clone(),
                    key: Some("OPENAI_API_KEY".into()),
                },
            },
            ProviderProfileV1 {
                id: "claude-api".into(),
                revision: 1,
                client: ClientKind::ClaudeCode,
                auth_mode: AuthMode::Api,
                model: None,
                credential: CredentialSourceV1::ApiEnvFile {
                    path: env_file,
                    key: Some("ANTHROPIC_API_KEY".into()),
                },
            },
        ],
    };
    providers.validate()?;
    let providers_file = broker_cfg_dir.join("providers.json");
    write_private_file(&providers_file, &serde_json::to_vec_pretty(&providers)?)?;

    // 4. Write presence.json & broker v2 registry.json (0600) and validate via Registry::load.
    let codex_target_id = Uuid::new_v4();
    let claude_target_id = Uuid::new_v4();
    let presence_file = broker_cfg_dir.join("presence.json");
    write_private_file(
        &presence_file,
        &serde_json::to_vec_pretty(&json!({
            "profile": "broker_supervision_owned_v2",
            "version": 2,
            "enrollment_file": enrollment_file,
            "bearer_file": bearer_file,
            "interval_seconds": 15,
            "heartbeat_journal": {
                "state_dir": presence_state,
                "max_operations": 64,
                "max_state_bytes": 1_048_576
            }
        }))?,
    )?;

    let (runtime_str, start_mode, template_runtime) = match args.runtime {
        RuntimeKind::Docker => ("docker", "docker_minimal", RuntimeKindV1::Docker),
        RuntimeKind::Podman => ("podman", "podman_minimal", RuntimeKindV1::Podman),
    };
    let registry_file = broker_cfg_dir.join("registry.json");
    write_private_file(
        &registry_file,
        &serde_json::to_vec_pretty(&json!({
            "version": 2,
            "installation_id": installation_id_str,
            "root": broker_root,
            "max_enforcer_slots": 8,
            "egress_resolver": {
                "version": 1,
                "host_resolver_approved": true,
                "control_ip_exclusions": ["127.0.0.1", "::1"]
            },
            "profiles": [{
                "id": PROFILE_ID,
                "gateway": args.gateway,
                "tenant_id": args.tenant_id,
                "control_namespace_uuid": control_namespace_uuid,
                "config_dir": broker_cfg_dir,
                "owned_execution": true,
                "runner_token_file": null,
                "launch_sources": [
                    { "launch_target_id": codex_target_id, "source": source_dir },
                    { "launch_target_id": claude_target_id, "source": source_dir }
                ],
                "runtime": runtime_str,
                "runtime_program": runtime_program,
                "runtime_endpoint": args.runtime_endpoint,
                "image": args.image,
                "policy_profile": "observe",
                "network": "none",
                "allow_rootful_runtime": args.allow_rootful_runtime,
                "max_timeout_seconds": 300,
                "allow_capture_output": false,
                "managed_clients": true,
                "providers_file": providers_file,
                "manual_credential_file": null,
                "source_roots": [source_root],
                "export_roots": [exports_root],
                "prearmed_start_profile": { "version": 1, "mode": start_mode },
                "presence_file": presence_file,
                "egress": {
                    "version": 1,
                    "profile": "broker_proxy_v1",
                    "proxy_port": args.proxy_port
                }
            }],
            "additional_control_secret_files": []
        }))?,
    )?;
    // 5. Validate registry via Registry::load and compute exact source_identity_hash.
    let source_identity_hash =
        native_launch_source_identity(&registry_file, PROFILE_ID, codex_target_id)?;

    let codex_cmd = build_provider_target(ProviderTargetSpec {
        display_name: "Codex API local",
        target_id: codex_target_id,
        tenant_id: &args.tenant_id,
        org: &args.operator_organization,
        operator_principal: &operator_principal,
        broker_id,
        source_identity_hash: &source_identity_hash,
        runtime_kind: template_runtime,
        image_ref: &args.image,
        image_id: &args.image_id,
        egress: &egress,
        client: ClientKind::Codex,
        profile_id: "codex-api",
        model: &args.codex_model,
        prompt: &args.codex_prompt,
        timeout_seconds: args.timeout_seconds,
    })?;
    let claude_cmd = build_provider_target(ProviderTargetSpec {
        display_name: "Claude Code API local",
        target_id: claude_target_id,
        tenant_id: &args.tenant_id,
        org: &args.operator_organization,
        operator_principal: &operator_principal,
        broker_id,
        source_identity_hash: &source_identity_hash,
        runtime_kind: template_runtime,
        image_ref: &args.image,
        image_id: &args.image_id,
        egress: &egress,
        client: ClientKind::ClaudeCode,
        profile_id: "claude-api",
        model: &args.claude_model,
        prompt: &args.claude_prompt,
        timeout_seconds: args.timeout_seconds,
    })?;

    for target_cmd in [&codex_cmd, &claude_cmd] {
        let prepared = load_owned_sources(
            &installation.manifest,
            &installation.registry,
            None,
            &tenants,
            DEFAULT_MAX_EVENTS,
            installation.control_revision,
            None,
            Redactor::new(vec![]),
        )?;
        provision_native_session_target(prepared.bundle, target_cmd)?;
    }

    let summary = LocalBrokerSummary {
        version: 1,
        state: "initialized".into(),
        runtime: runtime_str.into(),
        tenant_id: args.tenant_id,
        installation_id: installation_id_str,
        control_namespace_uuid,
        broker_id: broker_id.to_string(),
        gateway: args.gateway,
        tenants_file: installation.registry,
        human_sources_manifest: installation.manifest,
        human_control_config_revision: installation.control_revision,
        operator_credential_file: initial_op.credential_file,
        registry_file,
        providers_file,
        source_dir,
        exports_dir: exports_root,
        codex_target_id: codex_target_id.to_string(),
        claude_target_id: claude_target_id.to_string(),
        proxy_port: args.proxy_port,
    };
    write_private_file(&summary_path, &serde_json::to_vec_pretty(&summary)?)?;
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}
