use crate::{
    provider::{
        AuthMode, AuthPreference, ChoiceSource, ClientKind, ClientTransport, CredentialSourceV1,
        ProviderChoiceProvenanceV1, ProviderConfigV1, ProviderSelection,
    },
    runner,
    runtime::{
        RuntimeKind,
        retained_cli::{
            COMPOSE_CONTROL_IMAGE_ENV, COMPOSE_DASHBOARD_PORT_ENV, COMPOSE_GATEWAY_PORT_ENV,
            COMPOSE_NATIVE_INIT_ACTION, COMPOSE_UP_ACTION, DEFAULT_DASHBOARD_PORT,
            DEFAULT_GATEWAY_PORT,
        },
    },
};
use anyhow::{Context, Result, bail};
use clap::Subcommand;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

mod broker_run;
#[cfg(unix)]
mod fresh_owned_sqlite;
#[cfg(unix)]
pub mod native_compose;
#[cfg(unix)]
mod owned_enrollment_support;
#[cfg(unix)]
mod session_targets;
mod source_snapshot;
pub use broker_run::RunCommand;
#[cfg(unix)]
#[doc(hidden)]
pub use fresh_owned_sqlite::{
    FreshOwnedSqliteInstallation, InitialOwnedOperator, InitialOwnedOperatorFiles,
    initialize_fresh_owned_sqlite,
};
#[cfg(unix)]
#[doc(hidden)]
pub use owned_enrollment_support::{backup_owned_tenant_store, owned_enrollment_request};
#[cfg(unix)]
pub use session_targets::{MAX_SESSION_TARGET_FILE_BYTES, provision_native_session_target};

const DEFAULT_STACK_NAME: &str = "agentsandbox";

fn parse_control_image_id(value: &str) -> std::result::Result<String, &'static str> {
    crate::runtime::model_tls::image_id(value)
        .then(|| value.to_owned())
        .ok_or("use sha256: followed by 64 lowercase hexadecimal digits of the local image ID")
}

/// A Compose project name that one stack owns: lowercase letters, digits, dashes and underscores,
/// starting with a letter or a digit, at most 63 bytes.
fn parse_stack_name(value: &str) -> std::result::Result<String, &'static str> {
    let mut bytes = value.bytes();
    if value.len() > 63
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || !bytes
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
    {
        return Err(
            "use at most 63 lowercase letters, digits, dashes or underscores, starting with a letter or digit",
        );
    }
    Ok(value.to_owned())
}

#[derive(Subcommand, Debug)]
pub enum OperatorCommand {
    /// Create isolated configuration and two distinct random authentication keys.
    Init {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
    },
    /// Prepare or inspect explicit private provider profiles, without model calls.
    Providers {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    /// Inspect the installed engine; never falls back to local command execution.
    Doctor {
        #[arg(long, value_enum, default_value = "docker")]
        runtime: RuntimeKind,
        /// Absolute engine program approved by the control operator.
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        /// Explicit Unix endpoint. Docker defaults to the control account's context; Podman local requires a native engine.
        #[arg(long)]
        runtime_endpoint: Option<String>,
        #[arg(long)]
        allow_rootful_runtime: bool,
    },
    /// Build the control plane and worker images with the selected engine.
    Build {
        #[arg(long, value_enum, default_value = "docker")]
        runtime: RuntimeKind,
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        #[arg(long)]
        runtime_endpoint: Option<String>,
        #[arg(long, default_value = ".")]
        source: PathBuf,
        #[arg(long)]
        allow_rootful_runtime: bool,
        #[arg(long)]
        codex_version: Option<String>,
        #[arg(long)]
        claude_code_version: Option<String>,
        /// Optional descriptive source revision; never resolved from ambient Git.
        #[arg(long)]
        build_revision: Option<String>,
    },
    /// Start the gateway and the separately containerized dashboard.
    Up {
        /// Explicitly create a new local Store on an empty project volume.
        #[arg(long, requires_all = ["initial_operator_name", "initial_operator_organization"])]
        initialize_new: bool,
        /// Nominative local operator for first creation, with metadata-read access.
        #[arg(long, requires = "initialize_new")]
        initial_operator_name: Option<String>,
        #[arg(long, requires = "initialize_new")]
        initial_operator_organization: Option<String>,
        /// Use this exact local control image for initialization and all control services.
        #[arg(long, value_name = "ID", value_parser = parse_control_image_id)]
        control_image_id: Option<String>,
        #[arg(long, value_enum, default_value = "docker")]
        runtime: RuntimeKind,
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        #[arg(long)]
        runtime_endpoint: Option<String>,
        #[arg(long, default_value = ".")]
        source: PathBuf,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        /// Compose project name. Give each stack its own project name and configuration directory.
        #[arg(long, default_value = DEFAULT_STACK_NAME, value_parser = parse_stack_name)]
        stack_name: String,
        /// Host loopback port published for the gateway.
        #[arg(long, default_value_t = DEFAULT_GATEWAY_PORT, value_parser = clap::value_parser!(u16).range(1..))]
        gateway_port: u16,
        /// Host loopback port published for the dashboard.
        #[arg(long, default_value_t = DEFAULT_DASHBOARD_PORT, value_parser = clap::value_parser!(u16).range(1..))]
        dashboard_port: u16,
        #[arg(long)]
        allow_rootful_runtime: bool,
    },
    /// Stop only the control-plane stack, retaining audit and session volumes.
    Down {
        #[arg(long, value_enum, default_value = "docker")]
        runtime: RuntimeKind,
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        #[arg(long)]
        runtime_endpoint: Option<String>,
        #[arg(long, default_value = ".")]
        source: PathBuf,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        /// Compose project name given when the stack was started.
        #[arg(long, default_value = DEFAULT_STACK_NAME, value_parser = parse_stack_name)]
        stack_name: String,
    },
    /// Ask policy permission, import a filtered copy, and execute inside a worker.
    Run(Box<RunCommand>),
    /// Read this session's worker from its authenticated tenant registry.
    WorkerStatus {
        #[arg(long)]
        session: uuid::Uuid,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
    },
    /// Reconcile an interrupted worker without replaying a consumed start.
    WorkerResume {
        /// First-start an admitted interactive session; consumed claims cannot reattach yet.
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        /// Explicitly bind a legacy session to this approved engine program.
        #[arg(long)]
        adopt_runtime_program: bool,
        #[arg(long)]
        session: uuid::Uuid,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
        #[arg(long, default_value_t = 30)]
        wait_seconds: u64,
    },
    /// Persist a stop intent, then stop only the owned runtime instance.
    WorkerStop {
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        #[arg(long)]
        adopt_runtime_program: bool,
        #[arg(long)]
        session: uuid::Uuid,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
    },
    /// Safely export a retained session volume into a new directory.
    ExportWorkspace {
        #[arg(long)]
        runtime_program: Option<PathBuf>,
        #[arg(long)]
        adopt_runtime_program: bool,
        #[arg(long)]
        session: uuid::Uuid,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
    },
    /// Ask the gateway to verify its local hash chain.
    VerifyAudit {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        /// Private viewer credential file. Defaults to <config-dir>/secrets/viewer.
        #[arg(long, value_name = "FILE")]
        viewer_token_file: Option<PathBuf>,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
        /// Also verify the signed audit checkpoints of this private directory
        /// against --anchor, and print that report after the gateway answer.
        #[arg(long, requires = "anchor")]
        checkpoint_dir: Option<PathBuf>,
        /// Trust anchor held outside the controlled storage.
        #[arg(long, requires = "checkpoint_dir")]
        anchor: Option<PathBuf>,
        /// Audit SQLite database to compare with every trusted signed position.
        #[arg(long, requires = "checkpoint_dir")]
        data: Option<PathBuf>,
        /// Retention archive of this tenant; repeat for every segment. Each is
        /// verified against the retention ledger that the gateway reports.
        #[arg(long)]
        archive_dir: Vec<PathBuf>,
    },
    /// Write or verify the release manifest of a build source prepared as `build` prepares it.
    /// Starts no engine and opens no network connection; nothing is signed or uploaded.
    Release {
        #[command(subcommand)]
        command: ReleaseCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProviderCommand {
    /// Create API profile references; the credential file is never read by init.
    Init {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        /// Explicit NAME=value file. Only the selected provider key is handed off.
        #[arg(long)]
        env_file: PathBuf,
    },
    /// Show configured profiles without private paths or credential values.
    Status {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long)]
        providers_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve one provider profile and report credential metadata without opening the file.
    #[command(
        after_help = "A completed check reports the credential status. Run validates the credential separately before authorization."
    )]
    Check {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long)]
        providers_file: Option<PathBuf>,
        #[arg(long, value_parser = ["codex", "claude-code", "auto"])]
        client: Option<String>,
        #[arg(long, value_enum, default_value = "auto")]
        auth_mode: AuthPreference,
        #[arg(long)]
        client_profile: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        interactive: bool,
        /// Output the report as JSON.
        #[arg(long)]
        json: bool,
    },
}

// Every value is checked by the release command itself, so that a malformed
// one is refused with a named reason (exit status 1), not as a usage error.
#[derive(Subcommand, Debug)]
pub enum ReleaseCommand {
    /// Prepare --source as `build` does, then write release-manifest.json, sbom.cdx.json and
    /// SHA256SUMS into a new directory whose parent is an existing private directory.
    Manifest {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Built file to bind by name, size and SHA-256; repeat for each file.
        #[arg(long = "artifact", value_name = "FILE")]
        artifacts: Vec<PathBuf>,
        #[arg(long)]
        codex_version: Option<String>,
        #[arg(long)]
        claude_code_version: Option<String>,
        /// Operator-declared digest (64 lowercase hex) from a `build` provenance line; the
        /// command refuses before any output if the new capture differs. Not authenticated.
        #[arg(long, value_name = "HEX64")]
        expect_source_digest: Option<String>,
    },
    /// Prepare --source again and compare source, locks, inventory and the given artefacts with
    /// a manifest directory; any divergence is refused; a manifest this CLI cannot judge is
    /// UNVERIFIED.
    Verify {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        /// Independently obtained SHA-256 of the exact release-manifest.json bytes (64 lowercase hex).
        #[arg(long, value_name = "HEX64")]
        expect_manifest_sha256: Option<String>,
        /// Built file listed in the manifest; repeat for each listed file.
        #[arg(long = "artifact", value_name = "FILE")]
        artifacts: Vec<PathBuf>,
        /// Compare the source, locks and inventory only; no artefact is verified.
        #[arg(long)]
        source_only: bool,
    },
    /// Validate the directory tree and required members of a release tar.gz without extracting.
    VerifyArchive {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        root: String,
        #[arg(long)]
        target: String,
        /// Space-separated names of the native binaries selected from Cargo metadata.
        #[arg(long, default_value = "")]
        native_binaries: String,
    },
}

fn initialize_provider_references(config_dir: &Path, env_file: &Path) -> Result<()> {
    use crate::provider::ProviderProfileV1;
    let config = initialize_config_directory(config_dir)?;
    let env_file = crate::control_fs::absolute_path(env_file)?;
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
    config.revalidate()?;
    let mut file = config.create_private_entry(std::ffi::OsStr::new("providers.json"))
        .context("provider configuration already exists or cannot be created; existing references were preserved")?;
    serde_json::to_writer_pretty(&mut file, &providers)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    config.sync()?;
    Ok(())
}

fn load_provider_profiles(
    config_dir: &Path,
    providers_file: Option<&Path>,
) -> Result<ProviderConfigV1> {
    let config =
        crate::control_fs::Directory::open_existing(&crate::control_fs::absolute_path(config_dir)?)
            .context("private configuration missing or unsafe; run agentsandbox init first")?;
    if let Some(path) = providers_file {
        return crate::provider::load_config(path).context(
            "selected provider configuration is unavailable or invalid; verify or replace the --providers-file reference and preserve existing files",
        );
    }
    crate::provider::load_config(&config.path().join("providers.json")).context(
        "provider configuration missing or unsafe; run agentsandbox providers init --env-file PATH",
    )
}

fn credential_reference(source: &CredentialSourceV1) -> (&'static str, &Path) {
    match source {
        CredentialSourceV1::ApiEnvFile { path, .. } => ("api_env_file", path),
        CredentialSourceV1::CodexAuthFile { path } => ("codex_auth_file", path),
        CredentialSourceV1::ClaudeOAuthEnvFile { path } => ("claude_oauth_env_file", path),
    }
}

fn provider_status(config_dir: &Path, providers_file: Option<&Path>) -> Result<serde_json::Value> {
    let providers = load_provider_profiles(config_dir, providers_file)?;
    let profiles: Vec<_> = providers
        .profiles
        .iter()
        .map(|profile| {
            serde_json::json!({
                "id": profile.id, "revision": profile.revision, "client": profile.client,
                "auth_mode": profile.auth_mode, "model": profile.model,
                "credential_source": credential_reference(&profile.credential).0,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "version": 1, "status": "configured", "profiles": profiles,
        "default_profile": providers.default_profile, "auto_priority": providers.auto_priority,
        "credentials_verified": false, "worker_capabilities_verified": false,
        "mediation": crate::runner::launch_mediation_metadata(),
        "next_action": "Select a profile explicitly for run. Credentials are validated before authorization; image client capabilities and real authentication require qualification."
    }))
}

#[derive(serde::Serialize)]
struct ProviderCheckReport {
    version: u32,
    profile_id: String,
    profile_revision: u32,
    client: ClientKind,
    auth_mode: AuthMode,
    model: Option<String>,
    transport: ClientTransport,
    provenance: ProviderChoiceProvenanceV1,
    credential_source: &'static str,
    credential_status: &'static str,
    credentials_verified: bool,
    worker_capabilities_verified: bool,
    next_action: &'static str,
}

fn choice_source_label(source: ChoiceSource) -> &'static str {
    match source {
        ChoiceSource::Cli => "cli",
        ChoiceSource::Profile => "profile",
        ChoiceSource::DefaultProfile => "default_profile",
        ChoiceSource::Auto => "auto",
    }
}

fn provider_check(
    config_dir: &Path,
    providers_file: Option<&Path>,
    selection: &ProviderSelection,
) -> Result<ProviderCheckReport> {
    let providers = load_provider_profiles(config_dir, providers_file)?;
    let resolved = crate::provider::resolve_selection(&providers, selection)?;
    let profile = resolved.profile;
    let (credential_source, path) = credential_reference(&profile.credential);
    let (credential_status, next_action) = match crate::control_fs::private_file_metadata_present(
        path,
    ) {
        Ok(true) => (
            "present_unverified",
            "Run validates the credential through the private handoff. Client capabilities and authentication still require qualification.",
        ),
        Ok(false) if profile.auth_mode == AuthMode::Subscription => (
            "absent",
            "Prepare the credential for this subscription profile using the provider's supported sign-in mechanism.",
        ),
        Ok(false) => (
            "absent",
            "Prepare the private API credential file referenced by this profile.",
        ),
        Err(_) => (
            "suspect",
            "Check that your account can access the referenced parent directories and use a regular, single-link file owned by your account with mode 0600.",
        ),
    };
    Ok(ProviderCheckReport {
        version: 1,
        profile_id: profile.id.clone(),
        profile_revision: profile.revision,
        client: profile.client,
        auth_mode: profile.auth_mode,
        model: resolved.model,
        transport: selection.transport,
        provenance: resolved.provenance,
        credential_source,
        credential_status,
        credentials_verified: false,
        worker_capabilities_verified: false,
        next_action,
    })
}

fn require_successful_run(summary: &runner::RunSummary) -> Result<()> {
    if summary.cleanup.state == runner::CleanupState::Unconfirmed {
        bail!(
            "worker result recorded (exit {}); cleanup unconfirmed for container {}",
            summary.exit_code,
            summary.cleanup.container
        );
    }
    if let Some(reason) = &summary.transport_stop_reason {
        bail!("worker terminal result recorded after transport stop: {reason}");
    }
    if summary.exit_code != 0 || summary.timed_out {
        bail!(
            "worker command failed (exit {}, timeout {})",
            summary.exit_code,
            summary.timed_out
        );
    }
    if let Some(error) = &summary.postprocessing_error {
        bail!("worker result recorded; postprocessing failed: {error}");
    }
    Ok(())
}

fn require_successful_resume(result: &serde_json::Value) -> Result<()> {
    let summary = if let Some(worker) = result.get("worker") {
        let state: crate::control::WorkerStateV1 = serde_json::from_value(worker["state"].clone())
            .context("resume returned no valid durable worker state")?;
        anyhow::ensure!(
            state != crate::control::WorkerStateV1::InDoubt,
            "worker remains in doubt; reservation and runtime evidence were retained"
        );
        // Reconciliation can succeed without a recoverable command result.
        // Such output stays unknown; an existing result still controls CLI failure.
        match result.get("result").filter(|value| !value.is_null()) {
            Some(value) => value,
            None => return Ok(()),
        }
    } else {
        result // A recovered first start returns the same summary as `run`.
    };
    let summary: runner::RunSummary = serde_json::from_value(summary.clone())
        .context("resume returned an invalid command result")?;
    require_successful_run(&summary)
}

/// Both participants must authenticate the same named operator on the pinned Store.
async fn wait_for_operator_access(
    gateway: &str,
    dashboard: &str,
    token: &str,
    namespace: uuid::Uuid,
    wait: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut recorded = None;
    // The dashboard forwards to this same tenant Store. Its audited identity
    // reads take a no-wait lease, so issue the probes in order.
    for (service, origin) in [("gateway", gateway), ("dashboard", dashboard)] {
        let client = runner::AuditClient::new(origin, token)?;
        let identity = loop {
            match operator_identity(&client, namespace, deadline).await {
                Ok(identity) => break identity,
                Err(error) if tokio::time::Instant::now() >= deadline => {
                    return Err(error.context(format!("{service} operator access failed")));
                }
                Err(_) => {
                    tokio::time::sleep_until(
                        deadline.min(tokio::time::Instant::now() + Duration::from_millis(500)),
                    )
                    .await
                }
            }
        };
        if let Some(expected) = &recorded {
            anyhow::ensure!(
                *expected == identity,
                "gateway and dashboard returned different human identities"
            );
        } else {
            recorded = Some(identity);
        }
    }
    Ok(())
}

async fn operator_identity(
    client: &runner::AuditClient,
    namespace: uuid::Uuid,
    deadline: tokio::time::Instant,
) -> Result<(crate::identity::PrincipalRefV1, uuid::Uuid)> {
    use crate::identity::{ContextModeV1, HumanIdentityV1, PrincipalRefV1};
    let value = tokio::time::timeout_at(deadline, client.get_json("api/v1/human/identity"))
        .await
        .context("human identity request timed out")??;
    let identity: HumanIdentityV1 =
        serde_json::from_value(value).context("invalid human identity response")?;
    identity.principal.validate()?;
    anyhow::ensure!(
        identity.version == 1
            && identity.contexts_complete
            && identity.authentication.method == "local_credential"
            && identity.read_profiles.is_some()
            && matches!(&identity.principal, PrincipalRefV1::HumanLocal { installation_id, .. }
                    if *installation_id == namespace.to_string())
            && identity
                .contexts
                .iter()
                .any(|context| context.tenant_id == crate::tenancy::LOCAL_TENANT
                    && context.mode == ContextModeV1::Personal),
        "identity does not match the local owned tenant"
    );
    let credential = uuid::Uuid::parse_str(&identity.authentication.credential_id)?;
    anyhow::ensure!(!credential.is_nil(), "invalid local credential identity");
    Ok((identity.principal, credential))
}

pub async fn execute(command: OperatorCommand) -> Result<()> {
    use crate::runner::AuditClient;
    // Build, Up and Down hold a prepared source across engine commands, and
    // Release holds one while it reads and hashes: run them inside one
    // operator-interruption scope. Every other command, including
    // VerifyAudit, keeps its existing flow.
    if source_snapshot::needs_interrupt_scope(&command) {
        return source_snapshot::interrupt_scope(Box::pin(execute(command))).await;
    }
    match command {
        OperatorCommand::Init { config_dir } => {
            let config = initialize_config_directory(&config_dir)?;
            println!(
                "Configuration ready at {}. Authentication keys were preserved or created; no key was printed.",
                config.path().display()
            );
        }
        OperatorCommand::Providers { command } => match command {
            ProviderCommand::Init {
                config_dir,
                env_file,
            } => {
                initialize_provider_references(&config_dir, &env_file)?;
                println!(
                    "Private provider references created. Credential contents and worker capabilities have not been checked; use providers status to inspect the configured choices."
                );
            }
            ProviderCommand::Status {
                config_dir,
                providers_file,
                json: _,
            } => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&provider_status(
                        &config_dir,
                        providers_file.as_deref()
                    )?)?
                );
            }
            ProviderCommand::Check {
                config_dir,
                providers_file,
                client,
                auth_mode,
                client_profile,
                model,
                interactive,
                json,
            } => {
                let client = match client.as_deref() {
                    None | Some("auto") => None,
                    Some("codex") => Some(ClientKind::Codex),
                    Some("claude-code") => Some(ClientKind::ClaudeCode),
                    Some(_) => bail!("unknown client selection"),
                };
                let report = provider_check(
                    &config_dir,
                    providers_file.as_deref(),
                    &ProviderSelection {
                        client,
                        auth_mode,
                        profile_id: client_profile,
                        model,
                        transport: if interactive {
                            ClientTransport::InteractiveTty
                        } else {
                            ClientTransport::Batch
                        },
                    },
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Profile {} (revision {}), {:?} / {:?}, {:?}",
                        report.profile_id,
                        report.profile_revision,
                        report.client,
                        report.auth_mode,
                        report.transport,
                    );
                    if let Some(model) = &report.model {
                        println!("Model {model}");
                    }
                    println!(
                        "Provenance client={} auth_mode={} profile={} model={}",
                        choice_source_label(report.provenance.client),
                        choice_source_label(report.provenance.auth_mode),
                        choice_source_label(report.provenance.profile),
                        choice_source_label(report.provenance.model),
                    );
                    println!(
                        "Credential metadata {}\n{}",
                        report.credential_status, report.next_action,
                    );
                }
            }
        },
        OperatorCommand::Doctor {
            runtime,
            runtime_program,
            runtime_endpoint,
            allow_rootful_runtime,
        } => {
            let (info, version) = if runtime == RuntimeKind::Podman {
                approved_operator_runtime(runtime, runtime_program.as_deref())?
                    .diagnose_podman(
                        runtime_endpoint.as_deref().unwrap_or("local"),
                        allow_rootful_runtime,
                    )
                    .await?
            } else {
                let runtime = selected_runtime(
                    runtime,
                    runtime_program.as_deref(),
                    runtime_endpoint.as_deref(),
                    None,
                )
                .await?;
                let info = runtime.doctor(allow_rootful_runtime).await?;
                let version = runtime
                    .cli(&["version".into()], Duration::from_secs(15))
                    .await?;
                (info, version)
            };
            println!(
                "{}\n{}",
                serde_json::to_string_pretty(&info)?,
                String::from_utf8_lossy(&version.bytes)
            );
        }
        OperatorCommand::Build {
            runtime,
            runtime_program,
            runtime_endpoint,
            source,
            allow_rootful_runtime,
            codex_version,
            claude_code_version,
            build_revision,
        } => {
            if let Some(version) = &codex_version {
                validate_provider_version(version)?;
            }
            if let Some(version) = &claude_code_version {
                validate_provider_version(version)?;
            }
            let source = source.canonicalize()?;
            preflight_build_inputs(&source)?;
            let prepared = source_snapshot::prepare_build(&source).await?;
            // Hold the common plan for the whole build. Read/hash off the
            // signal task and resolve both commands before probing the engine.
            let (_plan, commands) = prepared
                .prepare_build_plan(
                    build_revision.as_deref(),
                    codex_version.as_deref(),
                    claude_code_version.as_deref(),
                )
                .await?;
            let runtime = selected_runtime(
                runtime,
                runtime_program.as_deref(),
                runtime_endpoint.as_deref(),
                Some(&source),
            )
            .await?;
            runtime.doctor(allow_rootful_runtime).await?;
            for (tag, command) in ["agentsandbox-control:local", "agentsandbox-worker:local"]
                .into_iter()
                .zip(commands)
            {
                eprintln!("Building {tag} with {}…", runtime.kind);
                let output = runtime
                    .consume_prepared(command, Duration::from_secs(30 * 60), &[], None)
                    .await?;
                println!("{}", String::from_utf8_lossy(&output.bytes));
                if output.truncated {
                    eprintln!(
                        "Build log was truncated to 256 KiB; runtime reported successful completion."
                    );
                }
            }
        }
        OperatorCommand::Up {
            initialize_new,
            initial_operator_name,
            initial_operator_organization,
            control_image_id,
            runtime,
            runtime_program,
            runtime_endpoint,
            source,
            config_dir,
            stack_name,
            gateway_port,
            dashboard_port,
            allow_rootful_runtime,
        } => {
            parse_stack_name(&stack_name).map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                gateway_port != 0 && dashboard_port != 0,
                "gateway and dashboard ports must be nonzero"
            );
            anyhow::ensure!(
                gateway_port != dashboard_port,
                "gateway and dashboard ports must be distinct"
            );
            if !initialize_new {
                let existing = crate::control_fs::Directory::open_existing(&crate::control_fs::absolute_path(&config_dir)?)
                    .context("native configuration unavailable; choose an existing installation or explicitly initialize a new one")?;
                let secrets = existing.open_existing_child("secrets")?;
                for role in ["runner", "viewer"] {
                    secrets.read_private_file(role, 514)?;
                }
            }
            let create = if initialize_new {
                Some((
                    initial_operator_name
                        .as_deref()
                        .context("missing initial operator name")?,
                    initial_operator_organization
                        .as_deref()
                        .context("missing initial operator organization")?,
                ))
            } else {
                None
            };
            let open_installation = || -> Result<_> {
                let config = initialize_config_directory(&config_dir)?;
                let local = native_compose::LocalInstallation::open(&config, &stack_name, create)?;
                Ok((config, local))
            };
            // Ordinary startup checks the installation first. An explicit image
            // and its Compose file must be verified before opening the installation.
            let installation = if control_image_id.is_none() {
                Some(open_installation()?)
            } else {
                None
            };

            let source = source.canonicalize()?;
            let runtime = selected_runtime(
                runtime,
                runtime_program.as_deref(),
                runtime_endpoint.as_deref(),
                Some(&source),
            )
            .await?;
            let info = match control_image_id.as_deref() {
                Some(image) => {
                    runtime
                        .verify_control_image(image, allow_rootful_runtime)
                        .await?
                }
                None => runtime.doctor(allow_rootful_runtime).await?,
            };
            if !info.rootless {
                eprintln!(
                    "WARNING: explicitly using a runtime that does not report rootless mode."
                );
            }
            let local = {
                let prepared = source_snapshot::prepare_compose(&source, runtime.kind).await?;
                if control_image_id.is_some() {
                    prepared.verify_control_image_manifest()?;
                }
                let (config, mut local) = match installation {
                    Some(installation) => installation,
                    None => open_installation()?,
                };
                if local.needs_source() {
                    let result = compose(
                        &runtime,
                        &prepared,
                        &config,
                        &stack_name,
                        (DEFAULT_GATEWAY_PORT, DEFAULT_DASHBOARD_PORT),
                        control_image_id.as_deref(),
                        &COMPOSE_NATIVE_INIT_ACTION,
                    )
                    .await
                    .context("local initialization or recovery failed; preserve the volume and configuration")?;
                    anyhow::ensure!(
                        !result.truncated,
                        "local installation receipt exceeded its bound"
                    );
                    local.record_source(&result.bytes)?;
                }
                // Both commands see the same frozen distribution. Recreating
                // services refreshes the named file projections atomically replaced on the host.
                let output = compose(
                    &runtime,
                    &prepared,
                    &config,
                    &stack_name,
                    (gateway_port, dashboard_port),
                    control_image_id.as_deref(),
                    &COMPOSE_UP_ACTION,
                )
                .await?;
                println!("{}", String::from_utf8_lossy(&output.bytes));
                local
            };
            let gateway = format!("http://127.0.0.1:{gateway_port}");
            let dashboard = format!("http://127.0.0.1:{dashboard_port}");
            let namespace = local.source()?.durable_namespace_id;
            wait_for_operator_access(&gateway, &dashboard, local.credential()?, namespace, Duration::from_secs(45))
                .await.with_context(|| format!(
                    "stack {stack_name} was started, but named operator access was not confirmed within 45 seconds; inspect the {} compose logs", runtime.kind))?;
            println!(
                "Stack: {stack_name}\nGateway: {gateway}\nDashboard: {dashboard}\nLocal human credential file: {}",
                local.credential_path().display()
            );
        }
        OperatorCommand::Down {
            runtime,
            runtime_program,
            runtime_endpoint,
            source,
            config_dir,
            stack_name,
        } => {
            parse_stack_name(&stack_name).map_err(anyhow::Error::msg)?;
            let config = crate::control_fs::Directory::open_existing(
                &crate::control_fs::absolute_path(&config_dir)?,
            )?;
            let source = source.canonicalize()?;
            let runtime = selected_runtime(
                runtime,
                runtime_program.as_deref(),
                runtime_endpoint.as_deref(),
                Some(&source),
            )
            .await?;
            let prepared = source_snapshot::prepare_compose(&source, runtime.kind).await?;
            let output = compose(
                &runtime,
                &prepared,
                &config,
                &stack_name,
                (DEFAULT_GATEWAY_PORT, DEFAULT_DASHBOARD_PORT),
                None,
                &["down"],
            )
            .await?;
            println!("{}", String::from_utf8_lossy(&output.bytes));
            println!(
                "Control-plane stack {stack_name} stopped. Audit and session volumes retained."
            );
        }
        OperatorCommand::Run(command) => command.execute().await?,
        OperatorCommand::WorkerStatus {
            session,
            config_dir,
            gateway,
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &runner::worker_status(session, &config_dir, &gateway).await?
                )?
            );
        }
        OperatorCommand::WorkerResume {
            interactive,
            runtime_program,
            adopt_runtime_program,
            session,
            config_dir,
            gateway,
            wait_seconds,
        } => {
            let result = runner::resume_worker_with_mode(
                session,
                &config_dir,
                &gateway,
                wait_seconds,
                runtime_program.as_deref(),
                adopt_runtime_program,
                interactive,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            require_successful_resume(&result)?;
        }
        OperatorCommand::WorkerStop {
            runtime_program,
            adopt_runtime_program,
            session,
            config_dir,
            gateway,
        } => {
            let result = runner::stop_worker_with_program(
                session,
                &config_dir,
                &gateway,
                runtime_program.as_deref(),
                adopt_runtime_program,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            if result["worker"]["state"] == "in_doubt" {
                bail!("stop is not proven terminal; reservation remains held");
            }
        }
        OperatorCommand::ExportWorkspace {
            runtime_program,
            adopt_runtime_program,
            session,
            output,
            config_dir,
            gateway,
        } => {
            let count = runner::export_workspace_with_program(
                session,
                output.clone(),
                &config_dir,
                &gateway,
                runtime_program.as_deref(),
                adopt_runtime_program,
            )
            .await?;
            println!("Exported {count} verified files into {}", output.display());
        }
        OperatorCommand::VerifyAudit {
            config_dir,
            viewer_token_file,
            gateway,
            checkpoint_dir,
            anchor,
            data,
            archive_dir,
        } => {
            use crate::audit::retention::{
                OwnedAuditIntegrity, RetentionLedgerV1, verify_archive_chain,
            };
            use serde::Deserialize;

            let viewer_token_file =
                viewer_token_file.unwrap_or_else(|| config_dir.join("secrets/viewer"));
            let token = runner::read_token(&viewer_token_file)?;
            let client = AuditClient::new(&gateway, &token)?;
            let answer = client.get_json("api/integrity").await?;
            let (tenant_id, ledger) = if answer.get("tenant_id").is_some() {
                let (tenant, ledger) = OwnedAuditIntegrity::deserialize(&answer)
                    .context("the gateway reported an invalid owned audit")?
                    .checked_retention()?;
                (Some(tenant), Some(ledger))
            } else {
                let ledger = answer
                    .get("retention")
                    .map(RetentionLedgerV1::deserialize)
                    .transpose()
                    .context("the gateway reported an invalid retention ledger")?;
                (None, ledger)
            };
            if let Some(ledger) = &ledger {
                anyhow::ensure!(
                    i64::try_from(ledger.segment_list.len())? == ledger.segments,
                    "the gateway ledger does not list every segment"
                );
            }
            println!("{}", serde_json::to_string_pretty(&answer)?);
            if answer.get("valid").and_then(serde_json::Value::as_bool) != Some(true) {
                bail!("audit chain verification failed");
            }
            if ledger.as_ref().is_some_and(|ledger| ledger.segments > 0) || !archive_dir.is_empty()
            {
                // A retained store verifies end to end only with its archives.
                let ledger = ledger.context("the gateway did not report its retention ledger")?;
                // Owned reports include the tenant of the verified snapshot.
                // Older gateways provide it through the authenticated identity route.
                let identity;
                let tenant = if let Some(tenant) = tenant_id.as_deref() {
                    tenant
                } else {
                    identity = client.get_json("api/identity").await?;
                    let id = identity["tenant_id"]
                        .as_str()
                        .context("the gateway did not report the tenant")?;
                    crate::tenancy::validate_tenant_id(id)?;
                    id
                };
                let report = verify_archive_chain(tenant, &ledger, &archive_dir);
                println!("{}", serde_json::to_string_pretty(&report)?);
                if report.verdict != "verified" {
                    bail!("audit retention archive verification failed");
                }
            }
            if let (Some(checkpoint_dir), Some(anchor)) = (checkpoint_dir, anchor) {
                use crate::audit::signed_checkpoint::{RecordSource, VerifyRequest, cli};
                let signed = cli::verification(&VerifyRequest {
                    anchor: &anchor,
                    source: RecordSource::Directory(&checkpoint_dir),
                    data: data.as_deref(),
                    require_reference: false,
                    report_out: None,
                });
                println!("{}", signed.stdout);
                if signed.exit_code != 0 {
                    bail!("signed audit checkpoint verification failed");
                }
            }
        }
        OperatorCommand::Release { command } => source_snapshot::release(command).await?,
    }
    Ok(())
}

struct OperatorRuntime {
    kind: RuntimeKind,
    approved: crate::runtime::Runtime,
    docker: Option<crate::runtime::ManagedRuntime>,
    /// Frozen host endpoint the Podman Compose provider must use, resolved once
    /// from the approved program's own machine connection. `None` keeps the
    /// provider's default resolution (native Linux engine, or no machine).
    podman_compose_endpoint: Option<String>,
}
impl OperatorRuntime {
    async fn verify_control_image(
        &self,
        image: &str,
        allow_rootful: bool,
    ) -> Result<crate::runtime::RuntimeInfo> {
        anyhow::ensure!(
            crate::runtime::model_tls::image_id(image),
            "invalid local control image ID"
        );
        if let Some(docker) = &self.docker {
            let info = docker.doctor(allow_rootful).await?;
            let observed = docker.resolve_image(image).await?;
            anyhow::ensure!(
                observed == image,
                "local control image ID differs from the requested ID"
            );
            return Ok(info);
        }
        let endpoint = self.podman_compose_endpoint.as_deref().context(
            "cannot verify a local image ID without a resolved Podman Compose socket; select a running Podman machine with a host socket or use Docker with --runtime-endpoint",
        )?;
        let (info, _) = self
            .approved
            .diagnose_podman(endpoint, allow_rootful)
            .await?;
        let mut arguments = crate::runtime::selected_podman_target_args(endpoint)?;
        arguments.extend(["image", "inspect", "--format", "{{.Id}}", image].map(str::to_owned));
        let output = self
            .approved
            .cli(&arguments, Duration::from_secs(15))
            .await
            .context(
                "could not inspect the requested local control image on the Podman Compose socket",
            )?;
        let observed = std::str::from_utf8(&output.bytes).ok().map(str::trim_end);
        anyhow::ensure!(
            !output.truncated
                && (observed == Some(image) || observed == image.strip_prefix("sha256:")),
            "local control image ID differs from the requested ID"
        );
        Ok(info)
    }

    async fn doctor(&self, allow_rootful: bool) -> Result<crate::runtime::RuntimeInfo> {
        match &self.docker {
            Some(runtime) => runtime.doctor(allow_rootful).await,
            None => self.approved.doctor(allow_rootful).await,
        }
    }
    async fn cli(&self, args: &[String], duration: Duration) -> Result<crate::runtime::Capture> {
        self.cli_env(args, duration, &[], None).await
    }
    async fn cli_env(
        &self,
        args: &[String],
        duration: Duration,
        environment: &[(&str, &str)],
        directory: Option<&crate::control_fs::Directory>,
    ) -> Result<crate::runtime::Capture> {
        let mut targeted = Vec::new();
        if let Some(runtime) = &self.docker {
            // This is the same read-only identity check used by managed recovery.
            // The check and CLI effect are separate engine connections; this does
            // not provide atomic fencing against an administrator replacing it.
            crate::runtime::ManagedRuntime::reopen_with_runtime(
                runtime.binding().clone(),
                self.approved.clone(),
            )
            .await?;
            targeted.extend(["--host".into(), runtime.binding().endpoint.clone()]);
        }
        targeted.extend_from_slice(args);
        if let Some(directory) = directory {
            directory.revalidate()?;
        }
        self.approved
            .cli_env(&targeted, duration, environment)
            .await
    }
}
fn approved_operator_runtime(
    kind: RuntimeKind,
    program: Option<&Path>,
) -> Result<crate::runtime::Runtime> {
    match program {
        Some(program) => crate::runtime::Runtime::with_program(kind, program),
        None => crate::runtime::Runtime::new(kind),
    }
}
async fn selected_runtime(
    kind: RuntimeKind,
    program: Option<&Path>,
    endpoint: Option<&str>,
    source: Option<&Path>,
) -> Result<OperatorRuntime> {
    let runtime = approved_operator_runtime(kind, program)?;
    if let Some(source) = source {
        runner::exclude_project_runtime(&runtime, source)?;
    }
    let docker = if kind == RuntimeKind::Docker {
        let endpoint = runner::docker_endpoint(&runtime, endpoint).await?;
        Some(
            crate::runtime::ManagedRuntime::connect_docker_with_runtime(
                uuid::Uuid::new_v4(),
                &endpoint,
                runtime.clone(),
            )
            .await?,
        )
    } else {
        anyhow::ensure!(
            endpoint.is_none(),
            "operator --runtime-endpoint is accepted for Docker build/up/down only; Podman build/up/down use the approved Podman program's own connection. To diagnose a specific Podman socket use 'doctor --runtime podman --runtime-endpoint unix:///absolute/path.sock'; managed Podman sessions accept local or Unix endpoints through run"
        );
        None
    };
    // Freeze the host socket the external Compose provider must target. Podman
    // derives the machine API socket from TMPDIR, which the sanitized invocation
    // environment does not inherit; resolving it here once keeps the Compose
    // command bound to an explicit endpoint instead of a mutable re-resolution.
    let podman_compose_endpoint = if kind == RuntimeKind::Podman {
        resolve_podman_compose_endpoint(&runtime).await?
    } else {
        None
    };
    Ok(OperatorRuntime {
        kind,
        approved: runtime,
        docker,
        podman_compose_endpoint,
    })
}

/// Read-only resolution of the host API socket of the approved Podman program's
/// default machine, frozen for the Compose provider. The probe runs with the
/// control's own temporary directory so Podman computes the real socket path.
/// A platform without a machine (native Linux) or without a running machine
/// keeps `None`, leaving the provider's existing default resolution unchanged.
async fn resolve_podman_compose_endpoint(
    runtime: &crate::runtime::Runtime,
) -> Result<Option<String>> {
    #[derive(serde::Deserialize)]
    struct Machine {
        #[serde(rename = "Name")]
        name: String,
        #[serde(rename = "State")]
        state: String,
        #[serde(rename = "ConnectionInfo")]
        connection: Connection,
    }
    #[derive(serde::Deserialize)]
    struct Connection {
        #[serde(rename = "PodmanSocket")]
        socket: Option<Socket>,
    }
    #[derive(serde::Deserialize)]
    struct Socket {
        #[serde(rename = "Path")]
        path: String,
    }
    let temporary = std::env::temp_dir();
    let Some(temporary) = temporary.to_str() else {
        return Ok(None);
    };
    let output = match runtime
        .cli_env(
            &["machine".into(), "inspect".into()],
            Duration::from_secs(15),
            &[("TMPDIR", temporary)],
        )
        .await
    {
        Ok(output) => output,
        // No machine on this platform, or the program cannot report one: the
        // provider keeps its default resolution rather than failing the command.
        Err(_) => return Ok(None),
    };
    if output.truncated {
        return Ok(None);
    }
    let machines: Vec<Machine> = match serde_json::from_slice(&output.bytes) {
        Ok(machines) => machines,
        Err(_) => return Ok(None),
    };
    let candidates: Vec<(&str, &str)> = machines
        .iter()
        .filter(|machine| machine.state == "running")
        .filter_map(|machine| {
            machine
                .connection
                .socket
                .as_ref()
                .map(|socket| (machine.name.as_str(), socket.path.as_str()))
        })
        .collect();
    let selected = candidates
        .iter()
        .find(|(name, _)| *name == "podman-machine-default")
        .or_else(|| {
            if candidates.len() == 1 {
                candidates.first()
            } else {
                None
            }
        });
    let Some((_, path)) = selected else {
        return Ok(None);
    };
    let endpoint = format!("unix://{path}");
    // Reuse the native targeting validation: an explicit absolute Unix socket.
    crate::runtime::selected_podman_target_args(&endpoint)?;
    Ok(Some(endpoint))
}

#[cfg(unix)]
pub fn initialize_config(path: &Path) -> Result<()> {
    initialize_config_directory(path).map(|_| ())
}
#[cfg(unix)]
fn initialize_config_directory(path: &Path) -> Result<crate::control_fs::Directory> {
    let directory =
        crate::control_fs::Directory::open_or_create(&crate::control_fs::absolute_path(path)?)?;
    let sources_guard = directory.child("secrets")?;
    let projected_guard = directory.child("mounted-secrets")?;
    for child in ["sessions", "pending"] {
        directory.child(child)?;
    }
    directory.revalidate()?;
    let sources = secret_projections::open_root(&sources_guard)?;
    let projected = secret_projections::open_root(&projected_guard)?;
    let runner = secret_projections::source(&sources, "runner", true)?
        .context("runner source was not created")?;
    let viewer = secret_projections::source(&sources, "viewer", true)?
        .context("viewer source was not created")?;
    let jev = secret_projections::source(&sources, "jev", false)?;
    if runner == viewer {
        bail!("runner and viewer keys must be distinct; existing values were not changed");
    }
    if let Some(key) = &jev {
        crate::jev::validate_credential_separation(key, [runner.as_str(), viewer.as_str()])?;
    }
    let mut source_files = Vec::new();
    for (role, value) in [
        ("runner", Some(runner.as_str())),
        ("viewer", Some(viewer.as_str())),
        ("jev", jev.as_deref()),
    ] {
        if let Some(value) = value {
            let source = sources_guard.read_private_file(role, 514)?;
            anyhow::ensure!(
                std::str::from_utf8(source.bytes())?.trim() == value,
                "control secret source changed during initialization; existing values were preserved"
            );
            source_files.push(source);
        }
    }
    for role in ["runner", "viewer", "jev"] {
        secret_projections::validate_existing(&projected, role)?;
    }
    secret_projections::publish(&projected, "runner", &runner)?;
    secret_projections::publish(&projected, "viewer", &viewer)?;
    if let Some(jev) = jev {
        secret_projections::publish(&projected, "jev", &jev)?;
    } else {
        secret_projections::remove_optional(&projected, "jev")?;
    }
    sources_guard.revalidate()?;
    projected_guard.revalidate()?;
    directory.revalidate()?;
    for source in source_files {
        source.revalidate()?;
    }
    Ok(directory)
}

#[cfg(not(unix))]
pub fn initialize_config(_path: &Path) -> Result<()> {
    bail!("secure secret initialization currently requires Linux, macOS, or WSL")
}

#[cfg(unix)]
mod secret_projections {
    use super::*;
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, PermissionsExt},
        },
    };
    fn check_directory(file: &fs::File) -> Result<()> {
        let metadata = file.metadata()?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o7777 != 0o700
        {
            bail!("secret directory must be owned by the current user and have mode 0700");
        }
        Ok(())
    }
    pub(super) fn open_root(directory: &crate::control_fs::Directory) -> Result<fs::File> {
        let file = directory.try_clone_file()?;
        check_directory(&file)?;
        Ok(file)
    }
    fn open_existing(directory: &fs::File, name: &str, limit: u64) -> Result<Option<fs::File>> {
        let name = CString::new(name)?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(error).context("secret entry is inaccessible or is a symlink");
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.len() > limit
        {
            bail!(
                "secret entry must be a small regular file owned by the current user, without hard links"
            );
        }
        Ok(Some(file))
    }
    pub(super) fn source(directory: &fs::File, role: &str, create: bool) -> Result<Option<String>> {
        let existing = open_existing(directory, role, 514)?;
        let mut file = if let Some(file) = existing {
            file
        } else {
            if !create {
                return Ok(None);
            }
            let mut entropy = [0_u8; 32];
            fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
            let name = CString::new(role)?;
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("secret source appeared concurrently; existing value was preserved");
            }
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            writeln!(file, "{}", hex::encode(entropy))?;
            file.sync_all()?;
            use std::io::{Seek, SeekFrom};
            file.seek(SeekFrom::Start(0))?;
            file
        };
        let mode = file.metadata()?.permissions().mode() & 0o7777;
        if ![0o400, 0o444, 0o600].contains(&mode) {
            bail!("secret source permissions must be 0600; no source value was overwritten");
        }
        // Migrate the previous release's 0444 source mode without rotating the
        // key. All future original sources remain owner-readable/writable only.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mut content = String::new();
        (&mut file).take(515).read_to_string(&mut content)?;
        let token = content.trim();
        if token.len() < 32
            || token.len() > 512
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            bail!("secret source must contain 32 to 512 non-whitespace ASCII characters");
        }
        Ok(Some(token.to_owned()))
    }
    pub(super) fn validate_existing(directory: &fs::File, role: &str) -> Result<()> {
        validate_existing_bounded(directory, role, 514)
    }
    pub(super) fn validate_existing_bounded(
        directory: &fs::File,
        role: &str,
        limit: u64,
    ) -> Result<()> {
        if let Some(file) = open_existing(directory, role, limit)? {
            let mode = file.metadata()?.permissions().mode() & 0o7777;
            if ![0o444, 0o600].contains(&mode) {
                bail!("mounted secret projection has unexpected permissions");
            }
        }
        Ok(())
    }
    pub(super) fn publish(directory: &fs::File, role: &str, token: &str) -> Result<()> {
        let temporary = CString::new(format!(".{role}-{}.tmp", uuid::Uuid::new_v4()))?;
        let target = CString::new(role)?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot create private secret projection");
        }
        let result = (|| -> Result<()> {
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            writeln!(file, "{token}")?;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
            file.sync_all()?;
            if unsafe {
                libc::renameat(
                    directory.as_raw_fd(),
                    temporary.as_ptr(),
                    directory.as_raw_fd(),
                    target.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("cannot atomically publish secret projection");
            }
            directory.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            unsafe {
                libc::unlinkat(directory.as_raw_fd(), temporary.as_ptr(), 0);
            }
        }
        result
    }
    pub(super) fn remove_optional(directory: &fs::File, role: &str) -> Result<()> {
        let target = CString::new(role)?;
        if unsafe { libc::unlinkat(directory.as_raw_fd(), target.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOENT) {
                return Err(error.into());
            }
        }
        Ok(())
    }
}
fn preflight_build_inputs(source: &Path) -> Result<()> {
    const DIRECTORIES: &[&str] = &[
        "images",
        "src",
        "src/bin",
        "front",
        "front/src",
        "front/public",
        "policies",
    ];
    const FILES: &[&str] = &[
        "images/control.Dockerfile",
        "images/worker.Dockerfile",
        ".dockerignore",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "LICENSE",
        "src/main.rs",
        "src/lib.rs",
        "src/bin/ai-guard-provider.rs",
        "front/package.json",
        "front/package-lock.json",
        "front/tsconfig.json",
        "front/vite.config.ts",
        "front/index.html",
        "front/src/main.ts",
        "front/src/style.css",
        "front/public/favicon.svg",
        "policies/default.json",
    ];
    // Structural precheck, run on the selected source and again on its prepared
    // copy. source_snapshot owns the bounded reads and the content binding.
    for (paths, directory) in [(DIRECTORIES, true), (FILES, false)] {
        for relative in paths {
            let metadata = fs::symlink_metadata(source.join(relative))
                .map_err(|_| anyhow::anyhow!("required build input is unavailable: {relative}"))?;
            if metadata.file_type().is_symlink() {
                bail!("required build input must not be a symbolic link: {relative}");
            }
            let valid = if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            };
            if !valid {
                let kind = if directory {
                    "directory"
                } else {
                    "regular file"
                };
                bail!("required build input must be a {kind}: {relative}");
            }
        }
    }
    Ok(())
}

pub fn validate_provider_version(version: &str) -> Result<()> {
    let exact = regex::Regex::new(
        r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?(?:\+[0-9A-Za-z.-]+)?$",
    )?;
    if version.len() > 100 || !exact.is_match(version) {
        bail!(
            "provider versions must be exact semantic versions; latest, ranges, and shell syntax are forbidden"
        );
    }
    Ok(())
}
async fn compose(
    runtime: &OperatorRuntime,
    prepared: &source_snapshot::PreparedSource,
    config: &crate::control_fs::Directory,
    stack_name: &str,
    (gateway_port, dashboard_port): (u16, u16),
    control_image_id: Option<&str>,
    action: &[&str],
) -> Result<crate::runtime::Capture> {
    config.revalidate()?;
    let mut args = vec!["compose".into(), "--project-name".into(), stack_name.into()];
    args.extend(action.iter().map(|s| s.to_string()));
    let command = prepared.compose_command(&args)?;
    let config_path = config
        .path()
        .to_str()
        .context("configuration path must be UTF-8")?;
    // The ports reach Compose only when they differ from the defaults of the shipped files, so that
    // the usual command carries exactly the environment it always had.
    let gateway_port_text = gateway_port.to_string();
    let dashboard_port_text = dashboard_port.to_string();
    let mut environment = vec![("AGENTSANDBOX_CONFIG_DIR", config_path)];
    if let Some(image) = control_image_id {
        environment.push((COMPOSE_CONTROL_IMAGE_ENV, image));
    }
    if gateway_port != DEFAULT_GATEWAY_PORT {
        environment.push((COMPOSE_GATEWAY_PORT_ENV, gateway_port_text.as_str()));
    }
    if dashboard_port != DEFAULT_DASHBOARD_PORT {
        environment.push((COMPOSE_DASHBOARD_PORT_ENV, dashboard_port_text.as_str()));
    }
    runtime
        .consume_prepared(
            command,
            Duration::from_secs(180),
            &environment,
            Some(config),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn provider_status_exposes_launch_only_mediation_metadata() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let config_dir = root.join(".agentsandbox");
        let env_file = root.join("private-provider.env");
        initialize_provider_references(&config_dir, &env_file).unwrap();

        let status = provider_status(&config_dir, None).unwrap();
        assert_eq!(status["version"], 1);
        assert_eq!(status["status"], "configured");
        assert_eq!(
            status["mediation"],
            serde_json::json!({"scope": "launch_only", "tool_decision_channel": false})
        );
        assert!(!status.to_string().contains("private-provider.env"));
    }

    #[test]
    fn a_stack_name_is_a_bounded_lowercase_compose_project_name() {
        for accepted in ["agentsandbox", "qa-1", "a_b", "0stack", &"a".repeat(63)] {
            assert_eq!(parse_stack_name(accepted).as_deref(), Ok(accepted));
        }
        for refused in [
            "",
            "-lead",
            "_lead",
            "Upper",
            "with space",
            "dot.ted",
            "slash/name",
            "semi;colon",
            "line\nbreak",
            "accentué",
            &"a".repeat(64),
        ] {
            assert!(parse_stack_name(refused).is_err(), "{refused:?}");
        }
    }

    #[cfg(unix)]
    mod readiness {
        use super::*;
        use crate::{
            api::{GatewayState, dashboard_router, gateway_router},
            audit::Store,
            policy::Policy,
            redaction::Redactor,
        };
        use std::{os::unix::fs::PermissionsExt, sync::Arc};

        async fn local_server(
            servers: &mut tokio::task::JoinSet<()>,
            router: axum::Router,
        ) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            servers.spawn(async move { axum::serve(listener, router).await.unwrap() });
            origin
        }

        #[tokio::test]
        async fn technical_viewer_and_healthy_legacy_services_cannot_confirm_native_startup() {
            let temp = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let viewer = "test-viewer-credential-only-for-readiness";
            let runner = "test-runner-credential-only-for-readiness";
            let redactor = Redactor::new(vec![runner.into(), viewer.into()]);
            let store = Arc::new(
                Store::open(&temp.path().join("audit.sqlite"), redactor.clone(), 100).unwrap(),
            );
            let mut servers = tokio::task::JoinSet::new();
            let gateway = local_server(
                &mut servers,
                gateway_router(GatewayState::new(
                    store,
                    runner.into(),
                    viewer.into(),
                    Policy::default(),
                    None,
                    redactor,
                )),
            )
            .await;
            let dashboard = local_server(
                &mut servers,
                dashboard_router(&gateway, viewer.into(), temp.path().join("front")).unwrap(),
            )
            .await;
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            for origin in [&gateway, &dashboard] {
                assert!(
                    client
                        .get(format!("{origin}/healthz"))
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .is_success()
                );
            }
            let failure = wait_for_operator_access(
                &gateway,
                &dashboard,
                viewer,
                uuid::Uuid::new_v4(),
                Duration::from_millis(500),
            )
            .await
            .unwrap_err();
            assert!(!format!("{failure:#}").contains(viewer));
            servers.shutdown().await;
        }
    }
}
