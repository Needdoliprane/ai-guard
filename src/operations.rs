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
pub(crate) mod fresh_owned_sqlite;
#[cfg(unix)]
pub mod native_compose;
#[cfg(all(test, unix))]
mod owned_enrollment_support;
#[cfg(unix)]
mod session_targets;
mod source_snapshot;
pub use broker_run::RunCommand;
#[cfg(unix)]
#[doc(hidden)]
pub use fresh_owned_sqlite::{
    FreshOwnedSqliteInstallation, InitialOwnedOperator, InitialOwnedOperatorFiles,
    initialize_fresh_owned_sqlite, initialize_fresh_owned_sqlite_with_profile,
};
#[cfg(all(test, unix))]
pub(crate) use owned_enrollment_support::{backup_owned_tenant_store, owned_enrollment_request};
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
    /// Create isolated private control configuration directories.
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
    /// Submit a batch execution through an owned broker (--broker-root, --broker-config, or --broker-selection required in V1).
    Run(Box<RunCommand>),
    /// Removed in V1; use `agentsandbox broker status` or the control plane.
    #[command(hide = true)]
    WorkerStatus {
        #[arg(long)]
        session: uuid::Uuid,
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:8787")]
        gateway: String,
    },
    /// Removed in V1; manage executions through an owned broker.
    #[command(hide = true)]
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
    /// Removed in V1; use `agentsandbox broker cancel`.
    #[command(hide = true)]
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
    /// Removed in V1; use `agentsandbox broker export`.
    #[command(hide = true)]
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
    /// Ask the gateway to verify the tenant audit hash chain using a nominative operator credential.
    VerifyAudit {
        #[arg(long, default_value = ".agentsandbox")]
        config_dir: PathBuf,
        /// Private nominative operator credential file with ReadTenantMetadata.
        #[arg(long, value_name = "FILE")]
        credential_file: Option<PathBuf>,
        /// Explicit administration context identifier when the operator holds multiple contexts.
        #[arg(long)]
        context: Option<String>,
        /// Removed legacy shared viewer token flag (explicitly refused).
        #[arg(long, value_name = "FILE", hide = true)]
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
    /// Validate the allowed release archive layout without extracting it.
    /// Compare a trusted SHA-256 digest to verify exact archive bytes.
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
                "Configuration ready at {}. Private control directories are prepared; no shared runner/viewer tokens were created.",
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
                        let safe_model = crate::redaction::Redactor::new(vec![]).text(model);
                        println!("Model {safe_model}");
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
                let existing = crate::control_fs::Directory::open_existing(
                    &crate::control_fs::absolute_path(&config_dir)?,
                )
                .context(
                    "native configuration unavailable; choose an existing installation or explicitly initialize a new one",
                )?;
                let native = existing.open_existing_child("native-local").context(
                    "no native installation has been prepared for this configuration; use up --initialize-new --initial-operator-name NAME --initial-operator-organization ORGANIZATION on a new project and volume",
                )?;
                native.read_private_file("request.json", 4096)?;
                native.read_private_file("credential", 128)?;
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
            let safe_stack = crate::redaction::Redactor::new(vec![]).text(&stack_name);
            println!(
                "Stack: {safe_stack}\nGateway: {gateway}\nDashboard: {dashboard}\nLocal human credential file: {}",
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
            let safe_stack = crate::redaction::Redactor::new(vec![]).text(&stack_name);
            println!(
                "Control-plane stack {safe_stack} stopped. Audit and session volumes retained."
            );
        }
        OperatorCommand::Run(command) => command.execute().await?,
        OperatorCommand::WorkerStatus {
            session,
            config_dir,
            gateway,
        } => {
            let _ = runner::worker_status(session, &config_dir, &gateway).await?;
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
            let _ = runner::resume_worker_with_mode(
                session,
                &config_dir,
                &gateway,
                wait_seconds,
                runtime_program.as_deref(),
                adopt_runtime_program,
                interactive,
            )
            .await?;
        }
        OperatorCommand::WorkerStop {
            runtime_program,
            adopt_runtime_program,
            session,
            config_dir,
            gateway,
        } => {
            let _ = runner::stop_worker_with_program(
                session,
                &config_dir,
                &gateway,
                runtime_program.as_deref(),
                adopt_runtime_program,
            )
            .await?;
        }
        OperatorCommand::ExportWorkspace {
            runtime_program,
            adopt_runtime_program,
            session,
            output,
            config_dir,
            gateway,
        } => {
            let _ = runner::export_workspace_with_program(
                session,
                output,
                &config_dir,
                &gateway,
                runtime_program.as_deref(),
                adopt_runtime_program,
            )
            .await?;
        }
        OperatorCommand::VerifyAudit {
            config_dir: _,
            credential_file,
            context,
            viewer_token_file,
            gateway,
            checkpoint_dir,
            anchor,
            data,
            archive_dir,
        } => {
            use crate::audit::retention::{OwnedAuditIntegrity, verify_archive_chain};
            use crate::identity::HumanCapabilityV1;
            use serde::Deserialize;

            anyhow::ensure!(
                viewer_token_file.is_none(),
                "--viewer-token-file is removed: shared viewer technical tokens are forbidden; authenticate with a nominative operator --credential-file holding ReadTenantMetadata"
            );
            let credential_file = credential_file.context(
                "--credential-file is required: verify-audit authenticates with a nominative operator credential holding ReadTenantMetadata",
            )?;
            let token = runner::read_token(&credential_file)?;
            let client = AuditClient::new(&gateway, &token)?;
            let identity = client.human_identity().await?;
            let selected = AuditClient::select_admin_context(
                &identity,
                None,
                context.as_deref(),
                &[HumanCapabilityV1::ReadTenantMetadata],
            )?;
            let answer = client
                .get_json_with_context("api/v1/human/admin/integrity", &selected.id)
                .await?;
            let report = OwnedAuditIntegrity::deserialize(&answer)
                .context("the gateway reported an invalid owned audit")?;
            let (tenant, ledger) = report.checked_retention()?;
            anyhow::ensure!(
                i64::try_from(ledger.segment_list.len())? == ledger.segments,
                "the gateway ledger does not list every segment"
            );
            let rendered = serde_json::to_string_pretty(&report)?;
            anyhow::ensure!(
                !rendered.contains(&token),
                "audit integrity report unexpectedly exposed credential material"
            );
            println!("{rendered}");
            if !report.is_valid() {
                bail!("audit chain verification failed");
            }
            if ledger.segments > 0 || !archive_dir.is_empty() {
                let archive_report = verify_archive_chain(tenant, ledger, &archive_dir);
                println!("{}", serde_json::to_string_pretty(&archive_report)?);
                if archive_report.verdict != "verified" {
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
                verify_gateway_checkpoint_linkage(
                    tenant,
                    report.event_count(),
                    report.head_hash(),
                    data.as_deref(),
                    &signed.stdout,
                )?;
            }
        }
        OperatorCommand::Release { command } => source_snapshot::release(command).await?,
    }
    Ok(())
}

/// Link the gateway's unkeyed audit integrity report to the offline signed
/// checkpoint verification report (`CDX-GUARD-021`). Fails closed on tenant
/// scope mismatch, missing `--data` database comparison, rollback behind the
/// signed checkpoint, or head-hash divergence between gateway and database.
fn verify_gateway_checkpoint_linkage(
    gateway_tenant: &str,
    gateway_event_count: u64,
    gateway_head_hash: &str,
    data_path: Option<&Path>,
    signed_stdout: &str,
) -> Result<()> {
    let signed_report: serde_json::Value = serde_json::from_str(signed_stdout)
        .context("signed audit checkpoint report is not valid JSON")?;
    let checkpoint_tenant = signed_report
        .get("scope")
        .and_then(|s| s.get("tenant_id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("signed audit checkpoint report is missing scope.tenant_id")
        })?;
    anyhow::ensure!(
        checkpoint_tenant == gateway_tenant,
        "signed audit checkpoint scope mismatch: gateway tenant '{gateway_tenant}' != checkpoint tenant '{checkpoint_tenant}'"
    );
    if let Some(head) = signed_report.get("head").filter(|v| !v.is_null()) {
        let cp_count = head
            .get("event_count")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("signed checkpoint head missing event_count"))?;
        let cp_hash = head
            .get("head_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("signed checkpoint head missing head_hash"))?;
        anyhow::ensure!(
            gateway_event_count >= cp_count,
            "gateway audit head ({gateway_event_count}) is behind the signed checkpoint head ({cp_count})"
        );
        if gateway_event_count == cp_count {
            anyhow::ensure!(
                gateway_head_hash == cp_hash,
                "gateway audit head hash diverges from signed checkpoint head at event_count={cp_count}"
            );
        }
    }
    let db = signed_report.get("database").ok_or_else(|| {
        anyhow::anyhow!("signed audit checkpoint report is missing database comparison")
    })?;
    let compared = db
        .get("compared")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    anyhow::ensure!(
        compared,
        "signed audit checkpoint verification via verify-audit requires --data so the queried gateway head is linked to the verified database"
    );
    let extends = db
        .get("extends_checkpoint")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    anyhow::ensure!(
        extends,
        "compared audit database does not extend the verified signed checkpoint"
    );
    let db_event_count = db
        .get("event_count")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            anyhow::anyhow!("signed checkpoint database comparison missing event_count")
        })?;
    let db_head_hash = db
        .get("head_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            anyhow::anyhow!("signed checkpoint database comparison missing head_hash")
        })?;
    anyhow::ensure!(
        db_event_count >= gateway_event_count,
        "compared audit database ({db_event_count} events) is behind the queried gateway head ({gateway_event_count} events)"
    );
    if db_event_count == gateway_event_count {
        anyhow::ensure!(
            db_head_hash == gateway_head_hash,
            "compared audit database head hash diverges from the queried gateway head at event_count={gateway_event_count}"
        );
    } else if let Some(path) = data_path {
        let conn = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .context("cannot open --data database read-only to confirm gateway head linkage")?;
        let seq = i64::try_from(gateway_event_count)
            .context("gateway event_count exceeds SQLite i64 range")?;
        let db_hash_at_gateway: Option<String> = conn
            .query_row(
                "SELECT hash FROM events WHERE seq = ?1",
                rusqlite::params![seq],
                |row| row.get(0),
            )
            .ok();
        anyhow::ensure!(
            db_hash_at_gateway.as_deref() == Some(gateway_head_hash),
            "compared audit database does not contain the queried gateway head hash at seq={seq}"
        );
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
    let jev = secret_projections::source(&sources, "jev", false)?;
    let mut source_files = Vec::new();
    if let Some(value) = jev.as_deref() {
        let source = sources_guard.read_private_file("jev", 514)?;
        anyhow::ensure!(
            std::str::from_utf8(source.bytes())?.trim() == value,
            "control secret source changed during initialization; existing values were preserved"
        );
        source_files.push(source);
    }
    secret_projections::validate_existing(&projected, "jev")?;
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
        "front/src/styles",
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
        "NOTICE",
        "src/main.rs",
        "src/lib.rs",
        "src/bin/ai-guard-provider.rs",
        "front/package.json",
        "front/package-lock.json",
        "front/tsconfig.json",
        "front/vite.config.ts",
        "front/index.html",
        "front/src/main.tsx",
        "front/src/styles/app.css",
        "front/public/favicon.svg",
        "front/public/favicon.ico",
        "front/public/apple-touch-icon.png",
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

    #[test]
    fn cdx_guard_021_checkpoint_linkage_rejects_wrong_tenant_missing_data_and_divergent_head() {
        let head_hash = "a".repeat(64);
        let other_hash = "b".repeat(64);
        let valid_report = serde_json::json!({
            "scope": { "tenant_id": "tenant-a", "namespace_uuid": "00000000-0000-4000-8000-000000000001" },
            "head": { "event_count": 5, "head_hash": head_hash },
            "database": { "compared": true, "extends_checkpoint": true, "event_count": 5, "head_hash": head_hash }
        })
        .to_string();
        verify_gateway_checkpoint_linkage("tenant-a", 5, &head_hash, None, &valid_report)
            .expect("matching tenant, checkpoint, and compared database must succeed");

        // Wrong tenant scope -> refused.
        let err = verify_gateway_checkpoint_linkage("tenant-b", 5, &head_hash, None, &valid_report)
            .unwrap_err();
        assert!(err.to_string().contains("scope mismatch"), "{err:#}");

        // Missing --data comparison -> refused.
        let no_data = serde_json::json!({
            "scope": { "tenant_id": "tenant-a" },
            "head": { "event_count": 5, "head_hash": head_hash },
            "database": { "compared": false }
        })
        .to_string();
        let err = verify_gateway_checkpoint_linkage("tenant-a", 5, &head_hash, None, &no_data)
            .unwrap_err();
        assert!(err.to_string().contains("requires --data"), "{err:#}");

        // Divergent database head hash at same event_count -> refused.
        let err =
            verify_gateway_checkpoint_linkage("tenant-a", 5, &other_hash, None, &valid_report)
                .unwrap_err();
        assert!(err.to_string().contains("diverges"), "{err:#}");

        // Gateway behind signed checkpoint -> refused.
        let err = verify_gateway_checkpoint_linkage("tenant-a", 4, &head_hash, None, &valid_report)
            .unwrap_err();
        assert!(err.to_string().contains("behind"), "{err:#}");
    }
}
