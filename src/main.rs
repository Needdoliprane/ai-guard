use agentsandbox::{
    api::{self, GatewayState, TenantGateway},
    audit::Store,
    control_fs::{Directory, absolute_path},
    gateway_server::GatewayServer,
    jev::{
        DEFAULT_JEV_TIMEOUT_SECONDS, JevBackend, JevClient, JevTrust,
        MAX_LOCAL_JEV_TIMEOUT_SECONDS, RuleCatalog, SelectionSource,
        validate_credential_separation, validate_transport_configuration,
    },
    operations::{self, OperatorCommand},
    policy::Policy,
    redaction::Redactor,
    tenant_store::TenantStore,
};
use anyhow::{Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use futures_util::FutureExt;
use sha2::{Digest, Sha256};
#[cfg(not(unix))]
use std::io::Read;
use std::{
    future::Future,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

mod audit_retention_owned;
mod broker_cli;
mod gateway_config;
mod human_sources_cli;
#[cfg(feature = "mysql-storage")]
mod mysql_prepare_cli;
#[cfg(all(test, unix))]
#[path = "operations/owned_enrollment_support.rs"]
mod owned_enrollment_support;

#[derive(Parser)]
#[command(
    name = "agentsandbox",
    version,
    about = "Sandbox Docker/Podman et supervision locale — Rust + TypeScript"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Print static local build identity without opening configuration or data.
    Version {
        #[arg(long)]
        json: bool,
    },
    /// Explicit durable local broker, jobs and controlled exports.
    Broker(broker_cli::BrokerArgs),
    /// Named local accounts, authorized human reads and filtered audit export.
    Human(agentsandbox::identity_cli::HumanArgs),
    /// Initialize private owned human sources and maintain broker identity.
    HumanSources(human_sources_cli::HumanSourcesArgs),
    /// Publish or verify the same fresh owned MySQL audit format.
    ///
    /// Use a dedicated schema and keep other writers and schema administration
    /// off the target. After a lost receipt, repeat the same request with
    /// --verify-only. Preserve the target if verification is refused.
    #[cfg(feature = "mysql-storage")]
    PrepareMysqlOwned(mysql_prepare_cli::PrepareMysqlOwnedArgs),
    /// Prepare or recover a new private local OIDC installation offline.
    Setup(agentsandbox::setup::SetupArgs),
    /// Prepare, record and resume private workload credential operations.
    Workload(agentsandbox::workload_cli::WorkloadArgs),
    /// Inspect an explicitly configured Kubernetes authority without admitting workers.
    Kubernetes(agentsandbox::kubernetes_cli::KubernetesArgs),
    #[command(name = "__broker-enforcer", hide = true)]
    InternalBrokerEnforcer {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        max_slots: u32,
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=1024))]
        max_recovery_stop_owners: u32,
        #[arg(long)]
        recovery_only: bool,
        #[arg(long, conflicts_with_all = ["recovery_only", "full3_existing"], requires_all = ["role_name", "installation_id"])]
        full3_fresh: bool,
        #[arg(long, conflicts_with = "recovery_only")]
        full3_existing: bool,
        #[arg(long, conflicts_with_all = ["recovery_only", "full3_fresh", "full3_existing"], requires = "role_name")]
        legacy_fresh: bool,
        #[arg(long)]
        role_name: Option<String>,
        #[arg(long, requires = "full3_fresh")]
        installation_id: Option<uuid::Uuid>,
    },
    /// Collecteur d'audit et moteur de décisions ; normalement lancé dans un conteneur.
    Gateway(Box<GatewayArgs>),
    /// Serveur de l'IHM et proxy strictement en lecture seule.
    Dashboard(DashboardArgs),
    /// Relais de confiance sans secrets vers les deux services internes.
    Ingress(IngressArgs),
    /// Fixed-destination single-listener HTTP relay without control routes.
    HttpRelay(HttpRelayArgs),
    /// Isolated model TLS transport; fixed model:8080 upstream, no control credentials.
    ModelIngress(ModelIngressArgs),
    /// Provision local TLS volumes explicitly, without starting model/gateway.
    ModelTls(agentsandbox::model_tls::ModelTlsArgs),
    #[command(name = "__model-tls-import", hide = true)]
    InternalModelTlsImport,
    /// Offline audit retention: install, plan, apply, verify and export archives.
    AuditRetention(agentsandbox::audit::retention::cli::AuditRetentionArgs),
    /// Verified backup of a native tenant Store: create, then verify offline.
    AuditBackup(agentsandbox::audit::retention::cli::AuditBackupArgs),
    /// Sonde de santé sans secret, utilisable par le runtime.
    Healthcheck {
        #[arg(long, required = true)]
        url: Vec<String>,
        /// Explicit public CA bundle, valid only when every destination is HTTPS.
        #[arg(long)]
        ca_file: Option<PathBuf>,
    },
    #[command(flatten)]
    Operator(OperatorCommand),
}
#[derive(Args)]
struct GatewayArgs {
    /// Require the exact native volume identity retained by the local Compose operator.
    #[arg(long, requires = "human_sources_manifest")]
    require_native_compose_binding: bool,
    /// Explicit human source protocol; legacy preserves the existing gateway.
    #[arg(long,value_parser=["legacy","owned_sources"])]
    human_source_mode: Option<String>,
    /// Existing private closure manifest; never creates or migrates a source.
    #[arg(long, requires = "tenants_file")]
    human_sources_manifest: Option<PathBuf>,
    /// Removed legacy technical credential envelope flag (explicitly refused).
    #[arg(long, hide = true)]
    human_credentials_envelope: Option<PathBuf>,
    /// Independent positive revision of the retained public control configuration.
    #[arg(long, requires = "human_sources_manifest")]
    human_control_config_revision: Option<u64>,
    /// Independent positive closure revision; distinct from OIDC mapping.revision String.
    #[arg(long,requires_all=["human_sources_manifest","oidc_config"])]
    human_oidc_mapping_revision: Option<u64>,
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// Private gateway-root control listener; /control also remains on --listen.
    #[arg(long)]
    control_listen: Option<SocketAddr>,
    #[arg(long)]
    container_listen: bool,
    /// Versioned registry of tenant database and credential file references.
    #[arg(long, conflicts_with_all = ["data", "runner_token_file", "viewer_token_file", "worker_limit", "worker_cpu_millis", "worker_memory_bytes", "worker_max_seconds"])]
    tenants_file: Option<PathBuf>,
    /// Private, versioned audit budgets for the local tenant; never resets usage.
    #[arg(long, conflicts_with = "tenants_file")]
    audit_capacity_file: Option<PathBuf>,
    /// Private workload audit budgets; preserve control/identity reserves and cumulative usage.
    #[arg(long, conflicts_with = "tenants_file")]
    workload_audit_file: Option<PathBuf>,
    /// Private relay retention budgets for the local tenant; never deletes retained content.
    #[arg(long, conflicts_with = "tenants_file")]
    relay_retention_file: Option<PathBuf>,
    /// Private operator egress policy of the local tenant (exact name:port
    /// destinations, grantable class, grant ceiling). Absent means deny all.
    #[arg(long, conflicts_with = "tenants_file")]
    egress_policy_file: Option<PathBuf>,
    /// Explicit private OIDC gateway configuration; absent means no SSO/IdP calls.
    #[arg(long)]
    oidc_config: Option<PathBuf>,
    /// Initialize an exclusively new operator-private authentication audit.
    #[arg(long, requires = "oidc_config")]
    initialize_oidc_audit: bool,
    #[arg(long, default_value = ".agentsandbox/audit.sqlite")]
    data: PathBuf,
    /// Removed legacy shared runner token flag (explicitly refused).
    #[arg(long, hide = true)]
    runner_token_file: Option<PathBuf>,
    /// Removed legacy shared viewer token flag (explicitly refused).
    #[arg(long, hide = true)]
    viewer_token_file: Option<PathBuf>,
    #[arg(long, default_value = "policies/default.json")]
    policy: PathBuf,
    #[arg(long, default_value = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG)]
    max_events: u64,
    /// Payload byte cap of each SQLite tenant store, 256 MiB to 2 GiB. A larger
    /// cap lengthens every full validation; MySQL keeps 256 MiB.
    #[arg(long, default_value_t = agentsandbox::audit::DEFAULT_PHYSICAL_BYTES)]
    audit_max_bytes: u64,
    /// Create only new supervised stores, with private verified schema2 backups.
    #[arg(long, value_name = "BACKUP_ROOT")]
    initialize_supervised_stores: Option<PathBuf>,
    #[arg(long, default_value_t = 3)]
    worker_limit: u32,
    #[arg(long, default_value_t = 6000)]
    worker_cpu_millis: u32,
    #[arg(long, default_value_t = 3 * 1024 * 1024 * 1024)]
    worker_memory_bytes: u64,
    #[arg(long, default_value_t = 3600)]
    worker_max_seconds: u32,
    /// Decision veto: typesafe, rust-rules or local-openai. JEV_BACKEND is the fallback.
    #[arg(long)]
    jev_backend: Option<String>,
    #[arg(long, env = "JEV_URL")]
    jev_url: Option<String>,
    #[arg(long, env = "JEV_API_KEY_FILE")]
    jev_key_file: Option<PathBuf>,
    #[arg(long, env = "JEV_MODEL")]
    jev_model: Option<String>,
    /// TypeSafe confidence threshold (default 0.85); invalid for other backends.
    #[arg(long)]
    jev_min_confidence: Option<f64>,
    #[arg(long)]
    jev_allow_local_http: bool,
    /// Local compatible OpenAI chat URL; HTTP requires explicit loopback permission.
    #[arg(long)]
    jev_local_url: Option<String>,
    #[arg(long)]
    jev_local_model: Option<String>,
    /// Total request deadline in seconds for local-openai only (default 5).
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=MAX_LOCAL_JEV_TIMEOUT_SECONDS))]
    jev_local_timeout_seconds: Option<u64>,
    /// Optional local inference credential, separate from every control role.
    #[arg(long)]
    jev_local_key_file: Option<PathBuf>,
    /// Version 1 exact argv catalogue in an existing private file; otherwise built-in.
    #[arg(long)]
    jev_rules_catalog: Option<PathBuf>,
    /// Explicit public CA bundle; replaces embedded roots for this backend only.
    #[arg(long, env = "JEV_CA_FILE", hide_env_values = true)]
    jev_ca_file: Option<PathBuf>,
}

#[derive(Clone, Copy)]
enum SelectedJev {
    Disabled,
    TypeSafe(SelectionSource),
    RustRules(SelectionSource),
    Local(SelectionSource),
}

/// Pure selection validation precedes opening any credential or making any request.
fn select_jev(args: &GatewayArgs, environment: Option<&str>) -> Result<SelectedJev> {
    let selection = args
        .jev_backend
        .as_deref()
        .map(|value| (value, SelectionSource::Cli))
        .or_else(|| environment.map(|value| (value, SelectionSource::Environment)));
    let typesafe = args.jev_url.is_some()
        || args.jev_key_file.is_some()
        || args.jev_model.is_some()
        || args.jev_min_confidence.is_some();
    let local = args.jev_local_url.is_some()
        || args.jev_local_model.is_some()
        || args.jev_local_timeout_seconds.is_some()
        || args.jev_local_key_file.is_some();
    let selected = match selection {
        Some(("typesafe", source)) => SelectedJev::TypeSafe(source),
        Some(("rust-rules", source)) => SelectedJev::RustRules(source),
        Some(("local-openai", source)) => SelectedJev::Local(source),
        Some(_) => anyhow::bail!("Invalid Jev backend selection"),
        None if args.jev_url.is_some() => SelectedJev::TypeSafe(SelectionSource::Legacy),
        None => SelectedJev::Disabled,
    };
    let valid = match selected {
        SelectedJev::Disabled => {
            !typesafe
                && !local
                && args.jev_rules_catalog.is_none()
                && !args.jev_allow_local_http
                && args.jev_ca_file.is_none()
        }
        SelectedJev::TypeSafe(_) => {
            !local
                && args.jev_rules_catalog.is_none()
                && args.jev_url.is_some()
                && args.jev_key_file.is_some()
                && args.jev_model.is_some()
                && args
                    .jev_min_confidence
                    .is_none_or(|value| (0.0..=1.0).contains(&value))
        }
        SelectedJev::RustRules(_) => {
            !typesafe && !local && !args.jev_allow_local_http && args.jev_ca_file.is_none()
        }
        SelectedJev::Local(_) => {
            !typesafe
                && args.jev_rules_catalog.is_none()
                && args.jev_local_url.is_some()
                && args.jev_local_model.is_some()
        }
    };
    anyhow::ensure!(
        valid,
        "Incomplete or mixed Jev backend configuration; use only the selected backend's options"
    );
    Ok(selected)
}

/// No credential file, tenant registry, audit database or network is opened here.
fn preflight_jev(args: &GatewayArgs, selected: SelectedJev) -> Result<JevTrust> {
    let trust = args
        .jev_ca_file
        .as_deref()
        .map(JevTrust::from_ca_file)
        .transpose()?
        .unwrap_or_default();
    let configuration = match selected {
        SelectedJev::TypeSafe(_) => Some((args.jev_url.as_deref(), args.jev_model.as_deref())),
        SelectedJev::Local(_) => Some((
            args.jev_local_url.as_deref(),
            args.jev_local_model.as_deref(),
        )),
        SelectedJev::Disabled | SelectedJev::RustRules(_) => None,
    };
    if let Some((endpoint, model)) = configuration {
        let model = model.context("Jev requested model required")?;
        anyhow::ensure!(
            !model.trim().is_empty() && model.len() <= 128 && !model.chars().any(char::is_control),
            "Jev configuration is invalid"
        );
        validate_transport_configuration(
            endpoint.context("Jev URL required")?,
            args.jev_allow_local_http,
            &trust,
        )?;
    }
    Ok(trust)
}
#[derive(Args)]
struct DashboardArgs {
    /// Trusted presentation profile; the gateway enforces authority separately.
    #[arg(long,default_value="owned_sources",value_parser=["legacy","owned_sources"])]
    human_source_mode: String,
    #[arg(long, default_value = "127.0.0.1:4000")]
    listen: SocketAddr,
    #[arg(long)]
    container_listen: bool,
    #[arg(long, default_value = "http://127.0.0.1:8787")]
    upstream: String,
    /// Accept viewer identities of all tenants configured by the gateway.
    #[arg(long, conflicts_with = "viewer_token_file")]
    shared_tenants: bool,
    /// Removed legacy shared viewer token flag (explicitly refused).
    #[arg(long, hide = true)]
    viewer_token_file: Option<PathBuf>,
    #[arg(long, default_value = "front/dist")]
    front_dir: PathBuf,
    /// Enable only the fixed authentication proxy for this exact public origin.
    #[arg(long)]
    oidc_web_origin: Option<String>,
}

#[derive(Args)]
struct IngressArgs {
    #[arg(long, default_value = "127.0.0.1:8787")]
    gateway_listen: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:4000")]
    dashboard_listen: SocketAddr,
    /// Optional dedicated control listener isolated from public gateway connections.
    #[arg(long)]
    control_listen: Option<SocketAddr>,
    #[arg(long)]
    container_listen: bool,
    #[arg(long, default_value = "http://gateway:8787")]
    gateway_upstream: String,
    /// Fixed dedicated gateway control origin, required; never falls back.
    #[arg(long)]
    control_upstream: String,
    #[arg(long, default_value = "http://dashboard:4000")]
    dashboard_upstream: String,
}
#[derive(Args)]
struct HttpRelayArgs {
    #[arg(long)]
    listen: SocketAddr,
    #[arg(long)]
    container_listen: bool,
    /// Fixed HTTP(S) upstream origin; no /control route is exposed.
    #[arg(long)]
    upstream: String,
}
#[derive(Args)]
struct ModelIngressArgs {
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,
    #[arg(long)]
    container_listen: bool,
    #[arg(long)]
    tls_cert_file: PathBuf,
    #[arg(long)]
    tls_key_file: PathBuf,
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = agentsandbox::model_ingress::DEFAULT_MODEL_INGRESS_TIMEOUT_SECONDS,
        value_parser = clap::value_parser!(u64).range(1..=MAX_LOCAL_JEV_TIMEOUT_SECONDS)
    )]
    exchange_timeout_seconds: u64,
}
const MAX_POLICY_BYTES: u64 = 256 * 1024;

#[cfg(unix)]
fn read_token(path: &Path) -> Result<String> {
    let file = agentsandbox::control_fs::PrivateFile::open(&absolute_path(path)?, 1025)
        .context("Impossible de lire le fichier de secret configuré")?;
    agentsandbox::human_authority::private_input::parse_private_token_file(file.bytes())
}

#[cfg(not(unix))]
fn read_token(path: &Path) -> Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .context("Impossible de lire le fichier de secret configuré")?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Le secret doit être un fichier régulier"
    );
    let mut token = String::new();
    file.take(1025).read_to_string(&mut token)?;
    agentsandbox::human_authority::private_input::parse_private_token_file(token.as_bytes())
}

/// Read the gateway policy file using the canonical `control_fs` trusted-projection
/// verifier: ancestor `O_DIRECTORY | O_NOFOLLOW` walk, root-or-euid ownership without
/// group/other writes, leaf `O_NOFOLLOW | O_NONBLOCK`, regular single-link file
/// (`nlink == 1`), filesystem permission + POSIX ACL checks, bounded 256 KiB read,
/// and pre/post-read `(dev, ino, metadata)` revalidation (V07).
#[cfg(unix)]
fn read_trusted_policy_file(path: &Path) -> Result<Vec<u8>> {
    agentsandbox::control_fs::read_trusted_projected_file(path, MAX_POLICY_BYTES)
        .context("Politique locale invalide ou non fiable")
}

#[cfg(not(unix))]
fn read_trusted_policy_file(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .context("Politique locale manquante")?;
    let facts = file.metadata()?;
    anyhow::ensure!(
        facts.is_file() && facts.len() <= MAX_POLICY_BYTES,
        "Politique locale invalide"
    );
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_POLICY_BYTES,
        "Politique locale trop volumineuse"
    );
    Ok(bytes)
}
fn validate_bind(addr: SocketAddr, container: bool) -> Result<()> {
    anyhow::ensure!(
        addr.ip().is_loopback() || container,
        "Écoute non locale refusée ; --container-listen est réservé aux services conteneurisés dont le port hôte est limité à 127.0.0.1"
    );
    Ok(())
}
fn shutdown_signal() -> Result<impl Future<Output = ()> + Send + 'static> {
    #[cfg(unix)]
    {
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .context("Installation du gestionnaire SIGINT impossible")?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("Installation du gestionnaire SIGTERM impossible")?;
        Ok(async move {
            tokio::select! {_ = interrupt.recv()=>{},_ = term.recv()=>{}}
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async {
            let _ = tokio::signal::ctrl_c().await;
        })
    }
}

/// Bound draining after a signal; without a signal the server has no deadline.
/// This helper belongs to the binary: after it returns, main exits and Tokio's
/// runtime teardown terminates any connection tasks still holding stream bodies.
async fn serve_http(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    bounds: agentsandbox::http_listener_bounds::ListenerBounds,
) -> Result<()> {
    let shutdown = shutdown.shared();
    let server_shutdown = shutdown.clone();
    let serving = async move {
        agentsandbox::http_listener_bounds::serve(listener, router, server_shutdown, bounds).await
    };
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => { result?; }
        _ = shutdown => {
            if let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(5), &mut serving).await {
                result?;
            } else {
                eprintln!("Délai de drainage HTTP de 5 secondes atteint ; arrêt du service.");
            }
        }
    }
    Ok(())
}

fn prepare_supervised_backups(root: &Path, credential_files: &[&Path]) -> Result<Directory> {
    let mut credential_directories = Vec::with_capacity(credential_files.len());
    for credential_file in credential_files {
        let path = absolute_path(credential_file)
            .context("supervised backup credential reference is unsafe")?;
        let parent = path
            .parent()
            .context("supervised backup credential reference has no parent")?;
        credential_directories.push(
            Directory::open_existing(parent)
                .context("supervised backup requires private credential directories")?,
        );
    }
    let root = Directory::open_or_create(&absolute_path(root)?)
        .context("supervised backup root is missing or unsafe")?;
    let identity = |path: &Path| -> Result<(u64, u64)> {
        let metadata = std::fs::metadata(path)
            .context("supervised backup credential directory identity is unavailable")?;
        anyhow::ensure!(
            metadata.is_dir(),
            "supervised backup credential directory identity is invalid"
        );
        Ok((metadata.dev(), metadata.ino()))
    };
    root.revalidate()?;
    let root_identity = identity(root.path())?;
    for directory in credential_directories {
        directory.revalidate()?;
        let credential_identity = identity(directory.path())?;
        // Compare directory identities along both validated chains. Lexical
        // paths alone miss ordinary aliases on case-insensitive filesystems.
        for ancestor in root.path().ancestors() {
            anyhow::ensure!(
                identity(ancestor)? != credential_identity,
                "supervised backup root overlaps a configured credential directory"
            );
        }
        for ancestor in directory.path().ancestors() {
            anyhow::ensure!(
                identity(ancestor)? != root_identity,
                "supervised backup root overlaps a configured credential directory"
            );
        }
        directory.revalidate()?;
        root.revalidate()?;
    }
    Ok(root)
}

/// Build the tenant's MySQL Store from its private material. Nothing is read
/// from the database here: the first handshake, the schema, tenant and
/// namespace binding and the audit chain are verified by the gateway state
/// before any listener is bound, with no fallback to another backend.
#[cfg(feature = "mysql-storage")]
fn open_mysql_tenant(
    tenant_id: &str,
    target: &gateway_config::MysqlTarget,
    redactor: &Redactor,
    max_events: u64,
    capacity_policy: Option<agentsandbox::audit::AuditCapacityPolicyV1>,
) -> Result<TenantStore> {
    use agentsandbox::{mysql_storage::audit::MysqlAuditStore, tenant_store::MysqlTenant};
    let mut store = MysqlAuditStore::new(
        target.endpoint(),
        target.credentials(),
        tenant_id,
        target.namespace,
        redactor.union(&Redactor::new(
            std::iter::once(target.password.clone()).collect(),
        )),
        i64::try_from(max_events).context("invalid audit capacity")?,
    )?;
    if let Some(policy) = capacity_policy {
        store = store.with_capacity_policy(policy)?;
    }
    Ok(TenantStore::Mysql(std::sync::Arc::new(MysqlTenant::new(
        store,
        tokio::runtime::Handle::current(),
    ))))
}

fn validate_removed_gateway_flags(args: &GatewayArgs) -> Result<()> {
    anyhow::ensure!(
        args.human_credentials_envelope.is_none(),
        "--human-credentials-envelope is removed: owned sources no longer use technical runner/viewer credential envelopes"
    );
    anyhow::ensure!(
        args.runner_token_file.is_none(),
        "--runner-token-file is removed: shared runner technical tokens are forbidden"
    );
    anyhow::ensure!(
        args.viewer_token_file.is_none(),
        "--viewer-token-file is removed: shared viewer technical tokens are forbidden"
    );
    Ok(())
}

fn validate_dashboard_args(args: &DashboardArgs) -> Result<()> {
    anyhow::ensure!(
        args.viewer_token_file.is_none(),
        "--viewer-token-file is removed: dashboard viewer token login is forbidden; authenticate with a nominative operator identity"
    );
    anyhow::ensure!(
        args.human_source_mode != "owned_sources" || args.shared_tenants,
        "owned human dashboard requires --shared-tenants; no viewer fallback"
    );
    Ok(())
}

fn configured_local_tenant(_args: &GatewayArgs) -> Result<gateway_config::ConfiguredTenant> {
    anyhow::bail!(
        "local shared runner/viewer token mode is removed: configure owned sources with --human-source-mode owned_sources --tenants-file <FILE> --human-sources-manifest <FILE> --human-control-config-revision <N>"
    )
}

#[derive(Default)]
struct GatewaySessionPolicies {
    reservation: Vec<(
        String,
        agentsandbox::control::kubernetes_session::KubernetesSessionReservationPolicyV2,
    )>,
    recovery: Vec<(
        String,
        agentsandbox::control::kubernetes_session::KubernetesSessionRecoveryPolicyV2,
    )>,
    control_recovery: Vec<(
        String,
        agentsandbox::control::kubernetes_session::KubernetesSessionControlRecoveryPolicyV2,
    )>,
    effect: Vec<(
        String,
        agentsandbox::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2,
    )>,
}

async fn serve_owned_human_gateway(
    args: &GatewayArgs,
    tenants: Vec<gateway_config::ConfiguredTenant>,
    policy: Policy,
    jev: Option<JevBackend>,
    redactor: Redactor,
) -> Result<()> {
    let prepared = gateway_config::human_sources::resolve_owned_gateway_sources(
        args.human_sources_manifest
            .as_deref()
            .context("owned human manifest required")?,
        args.tenants_file
            .as_deref()
            .context("owned human tenant configuration required")?,
        args.oidc_config.as_deref(),
        &tenants,
        args.max_events,
        args.human_control_config_revision
            .context("explicit owned human control configuration revision required")?,
        args.human_oidc_mapping_revision,
        redactor.clone(),
    )?
    .open_owned_gateway(args.require_native_compose_binding)?;
    serve_prepared_owned_human_gateway(args, tenants, prepared, policy, jev, redactor).await
}

async fn serve_prepared_owned_human_gateway(
    args: &GatewayArgs,
    tenants: Vec<gateway_config::ConfiguredTenant>,
    prepared: gateway_config::human_sources::OwnedGatewaySources,
    policy: Policy,
    jev: Option<JevBackend>,
    redactor: Redactor,
) -> Result<()> {
    let policies = GatewaySessionPolicies::from_tenants(&tenants);
    let mysql_tenants = tenants
        .iter()
        .filter(|tenant| tenant.storage.is_owned_mysql())
        .map(|tenant| tenant.tenant_id.clone())
        .collect::<Vec<_>>();
    let mut state = GatewayState::for_owned_human_sources(prepared.bundle, policy, jev, redactor)?;
    // Construction reserves cleanup before any later fallible builder/bind.
    let server = GatewayServer::new_owned(
        state.control_recovery_retirement(),
        state
            .human_retirement()
            .context("owned human cleanup handle required")?,
    )?;
    let quotas = tenants
        .iter()
        .map(|tenant| (tenant.tenant_id.clone(), tenant.worker_quota.clone()))
        .collect();
    let held = tenants
        .iter()
        .filter_map(|tenant| {
            tenant
                .held_create_policy
                .clone()
                .map(|policy| (tenant.tenant_id.clone(), policy))
        })
        .collect();
    state = policies.apply(
        state
            .with_worker_quotas(quotas)?
            .with_kubernetes_held_create_policies(held)?,
    )?;
    let control = args
        .control_listen
        .map(|address| (address, api::gateway_control_router(state.clone())));
    let router = api::gateway_router(state);
    server.serve((args.listen,router),control,shutdown_signal()?,move |listen,_|{
        eprintln!("Gateway {} — owned human sources; identity/resources adopted; remaining modern routes closed",listen);
        for tenant in &mysql_tenants {
            eprintln!("Tenant {tenant} — owned MySQL source opened; runner/viewer routes closed (no technical credential); human routes closed until MySQL human reads");
        }
        Ok(())
    }).await
}

impl GatewaySessionPolicies {
    fn from_tenants(tenants: &[gateway_config::ConfiguredTenant]) -> Self {
        let mut policies = Self::default();
        for tenant in tenants {
            if let Some(policy) = &tenant.session_reservation_policy {
                policies
                    .reservation
                    .push((tenant.tenant_id.clone(), policy.clone()));
            }
            if let Some(policy) = &tenant.session_recovery_policy {
                policies
                    .recovery
                    .push((tenant.tenant_id.clone(), policy.clone()));
            }
            if let Some(policy) = &tenant.session_control_recovery_policy {
                policies
                    .control_recovery
                    .push((tenant.tenant_id.clone(), policy.clone()));
            }
            if let Some(policy) = &tenant.session_effect_policy {
                policies
                    .effect
                    .push((tenant.tenant_id.clone(), policy.clone()));
            }
        }
        policies
    }

    fn apply(self, state: GatewayState) -> Result<GatewayState> {
        state
            .with_kubernetes_session_reservation_policies(self.reservation)?
            .with_kubernetes_session_recovery_policies(self.recovery)?
            .with_kubernetes_session_effect_policies(self.effect)?
            .with_kubernetes_session_control_recovery_policies(self.control_recovery)
    }
}

fn main() -> Result<()> {
    if let Some(code) = agentsandbox::build_identity::early_exit(
        agentsandbox::build_identity::Component::Agentsandbox,
    ) {
        std::process::exit(code);
    }
    run()
}

#[tokio::main]
async fn run() -> Result<()> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    if let Command::Operator(OperatorCommand::Run(command)) = &mut cli.command {
        command.set_explicit_timeout(
            matches
                .subcommand_matches("run")
                .and_then(|run| run.value_source("timeout"))
                == Some(ValueSource::CommandLine),
        );
    }
    match cli.command {
        Command::Version { json } => {
            let args = if json {
                vec!["version".into(), "--json".into()]
            } else {
                vec!["version".into()]
            };
            if let Some(output) = agentsandbox::build_identity::early_output(
                agentsandbox::build_identity::Component::Agentsandbox,
                &args,
            ) {
                print!("{}", output?);
            }
        }
        Command::Broker(args) => broker_cli::execute(args).await?,
        Command::Human(args) => agentsandbox::identity_cli::execute(args).await?,
        Command::HumanSources(args) => human_sources_cli::run(args).await?,
        #[cfg(feature = "mysql-storage")]
        Command::PrepareMysqlOwned(args) => mysql_prepare_cli::run(args).await?,
        Command::Setup(args) => agentsandbox::setup::execute(args)?,
        Command::Workload(args) => agentsandbox::workload_cli::run(args).await?,
        Command::Kubernetes(args) => agentsandbox::kubernetes_cli::execute(args).await?,
        Command::AuditRetention(args) => audit_retention_owned::print(
            agentsandbox::audit::retention::cli::run_with(args, &audit_retention_owned::open),
        ),
        Command::AuditBackup(args) => {
            audit_retention_owned::print(agentsandbox::audit::retention::cli::run_backup_with(
                args,
                &audit_retention_owned::open,
            ))
        }
        Command::ModelTls(args) => {
            agentsandbox::model_tls::execute(args, shutdown_signal()?).await?
        }
        Command::InternalModelTlsImport => agentsandbox::model_tls::internal_import()
            .await
            .map_err(|_| anyhow::anyhow!("model TLS import refused"))?,
        Command::Gateway(args) => {
            let args = *args;
            validate_removed_gateway_flags(&args)?;
            let human_source_mode = args.human_source_mode.as_deref().unwrap_or("owned_sources");
            gateway_config::validate_human_mode(
                human_source_mode,
                args.human_sources_manifest.as_deref(),
                args.human_credentials_envelope.as_deref(),
                args.tenants_file.as_deref(),
                args.initialize_supervised_stores.is_some(),
                args.initialize_oidc_audit,
            )?;
            validate_bind(args.listen, args.container_listen)?;
            if let Some(control) = args.control_listen {
                validate_bind(control, args.container_listen)?;
                anyhow::ensure!(
                    control != args.listen,
                    "control listener must differ from public listener"
                );
            }
            let backend_environment = if args.jev_backend.is_none() {
                match std::env::var("JEV_BACKEND") {
                    Ok(value) => Some(value),
                    Err(std::env::VarError::NotPresent) => None,
                    Err(_) => anyhow::bail!("Invalid Jev backend selection"),
                }
            } else {
                None
            };
            let selected_jev = select_jev(&args, backend_environment.as_deref())?;
            let jev_trust = preflight_jev(&args, selected_jev)?;
            let owned_sources = human_source_mode == "owned_sources";
            let tenants = if let Some(path) = &args.tenants_file {
                if owned_sources {
                    gateway_config::load_owned_tenants(path)?
                } else {
                    gateway_config::load(path)?
                }
            } else {
                vec![configured_local_tenant(&args)?]
            };
            #[cfg(feature = "mysql-storage")]
            if tenants.iter().any(|tenant| {
                matches!(&tenant.storage, gateway_config::ConfiguredStorage::Mysql(_))
            }) {
                anyhow::ensure!(
                    args.initialize_supervised_stores.is_none(),
                    "--initialize-supervised-stores creates SQLite origins; a MySQL target is prepared by its operator"
                );
                // Owned startup names its own refusal for OIDC.
                anyhow::ensure!(
                    owned_sources || args.oidc_config.is_none(),
                    "legacy OIDC source separation is not available on a MySQL tenant"
                );
            }
            let mut secrets = gateway_config::technical_secrets(&tenants);
            let jev = match selected_jev {
                SelectedJev::Disabled => None,
                SelectedJev::TypeSafe(source) => {
                    let key = read_token(
                        args.jev_key_file
                            .as_deref()
                            .context("TypeSafe key file required")?,
                    )?;
                    validate_credential_separation(&key, secrets.iter().map(String::as_str))?;
                    secrets.push(key.clone());
                    Some(JevBackend::typesafe(
                        JevClient::new_with_trust(
                            args.jev_url.as_deref().context("TypeSafe URL required")?,
                            key,
                            args.jev_model
                                .clone()
                                .context("TypeSafe requested model required")?,
                            args.jev_min_confidence.unwrap_or(0.85),
                            args.jev_allow_local_http,
                            jev_trust.clone(),
                        )?,
                        source,
                    ))
                }
                SelectedJev::RustRules(source) => {
                    let catalogue = args
                        .jev_rules_catalog
                        .as_deref()
                        .map(RuleCatalog::from_private_file)
                        .transpose()?
                        .unwrap_or_default();
                    Some(JevBackend::rust_rules(catalogue, source))
                }
                SelectedJev::Local(source) => {
                    let key = args
                        .jev_local_key_file
                        .as_deref()
                        .map(read_token)
                        .transpose()?;
                    if let Some(key) = &key {
                        validate_credential_separation(key, secrets.iter().map(String::as_str))?;
                        secrets.push(key.clone());
                    }
                    Some(JevBackend::local_openai_with_trust_and_timeout(
                        args.jev_local_url
                            .as_deref()
                            .context("Local Jev URL required")?,
                        key,
                        args.jev_local_model
                            .clone()
                            .context("Local requested model required")?,
                        args.jev_allow_local_http,
                        source,
                        jev_trust.clone(),
                        args.jev_local_timeout_seconds
                            .unwrap_or(DEFAULT_JEV_TIMEOUT_SECONDS),
                    )?)
                }
            };
            let redactor = Redactor::new(vec![]).union(&Redactor::new(secrets));
            if let Some(backend) = &jev {
                backend.validate_redaction(&redactor)?;
            }
            let policy: Policy = serde_json::from_slice(&read_trusted_policy_file(&args.policy)?)
                .context("Politique locale invalide")?;
            // Validate the complete registry before preparing backups or any
            // fresh origin: a later tenant must not strand an earlier one.
            gateway_config::validate_policies_for(&tenants, args.max_events, args.audit_max_bytes)?;
            if owned_sources {
                return serve_owned_human_gateway(&args, tenants, policy, jev, redactor).await;
            }
            let session_policies = GatewaySessionPolicies::from_tenants(&tenants);
            let backup_root = if let Some(root) = args.initialize_supervised_stores.as_deref() {
                let mut credential_files: Vec<&Path> = tenants
                    .iter()
                    .flat_map(|tenant| tenant.technical.iter())
                    .flat_map(|technical| {
                        [
                            technical.runner_token_file.as_path(),
                            technical.viewer_token_file.as_path(),
                        ]
                    })
                    .collect();
                if let Some(path) = args.jev_key_file.as_deref() {
                    credential_files.push(path);
                }
                if let Some(path) = args.jev_local_key_file.as_deref() {
                    credential_files.push(path);
                }
                if let Some(path) = args.jev_rules_catalog.as_deref() {
                    credential_files.push(path);
                }
                Some(prepare_supervised_backups(root, &credential_files)?)
            } else {
                None
            };
            let mut gateways = Vec::new();
            let mut quotas = Vec::new();
            let mut held_create_policies = Vec::new();
            let mut sqlite_event_count = 0_u64;
            let mut capacity_diagnostics = Vec::with_capacity(tenants.len());
            for tenant in tenants {
                quotas.push((tenant.tenant_id.clone(), tenant.worker_quota));
                if let Some(held_create_policy) = tenant.held_create_policy {
                    held_create_policies.push((tenant.tenant_id.clone(), held_create_policy));
                }
                #[cfg(feature = "mysql-storage")]
                if let gateway_config::ConfiguredStorage::Mysql(target) = &tenant.storage {
                    let store = open_mysql_tenant(
                        &tenant.tenant_id,
                        target,
                        &redactor,
                        args.max_events,
                        tenant.audit_capacity_policy,
                    )?;
                    capacity_diagnostics.push(redactor.text(&format!(
                        "Storage tenant={} backend=mysql host={} port={} database={} server_tls=verified client_certificate={}",
                        tenant.tenant_id,
                        target.host,
                        target.port,
                        target.database,
                        if target.client_identity.is_some() { "required" } else { "absent" },
                    )));
                    let technical = tenant
                        .technical
                        .context(gateway_config::NO_TECHNICAL_CREDENTIALS)?;
                    gateways.push(TenantGateway {
                        tenant_id: tenant.tenant_id,
                        store,
                        runner_token: technical.runner_token,
                        viewer_token: technical.viewer_token,
                    });
                    continue;
                }
                let data = tenant.storage.sqlite_path()?;
                let store = if let Some(root) = &backup_root {
                    root.revalidate()?;
                    let name = format!(
                        "tenant-{}-v2.sqlite",
                        hex::encode(Sha256::digest(tenant.tenant_id.as_bytes()))
                    );
                    Store::create_supervised_for_tenant(
                        data,
                        &tenant.tenant_id,
                        redactor.clone(),
                        args.max_events,
                        &root.path().join(name),
                    )?
                } else {
                    Store::open_for_tenant(
                        data,
                        &tenant.tenant_id,
                        redactor.clone(),
                        args.max_events,
                    )?
                };
                let store = store.with_physical_bytes(args.audit_max_bytes)?;
                let capacity_source = if tenant.audit_capacity_policy.is_some() {
                    "explicit_operator_policy"
                } else {
                    "derived_defaults"
                };
                let store = if let Some(policy) = tenant.audit_capacity_policy {
                    store.with_capacity_policy(policy)?
                } else {
                    store
                };
                let workload_source = if tenant.workload_audit_policy.is_some() {
                    if args.tenants_file.is_some() {
                        "tenant_registry"
                    } else {
                        "private_policy_file"
                    }
                } else {
                    "derived_defaults"
                };
                let store = if let Some(policy) = tenant.workload_audit_policy {
                    store.with_workload_audit_policy(policy)?
                } else {
                    store
                };
                let relay_source = match (&tenant.relay_retention_policy, &args.tenants_file) {
                    (None, _) => "derived_defaults",
                    (Some(_), Some(_)) => "tenant_registry",
                    (Some(_), None) => "private_policy_file",
                };
                let store = if let Some(policy) = tenant.relay_retention_policy {
                    store.with_relay_retention_policy(policy)?
                } else {
                    store
                };
                let store = if let Some(policy) = &tenant.egress_policy {
                    store.with_egress_policy(policy)?
                } else {
                    store
                };
                let egress = store.egress_policy();
                capacity_diagnostics.push(redactor.text(&format!(
                    "Egress policy tenant={} source={:?} revision={} digest={}",
                    store.tenant_id(),
                    egress.source,
                    egress.revision,
                    egress.digest.as_str()
                )));
                capacity_diagnostics.push(redactor.text(&format!(
                    "Relay retention tenant={} source={} release_on_ack={} policy={} fingerprint={}",
                    store.tenant_id(),
                    relay_source,
                    if store.relay_retention_policy().release_on_ack {
                        "enabled_history_unreadable_by_earlier_binaries"
                    } else {
                        "disabled"
                    },
                    serde_json::to_string(store.relay_retention_policy())?,
                    store.relay_retention_policy_fingerprint()?,
                )));
                capacity_diagnostics.push(redactor.text(&format!(
                    "Audit capacity tenant={} source={} human_read_policy={} policy={} fingerprint={}",
                    store.tenant_id(),
                    capacity_source,
                    if store.capacity_policy().human_reads_enabled() {
                        "enabled"
                    } else {
                        "human_reads_disabled_insufficient_capacity"
                    },
                    serde_json::to_string(store.capacity_policy())?,
                    store.capacity_policy_fingerprint()?,
                )));
                capacity_diagnostics.push(redactor.text(&format!(
                    "Workload audit capacity tenant={} source={} admission_budget={} policy={} fingerprint={}",
                    store.tenant_id(),workload_source,
                    if store.workload_audit_policy().enabled() { "enabled" } else { "workload_audit_disabled_insufficient_capacity" },
                    serde_json::to_string(store.workload_audit_policy())?,store.workload_audit_policy_fingerprint()?,
                )));
                let store = Arc::new(store);
                let check = store.integrity()?;
                anyhow::ensure!(
                    check.valid,
                    "Audit altéré : le collecteur refuse de démarrer"
                );
                sqlite_event_count = sqlite_event_count
                    .checked_add(check.event_count)
                    .context("Nombre d'événements hors limite")?;
                let technical = tenant
                    .technical
                    .context(gateway_config::NO_TECHNICAL_CREDENTIALS)?;
                gateways.push(TenantGateway {
                    tenant_id: tenant.tenant_id,
                    store: TenantStore::from(store),
                    runner_token: technical.runner_token,
                    viewer_token: technical.viewer_token,
                });
            }
            let tenant_count = gateways.len();
            let sqlite_tenant_count = gateways
                .iter()
                .filter(|tenant| matches!(&tenant.store, TenantStore::Sqlite(_)))
                .count();
            let oidc = args
                .oidc_config
                .as_ref()
                .map(|path| {
                    gateway_config::load_oidc(path, args.initialize_oidc_audit, redactor.clone())
                })
                .transpose()?;
            let mut state =
                GatewayState::for_tenant_stores_with_backend(gateways, policy, jev, redactor)?;
            // Own retirement before any fallible setup after state creation.
            let server = GatewayServer::new(state.control_recovery_retirement());
            state = state
                .with_worker_quotas(quotas)?
                .with_kubernetes_held_create_policies(held_create_policies)?;
            state = session_policies.apply(state)?;
            if let Some(oidc) = oidc {
                state = state.with_oidc(oidc)?;
            }
            let control_router = args
                .control_listen
                .map(|_| api::gateway_control_router(state.clone()));
            let router = api::gateway_router(state);
            let shutdown = shutdown_signal()?;
            let control = args.control_listen.zip(control_router);
            server
                .serve(
                    (args.listen, router),
                    control,
                    shutdown,
                    move |listen, _control| {
                        let audit_counts = match sqlite_tenant_count {
                            0 => "nombre d’événements MySQL non relevé".into(),
                            count if count == tenant_count => {
                                format!("{sqlite_event_count} événements dans les chaînes SQLite")
                            }
                            count => format!(
                                "{sqlite_event_count} événements dans les chaînes SQLite ({count} tenant(s)), nombre d’événements MySQL non relevé"
                            ),
                        };
                        eprintln!(
                            "Gateway {} — {} tenant(s), audit vérifié, {}",
                            listen, tenant_count, audit_counts
                        );
                        for diagnostic in capacity_diagnostics {
                            eprintln!("{diagnostic}");
                        }
                        Ok(())
                    },
                )
                .await?;
        }
        Command::Dashboard(args) => {
            validate_bind(args.listen, args.container_listen)?;
            validate_dashboard_args(&args)?;
            anyhow::ensure!(
                args.front_dir.join("index.html").is_file(),
                "Front absent : exécuter npm ci && npm run build dans front/"
            );
            let router = api::dashboard_router_with_human_mode(
                &args.upstream,
                None,
                args.front_dir,
                args.oidc_web_origin,
                args.human_source_mode == "owned_sources",
            )?;
            let shutdown = shutdown_signal()?;
            let listener = tokio::net::TcpListener::bind(args.listen).await?;
            eprintln!(
                "Dashboard {} — profil humain {}",
                listener.local_addr()?,
                args.human_source_mode
            );
            serve_http(
                listener,
                router,
                shutdown,
                agentsandbox::http_listener_bounds::ListenerBounds::new(
                    128,
                    std::time::Duration::from_secs(15),
                )?,
            )
            .await?;
        }
        Command::Ingress(args) => {
            validate_bind(args.gateway_listen, args.container_listen)?;
            validate_bind(args.dashboard_listen, args.container_listen)?;
            if let Some(control_listen) = args.control_listen {
                validate_bind(control_listen, args.container_listen)?;
                anyhow::ensure!(
                    control_listen.port() == 0
                        || (control_listen != args.gateway_listen
                            && control_listen != args.dashboard_listen),
                    "control listener must differ from gateway and dashboard listeners"
                );
            }
            let gateway = agentsandbox::ingress::ingress_router_with_control(
                &args.gateway_upstream,
                &args.control_upstream,
            )?;
            let dashboard = agentsandbox::ingress::ingress_router(&args.dashboard_upstream)?;
            let control = args
                .control_listen
                .map(|_| agentsandbox::ingress::control_relay_router(&args.control_upstream))
                .transpose()?;
            let shutdown = shutdown_signal()?.shared();
            let gateway_listener = tokio::net::TcpListener::bind(args.gateway_listen).await?;
            let dashboard_listener = tokio::net::TcpListener::bind(args.dashboard_listen).await?;
            let control_listener = match args.control_listen {
                Some(addr) => Some(tokio::net::TcpListener::bind(addr).await?),
                None => None,
            };
            if let Some(control_listener) = &control_listener {
                eprintln!(
                    "Ingress gateway {} / dashboard {} / control {} — relais sans secrets",
                    gateway_listener.local_addr()?,
                    dashboard_listener.local_addr()?,
                    control_listener.local_addr()?
                );
            } else {
                eprintln!(
                    "Ingress gateway {} / dashboard {} — relais sans secrets",
                    gateway_listener.local_addr()?,
                    dashboard_listener.local_addr()?
                );
            }
            let gateway_shutdown = shutdown.clone();
            let dashboard_shutdown = shutdown.clone();
            let control_shutdown = shutdown.clone();
            let serving = async {
                tokio::try_join!(
                    async {
                        agentsandbox::http_listener_bounds::serve(
                            gateway_listener,
                            gateway,
                            gateway_shutdown,
                            agentsandbox::http_listener_bounds::ListenerBounds::new(
                                128,
                                std::time::Duration::from_secs(15),
                            )?,
                        )
                        .await
                    },
                    async {
                        agentsandbox::http_listener_bounds::serve(
                            dashboard_listener,
                            dashboard,
                            dashboard_shutdown,
                            agentsandbox::http_listener_bounds::ListenerBounds::new(
                                128,
                                std::time::Duration::from_secs(15),
                            )?,
                        )
                        .await
                    },
                    async {
                        if let (Some(listener), Some(router)) = (control_listener, control) {
                            agentsandbox::http_listener_bounds::serve(
                                listener,
                                router,
                                control_shutdown,
                                agentsandbox::http_listener_bounds::ListenerBounds::new(
                                    128,
                                    std::time::Duration::from_secs(15),
                                )?,
                            )
                            .await
                        } else {
                            Ok(())
                        }
                    }
                )
                .map(|_| ())
            };
            tokio::pin!(serving);
            tokio::select! {
                result = &mut serving => { result?; }
                _ = shutdown => {
                    if let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(5), &mut serving).await {
                        result?;
                    } else {
                        // Main exits after this branch; runtime teardown ends
                        // remaining connection tasks, not the dropped future alone.
                        eprintln!("Ingress arrêté après le délai de drainage de 5 secondes.");
                    }
                }
            }
        }
        Command::HttpRelay(args) => {
            validate_bind(args.listen, args.container_listen)?;
            let router = agentsandbox::ingress::ingress_router(&args.upstream)?;
            let shutdown = shutdown_signal()?;
            let listener = tokio::net::TcpListener::bind(args.listen).await?;
            eprintln!(
                "HTTP relay {} — fixed destination without secrets or control route",
                listener.local_addr()?
            );
            serve_http(
                listener,
                router,
                shutdown,
                agentsandbox::http_listener_bounds::ListenerBounds::new(
                    128,
                    std::time::Duration::from_secs(15),
                )?,
            )
            .await?;
        }
        Command::ModelIngress(args) => {
            validate_bind(args.listen, args.container_listen)?;
            let identity = agentsandbox::tls::ServerIdentity::from_files(
                &args.tls_cert_file,
                &args.tls_key_file,
            )?;
            let router = agentsandbox::model_ingress::model_ingress_router_with_timeout(
                args.exchange_timeout_seconds,
            )?;
            let shutdown = shutdown_signal()?;
            let listener = tokio::net::TcpListener::bind(args.listen).await?;
            eprintln!(
                "Model ingress {} — TLS; TCP32, handshakes8/2s, idle30s, drain5s; fixed model upstream, inference1, health4, body65536/2s, exchange{}s",
                listener.local_addr()?,
                args.exchange_timeout_seconds
            );
            agentsandbox::tls::serve(listener, router, identity, shutdown).await?;
        }
        Command::Healthcheck { url: urls, ca_file } => {
            anyhow::ensure!(urls.len() <= 8, "Healthcheck limité à huit destinations");
            let destinations = urls
                .into_iter()
                .map(|value| {
                    let url = reqwest::Url::parse(&value).context("URL de healthcheck invalide")?;
                    anyhow::ensure!(
                        ["http", "https"].contains(&url.scheme())
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.query().is_none()
                            && url.fragment().is_none(),
                        "URL de healthcheck sans credentials, query ni fragment requise"
                    );
                    Ok(url)
                })
                .collect::<Result<Vec<_>>>()?;
            anyhow::ensure!(
                ca_file.is_none() || destinations.iter().all(|url| url.scheme() == "https"),
                "Healthcheck CA requires HTTPS destinations"
            );
            let trust = ca_file
                .as_deref()
                .map(JevTrust::from_ca_file)
                .transpose()?
                .unwrap_or_default();
            let http = trust
                .apply_to_client(
                    reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(3))
                        .redirect(reqwest::redirect::Policy::none())
                        .retry(reqwest::retry::never())
                        .no_proxy(),
                )?
                .build()?;
            futures_util::future::try_join_all(destinations.into_iter().map(|url| {
                let http = &http;
                async move {
                    let mut response = http
                        .get(url)
                        .send()
                        .await
                        .map_err(|_| anyhow::anyhow!("Connexion healthcheck échouée"))?;
                    anyhow::ensure!(response.status().is_success(), "Healthcheck HTTP échoué");
                    let mut bytes = Vec::new();
                    while let Some(chunk) = response
                        .chunk()
                        .await
                        .map_err(|_| anyhow::anyhow!("Lecture healthcheck échouée"))?
                    {
                        anyhow::ensure!(
                            bytes.len() + chunk.len() <= 4096,
                            "Réponse healthcheck trop volumineuse"
                        );
                        bytes.extend_from_slice(&chunk);
                    }
                    let status: serde_json::Value =
                        serde_json::from_slice(&bytes).context("Réponse healthcheck invalide")?;
                    anyhow::ensure!(status["status"] == "ok", "État de santé invalide");
                    Ok::<(), anyhow::Error>(())
                }
            }))
            .await?;
        }
        Command::InternalBrokerEnforcer {
            root,
            max_slots,
            max_recovery_stop_owners,
            recovery_only,
            full3_fresh,
            full3_existing,
            legacy_fresh,
            role_name,
            installation_id,
        } => {
            let root = absolute_path(&root)
                .and_then(|root| Directory::open_existing(&root))
                .map_err(|_| anyhow::anyhow!("private enforcer root validation failed"))?;
            if !legacy_fresh && !full3_fresh {
                anyhow::ensure!(
                    role_name.is_none() && installation_id.is_none(),
                    "existing/recovery role does not accept fresh role metadata"
                );
            }
            if legacy_fresh {
                use std::io::Read;
                let role_name = role_name.ok_or_else(|| {
                    anyhow::anyhow!("explicit fresh Legacy role name is required")
                })?;
                anyhow::ensure!(
                    installation_id.is_none(),
                    "Legacy does not accept a Full3 installation binding"
                );
                // Private pipe from the actual spawning parent, bounded and
                // consumed only on this explicit child factory branch.
                let mut bytes = Vec::with_capacity(17);
                std::io::stdin().take(17).read_to_end(&mut bytes)?;
                anyhow::ensure!(
                    bytes.len() == 16,
                    "private Legacy launch correlation is missing"
                );
                let nonce = uuid::Uuid::from_slice(&bytes)?;
                anyhow::ensure!(
                    !nonce.is_nil(),
                    "private Legacy launch correlation is invalid"
                );
                agentsandbox::broker::enforcer::run_internal_legacy_fresh(
                    &root,
                    &role_name,
                    max_slots,
                    max_recovery_stop_owners,
                    nonce,
                )
                .await?;
            } else if full3_fresh {
                let role_name = role_name
                    .ok_or_else(|| anyhow::anyhow!("explicit fresh Full3 role name is required"))?;
                let installation_id = installation_id.ok_or_else(|| {
                    anyhow::anyhow!("explicit fresh Full3 installation is required")
                })?;
                agentsandbox::broker::enforcer::run_internal_full3_fresh_with_budget(
                    &root,
                    &role_name,
                    installation_id,
                    max_slots,
                    max_recovery_stop_owners,
                )
                .await?;
            } else if full3_existing {
                agentsandbox::broker::enforcer::run_internal_full3_existing_with_budget(
                    &root,
                    max_slots,
                    max_recovery_stop_owners,
                )
                .await?;
            } else if recovery_only {
                agentsandbox::broker::enforcer::run_internal_recovery_enforcer_with_budget(
                    &root,
                    max_slots,
                    max_recovery_stop_owners,
                )
                .await?;
            } else {
                anyhow::ensure!(
                    role_name.is_none() && installation_id.is_none(),
                    "existing Legacy does not accept fresh role metadata"
                );
                agentsandbox::broker::enforcer::run_internal_enforcer_with_budget(
                    &root,
                    max_slots,
                    max_recovery_stop_owners,
                )
                .await?;
            }
        }
        Command::Operator(command) => operations::execute(command).await?,
    }
    Ok(())
}

#[cfg(test)]
#[path = "workload/main_config_tests.rs"]
mod workload_config_tests;

#[cfg(test)]
#[path = "gateway_main_tests.rs"]
mod gateway_main_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_session_target_matches_gateway_audit_event_default() {
        use agentsandbox::identity_cli::{HumanArgs, HumanCommand};

        let gateway = Cli::try_parse_from(["agentsandbox", "gateway"]).unwrap();
        assert!(matches!(
            gateway.command,
            Command::Gateway(args) if args.max_events == 100_000
        ));

        let offline = [
            "--data",
            "fixture.sqlite",
            "--tenant-id",
            "tenant-a",
            "--confirm-control-stopped",
        ];
        let parse = |command: &[&str]| {
            Cli::try_parse_from(
                std::iter::once("agentsandbox")
                    .chain(command.iter().copied())
                    .chain(offline),
            )
            .unwrap()
            .command
        };
        assert!(matches!(
            parse(&["human", "apply", "--mutation-file", "mutation.json"]),
            Command::Human(HumanArgs {
                command: HumanCommand::Apply(args),
            }) if args.offline.max_events == 1_000_000
        ));
        for removed in [
            "provision-legacy-session-target",
            "prepare-legacy-session",
            "confirm-legacy-session",
        ] {
            assert!(Cli::try_parse_from(["agentsandbox", "human", removed]).is_err());
        }
    }

    #[cfg(feature = "mysql-storage")]
    #[test]
    fn mysql_owned_preparation_requires_an_exact_target_and_stable_ids() {
        const SERVER: &str = "00000000-0000-4000-8000-000000000001";
        const OPERATION: &str = "00000000-0000-4000-8000-000000000002";
        const INSTALLATION: &str = "00000000-0000-4000-8000-000000000003";
        const SOURCE: &str = "00000000-0000-4000-8000-000000000004";
        let base = [
            "agentsandbox",
            "prepare-mysql-owned",
            "--registry",
            "operator.json",
            "--gateway-registry",
            "gateway.json",
            "--tenant",
            "tenant-a",
            "--server-uuid",
            SERVER,
            "--operation-id",
            OPERATION,
            "--installation-id",
            INSTALLATION,
            "--source-id",
            SOURCE,
        ];
        for (format, expected, verify_only, verify_chain) in [
            ("14", 14_u16, false, false),
            ("15", 15, false, false),
            ("14", 14, true, false),
            ("14", 14, false, true),
        ] {
            let parsed = Cli::command()
                .try_get_matches_from(
                    base.into_iter()
                        .chain(["--schema-version", format])
                        .chain(verify_only.then_some("--verify-only"))
                        .chain(verify_chain.then_some("--verify-chain")),
                )
                .unwrap();
            let args = parsed.subcommand_matches("prepare-mysql-owned").unwrap();
            assert_eq!(
                args.get_one::<PathBuf>("gateway_registry")
                    .map(PathBuf::as_path),
                Some(Path::new("gateway.json"))
            );
            assert_eq!(args.get_one::<u16>("schema_version"), Some(&expected));
            assert_eq!(args.get_flag("verify_only"), verify_only);
            assert_eq!(args.get_flag("verify_chain"), verify_chain);
            for (name, value) in [
                ("server_uuid", SERVER),
                ("operation_id", OPERATION),
                ("installation_id", INSTALLATION),
                ("source_id", SOURCE),
            ] {
                assert_eq!(
                    args.get_one::<uuid::Uuid>(name),
                    Some(&uuid::Uuid::parse_str(value).unwrap())
                );
            }
        }
        for format in ["13", "014", "16"] {
            assert!(
                Cli::command()
                    .try_get_matches_from(base.into_iter().chain(["--schema-version", format]))
                    .is_err()
            );
        }
        assert!(
            Cli::command()
                .try_get_matches_from(base.into_iter().chain(["--verify-only"]))
                .is_err()
        );
        assert!(
            Cli::command()
                .try_get_matches_from(base.into_iter().chain(["--verify-chain"]))
                .is_err()
        );
        assert!(
            Cli::command()
                .try_get_matches_from(base.into_iter().chain([
                    "--schema-version",
                    "14",
                    "--verify-only",
                    "--verify-chain"
                ]),)
                .is_err()
        );
        for omitted in (2..base.len()).step_by(2) {
            let args: Vec<_> = base
                .into_iter()
                .enumerate()
                .filter(|(index, _)| !(omitted..=omitted + 1).contains(index))
                .map(|(_, arg)| arg)
                .collect();
            assert!(
                Cli::command()
                    .try_get_matches_from(args.iter().copied().chain([
                        "--schema-version",
                        "14",
                        "--verify-only"
                    ]))
                    .is_err(),
                "accepted omission of {}",
                base[omitted]
            );
            assert!(
                Cli::command()
                    .try_get_matches_from(args.iter().copied().chain([
                        "--schema-version",
                        "14",
                        "--verify-chain"
                    ]))
                    .is_err(),
                "accepted omission of {} in chain verification",
                base[omitted]
            );
        }
        let mut nil_source = base;
        nil_source[base.len() - 1] = "00000000-0000-0000-0000-000000000000";
        assert!(
            Cli::command()
                .try_get_matches_from(nil_source.into_iter().chain(["--schema-version", "14"]))
                .is_err()
        );
    }

    #[test]
    fn v1_omits_legacy_database_conversion_commands() {
        let removed = [
            "migrate-control",
            "migrate-authentication",
            "migrate-human-rights",
            "enable-legacy-session-prepare",
            "enable-kubernetes-session-effects",
        ];
        let help = Cli::command().render_long_help().to_string();
        for command in removed {
            let Err(error) = Cli::try_parse_from(["agentsandbox", command]) else {
                panic!("obsolete conversion command accepted: {command}");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
            assert!(
                !help.contains(command),
                "obsolete command in help: {command}"
            );
        }
        assert!(help.contains("human-sources"));
        assert!(help.contains("audit-retention"));
    }

    #[test]
    fn v1_human_sources_offers_no_source_adoption() {
        let help = Cli::command()
            .find_subcommand_mut("human-sources")
            .expect("human-sources command")
            .render_long_help()
            .to_string();
        for command in [
            "prepare",
            "check",
            "apply",
            "resume-prepare",
            "resume",
            "upgrade-egress",
            "human-rights",
        ] {
            let Err(error) = Cli::try_parse_from(["agentsandbox", "human-sources", command]) else {
                panic!("source adoption command accepted: human-sources {command}");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
            assert!(
                !help
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some(command)),
                "adoption command in help: {command}"
            );
        }
        let Err(error) =
            Cli::try_parse_from(["agentsandbox", "gateway", "--human-sources-activation"])
        else {
            panic!("gateway accepted a source adoption activation");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn gateway_audit_capacity_file_conflicts_with_tenant_registry() {
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "gateway",
                "--audit-capacity-file",
                "capacity.json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "gateway",
                "--audit-capacity-file",
                "capacity.json",
                "--tenants-file",
                "tenants.json"
            ])
            .is_err()
        );
    }

    #[test]
    fn gateway_local_egress_policy_refuses_tenant_registry() {
        let policy = ["--egress-policy-file", "egress.json"];
        assert_eq!(
            gateway_arguments(&policy).egress_policy_file.as_deref(),
            Some(Path::new("egress.json"))
        );
        let options = ["agentsandbox", "gateway", "--tenants-file", "tenants.json"];
        assert!(Cli::try_parse_from(options).is_ok());
        let error = Cli::try_parse_from(options.into_iter().chain(policy))
            .err()
            .expect("local egress policy must conflict with the tenant registry");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn owned_gateway_accepts_manifest_options_without_envelope_and_refuses_removed_flags() {
        let args = gateway_arguments(&[
            "--human-source-mode",
            "owned_sources",
            "--tenants-file",
            "tenants.json",
            "--human-sources-manifest",
            "manifest.json",
            "--human-control-config-revision",
            "1",
            "--require-native-compose-binding",
        ]);
        assert_eq!(args.human_source_mode.as_deref(), Some("owned_sources"));
        assert_eq!(
            args.human_sources_manifest.as_deref(),
            Some(Path::new("manifest.json"))
        );
        assert!(args.human_credentials_envelope.is_none());
        assert!(args.require_native_compose_binding);
        validate_removed_gateway_flags(&args).expect("owned args without envelope must pass");

        for removed in [
            vec![
                "--human-source-mode",
                "owned_sources",
                "--tenants-file",
                "tenants.json",
                "--human-sources-manifest",
                "manifest.json",
                "--human-credentials-envelope",
                "credentials.json",
                "--human-control-config-revision",
                "1",
            ],
            vec!["--runner-token-file", "runner.token"],
            vec!["--viewer-token-file", "viewer.token"],
        ] {
            let args = gateway_arguments(&removed);
            assert!(
                validate_removed_gateway_flags(&args).is_err(),
                "removed flag must fail closed: {removed:?}"
            );
        }

        let dashboard = match Cli::try_parse_from([
            "agentsandbox",
            "dashboard",
            "--viewer-token-file",
            "viewer.token",
        ])
        .unwrap()
        .command
        {
            Command::Dashboard(args) => args,
            _ => unreachable!(),
        };
        assert!(
            validate_dashboard_args(&dashboard).is_err(),
            "dashboard --viewer-token-file must fail closed"
        );
    }

    fn gateway_arguments(arguments: &[&str]) -> GatewayArgs {
        let cli = Cli::try_parse_from(
            ["agentsandbox", "gateway"]
                .into_iter()
                .chain(arguments.iter().copied()),
        )
        .unwrap();
        match cli.command {
            Command::Gateway(args) => *args,
            _ => unreachable!(),
        }
    }

    #[test]
    fn jev_selection_is_explicit_and_mixed_options_fail_before_assembly() {
        let rules = gateway_arguments(&["--jev-backend", "rust-rules"]);
        assert!(matches!(
            select_jev(&rules, Some("invalid-secret-value")),
            Ok(SelectedJev::RustRules(SelectionSource::Cli))
        ));
        let none = gateway_arguments(&[]);
        assert!(matches!(select_jev(&none, None), Ok(SelectedJev::Disabled)));
        assert!(matches!(
            select_jev(&none, Some("rust-rules")),
            Ok(SelectedJev::RustRules(SelectionSource::Environment))
        ));
        let error = select_jev(&none, Some("private-invalid-value"))
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("private-invalid-value"));
        for arguments in [
            vec!["--jev-backend", "rust-rules", "--jev-model", "fixture"],
            vec!["--jev-backend", "rust-rules", "--jev-min-confidence", "0.9"],
            vec![
                "--jev-backend",
                "local-openai",
                "--jev-url",
                "https://example.invalid",
            ],
            vec![
                "--jev-local-url",
                "http://127.0.0.1:18090/v1/chat/completions",
            ],
            vec!["--jev-key-file", "/nonexistent-fixture/key"],
        ] {
            assert!(select_jev(&gateway_arguments(&arguments), None).is_err());
        }
        let legacy = gateway_arguments(&[
            "--jev-url",
            "https://example.invalid/v1/systemone",
            "--jev-model",
            "fixture",
            "--jev-key-file",
            "/nonexistent-fixture/key",
        ]);
        assert!(matches!(
            select_jev(&legacy, None),
            Ok(SelectedJev::TypeSafe(SelectionSource::Legacy))
        ));
    }

    #[test]
    fn gateway_cli_can_select_each_decision_backend_explicitly() {
        // Parsing the existing CLI opens no configuration/credential files.
        // This first absence test uses no future Rust field or backend type;
        // complete per-backend configuration is validated during assembly.
        for backend in ["typesafe", "rust-rules", "local-openai"] {
            let parsed = Cli::try_parse_from(["agentsandbox", "gateway", "--jev-backend", backend]);
            assert!(
                parsed.is_ok(),
                "the gateway CLI must accept each explicit decision backend selection"
            );
        }
    }

    #[test]
    fn local_jev_timeout_is_bounded_and_exclusive_to_local_backend() {
        let local = [
            "--jev-backend",
            "local-openai",
            "--jev-local-url",
            "http://127.0.0.1:18090/v1/chat/completions",
            "--jev-local-model",
            "fixture-local-model",
        ];
        let default = gateway_arguments(&local);
        assert_eq!(default.jev_local_timeout_seconds, None);
        for (value, seconds) in [("1", 1), ("12", 12)] {
            let mut arguments = local.to_vec();
            arguments.extend(["--jev-local-timeout-seconds", value]);
            let args = gateway_arguments(&arguments);
            assert_eq!(args.jev_local_timeout_seconds, Some(seconds));
            assert!(matches!(select_jev(&args, None), Ok(SelectedJev::Local(_))));
        }
        for invalid in ["0", "13"] {
            assert!(
                Cli::try_parse_from(
                    ["agentsandbox", "gateway"]
                        .into_iter()
                        .chain(local)
                        .chain(["--jev-local-timeout-seconds", invalid]),
                )
                .is_err()
            );
        }
        for mut arguments in [
            vec![],
            vec!["--jev-backend", "rust-rules"],
            vec![
                "--jev-backend",
                "typesafe",
                "--jev-url",
                "https://typesafe.invalid/v1/systemone",
                "--jev-key-file",
                "/nonexistent-fixture/key",
                "--jev-model",
                "fixture-typesafe-model",
            ],
        ] {
            arguments.extend(["--jev-local-timeout-seconds", "12"]);
            assert!(select_jev(&gateway_arguments(&arguments), None).is_err());
        }
    }

    #[test]
    fn jev_transport_preflight_and_model_tls_cli_are_explicit() {
        for args in [
            vec![
                "--jev-backend",
                "rust-rules",
                "--jev-ca-file",
                "/missing-public-ca",
            ],
            vec!["--jev-ca-file", "/missing-public-ca"],
        ] {
            assert!(select_jev(&gateway_arguments(&args), None).is_err());
        }
        let args = gateway_arguments(&[
            "--jev-backend",
            "local-openai",
            "--jev-local-url",
            "file:///not-http",
            "--jev-local-model",
            "fixture",
        ]);
        let selected = select_jev(&args, None).unwrap();
        assert!(
            preflight_jev(&args, selected)
                .err()
                .unwrap()
                .is::<agentsandbox::jev::JevError>()
        );
        assert!(Cli::try_parse_from(["agentsandbox", "model-ingress"]).is_err());
        let ingress = [
            "agentsandbox",
            "model-ingress",
            "--tls-cert-file",
            "/chain",
            "--tls-key-file",
            "/key",
        ];
        assert!(matches!(
            Cli::try_parse_from(ingress).unwrap().command,
            Command::ModelIngress(args) if args.exchange_timeout_seconds == 5
        ));
        assert!(matches!(
            Cli::try_parse_from(ingress.into_iter().chain(["--exchange-timeout-seconds", "8"]))
                .unwrap()
                .command,
            Command::ModelIngress(args) if args.exchange_timeout_seconds == 8
        ));
        for invalid in ["0", "13"] {
            assert!(
                Cli::try_parse_from(
                    ingress
                        .into_iter()
                        .chain(["--exchange-timeout-seconds", invalid])
                )
                .is_err()
            );
        }
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "healthcheck",
                "--ca-file",
                "/public-ca",
                "--url",
                "https://localhost/health"
            ])
            .is_ok()
        );
    }

    #[test]
    fn enforcer_recovery_requires_an_explicit_internal_mode() {
        let recovery = Cli::try_parse_from([
            "agentsandbox",
            "__broker-enforcer",
            "--root",
            "/private/fixture",
            "--max-slots",
            "8",
            "--recovery-only",
        ])
        .unwrap();
        assert!(matches!(
            recovery.command,
            Command::InternalBrokerEnforcer {
                recovery_only: true,
                max_recovery_stop_owners: 0,
                ..
            }
        ));
        let legacy = Cli::try_parse_from([
            "agentsandbox",
            "__broker-enforcer",
            "--root",
            "/private/fixture",
            "--max-slots",
            "8",
        ])
        .unwrap();
        assert!(matches!(
            legacy.command,
            Command::InternalBrokerEnforcer {
                recovery_only: false,
                ..
            }
        ));
    }

    #[test]
    fn recovery_stop_budget_is_explicit_bounded_and_preserved_at_full3_genesis() {
        let base = [
            "agentsandbox",
            "__broker-enforcer",
            "--root",
            "/private/fixture",
            "--max-slots",
            "8",
        ];
        for mode in ["--recovery-only", "--full3-existing"] {
            for budget in ["0", "1", "1024"] {
                let parsed = Cli::try_parse_from(base.into_iter().chain([
                    mode,
                    "--max-recovery-stop-owners",
                    budget,
                ]))
                .unwrap();
                let Command::InternalBrokerEnforcer {
                    max_recovery_stop_owners,
                    ..
                } = parsed.command
                else {
                    panic!("explicit internal role is required");
                };
                assert_eq!(max_recovery_stop_owners.to_string(), budget);
            }
            for invalid in ["-1", "1025", "4294967295"] {
                assert!(
                    Cli::try_parse_from(base.into_iter().chain([
                        mode,
                        "--max-recovery-stop-owners",
                        invalid,
                    ]))
                    .is_err()
                );
            }
        }
        let fresh = Cli::try_parse_from(base.into_iter().chain([
            "--full3-fresh",
            "--role-name",
            "fresh-role",
            "--installation-id",
            "11111111-1111-4111-8111-111111111111",
            "--max-recovery-stop-owners",
            "1",
        ]))
        .unwrap();
        assert!(matches!(
            fresh.command,
            Command::InternalBrokerEnforcer {
                full3_fresh: true,
                max_recovery_stop_owners: 1,
                ..
            }
        ));
    }

    #[test]
    fn legacy_fresh_requires_explicit_factory_and_preserves_recovery_budget() {
        let base = [
            "agentsandbox",
            "__broker-enforcer",
            "--root",
            "/private/fixture",
            "--max-slots",
            "1",
        ];
        for budget in ["0", "1", "2", "1024"] {
            let parsed = Cli::try_parse_from(base.into_iter().chain([
                "--legacy-fresh",
                "--role-name",
                "native-legacy",
                "--max-recovery-stop-owners",
                budget,
            ]))
            .unwrap();
            let Command::InternalBrokerEnforcer {
                legacy_fresh: true,
                full3_fresh: false,
                full3_existing: false,
                recovery_only: false,
                role_name: Some(name),
                max_recovery_stop_owners,
                ..
            } = parsed.command
            else {
                panic!("explicit Legacy factory required");
            };
            assert_eq!(name, "native-legacy");
            assert_eq!(max_recovery_stop_owners.to_string(), budget);
        }
        assert!(Cli::try_parse_from(base.into_iter().chain(["--legacy-fresh"])).is_err());
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--legacy-fresh",
                "--role-name",
                "native-legacy",
                "--recovery-only"
            ]))
            .is_err()
        );
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--legacy-fresh",
                "--role-name",
                "native-legacy",
                "--max-recovery-stop-owners",
                "1025"
            ]))
            .is_err()
        );
        // Parser only: the private stdin pipe and genuine mkdir/lease are
        // exercised by native tests; this constructs no Fresh permission.
    }

    #[test]
    fn shared_dashboard_is_explicit_and_excludes_a_fixed_identity() {
        assert!(Cli::try_parse_from(["agentsandbox", "dashboard", "--shared-tenants"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "dashboard",
                "--shared-tenants",
                "--viewer-token-file",
                "viewer"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["agentsandbox", "dashboard"]).is_ok());
    }

    #[test]
    fn gateway_accepts_an_explicit_tenant_registry() {
        assert!(
            Cli::try_parse_from(["agentsandbox", "gateway", "--tenants-file", "tenants.json"])
                .is_ok()
        );
    }

    #[test]
    fn ingress_requires_an_explicit_control_upstream() {
        assert!(Cli::try_parse_from(["agentsandbox", "ingress"]).is_err());
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "ingress",
                "--gateway-upstream",
                "http://gateway:8787",
                "--control-upstream",
                "http://gateway:8788",
                "--dashboard-upstream",
                "http://dashboard:4000"
            ])
            .is_ok()
        );
    }

    #[test]
    fn http_relay_requires_listen_and_upstream_without_control_route() {
        assert!(Cli::try_parse_from(["agentsandbox", "http-relay"]).is_err());
        assert!(
            Cli::try_parse_from(["agentsandbox", "http-relay", "--listen", "127.0.0.1:8080"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "http-relay",
                "--upstream",
                "http://model:8080"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "http-relay",
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "http://model:8080",
                "--control-upstream",
                "http://gateway:8788"
            ])
            .is_err()
        );
        let parsed = Cli::try_parse_from([
            "agentsandbox",
            "http-relay",
            "--listen",
            "0.0.0.0:8080",
            "--container-listen",
            "--upstream",
            "http://model:8080",
        ])
        .unwrap();
        let Command::HttpRelay(args) = parsed.command else {
            panic!("expected HttpRelay subcommand");
        };
        assert_eq!(args.listen, "0.0.0.0:8080".parse::<SocketAddr>().unwrap());
        assert!(args.container_listen);
        assert_eq!(args.upstream, "http://model:8080");
        assert!(validate_bind(args.listen, false).is_err());
        assert!(validate_bind(args.listen, args.container_listen).is_ok());
        assert!(agentsandbox::ingress::ingress_router(&args.upstream).is_ok());
        assert!(agentsandbox::ingress::ingress_router("http://model:8080/extra").is_err());
    }

    #[test]
    fn healthcheck_requires_urls_and_accepts_both_ingress_destinations() {
        assert!(Cli::try_parse_from(["agentsandbox", "healthcheck"]).is_err());
        assert!(
            Cli::try_parse_from([
                "agentsandbox",
                "healthcheck",
                "--url",
                "http://127.0.0.1:8787/healthz",
                "--url",
                "http://127.0.0.1:4000/healthz"
            ])
            .is_ok()
        );
    }

    #[test]
    fn tenant_registry_cannot_be_mixed_with_legacy_identity_options() {
        for option in ["--data", "--runner-token-file", "--viewer-token-file"] {
            assert!(
                Cli::try_parse_from([
                    "agentsandbox",
                    "gateway",
                    "--tenants-file",
                    "tenants.json",
                    option,
                    "legacy"
                ])
                .is_err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn v07_read_trusted_policy_file_refuses_symlink_fifo_writable_hardlink_oversized_and_writable_dir()
     {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let valid = root.path().join("default.json");
        std::fs::write(&valid, br#"{"default":"allow"}"#).unwrap();
        std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_trusted_policy_file(&valid).unwrap(),
            br#"{"default":"allow"}"#
        );
        std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_trusted_policy_file(&valid).unwrap(),
            br#"{"default":"allow"}"#
        );

        // Symlink refused.
        let link = root.path().join("link.json");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(read_trusted_policy_file(&link).is_err());

        // Mode 0666 refused.
        let writable = root.path().join("writable.json");
        std::fs::write(&writable, br#"{"default":"allow"}"#).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_trusted_policy_file(&writable).is_err());

        // Hard-linked policy (nlink == 2) refused.
        let hard = root.path().join("hard.json");
        let hard_alias = root.path().join("hard-alias.json");
        std::fs::write(&hard, br#"{"default":"allow"}"#).unwrap();
        std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&hard, &hard_alias).unwrap();
        assert!(read_trusted_policy_file(&hard).is_err());

        // Oversized (> 256 KiB) policy refused.
        let oversized = root.path().join("oversized.json");
        std::fs::write(&oversized, vec![b' '; (MAX_POLICY_BYTES as usize) + 1]).unwrap();
        std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_trusted_policy_file(&oversized).is_err());

        // FIFO refused without blocking.
        let fifo = root.path().join("policy.fifo");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path and regular FIFO mode.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert!(read_trusted_policy_file(&fifo).is_err());

        // World-writable parent directory refused.
        let unsafe_dir = root.path().join("world-writable");
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let in_unsafe_dir = unsafe_dir.join("policy.json");
        std::fs::write(&in_unsafe_dir, br#"{"default":"allow"}"#).unwrap();
        std::fs::set_permissions(&in_unsafe_dir, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_trusted_policy_file(&in_unsafe_dir).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn v08_read_token_enforces_private_file_checks() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let secret = "fixture-private-token-value-1234567890";

        let ok_file = root.path().join("token.ok");
        std::fs::write(&ok_file, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&ok_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token(&ok_file).unwrap(), secret);

        // Mode 0644 refused.
        let world_readable = root.path().join("token.0644");
        std::fs::write(&world_readable, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&world_readable, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token(&world_readable).is_err());

        // Hard-linked token file (nlink == 2) refused.
        let hard = root.path().join("token.hard");
        let alias = root.path().join("token.hard.alias");
        std::fs::write(&hard, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&hard, &alias).unwrap();
        assert!(read_token(&hard).is_err());

        // Symlinked parent directory refused.
        let real_parent = root.path().join("real-parent");
        std::fs::create_dir(&real_parent).unwrap();
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let nested = real_parent.join("token");
        std::fs::write(&nested, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sym_parent = root.path().join("sym-parent");
        std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
        assert!(read_token(&sym_parent.join("token")).is_err());
    }

    #[test]
    fn v09_dashboard_and_gateway_default_to_owned_sources_mode() {
        let dashboard = match Cli::try_parse_from(["agentsandbox", "dashboard"])
            .unwrap()
            .command
        {
            Command::Dashboard(args) => args,
            _ => unreachable!(),
        };
        assert_eq!(dashboard.human_source_mode, "owned_sources");

        let gateway = gateway_arguments(&["--tenants-file", "tenants.json"]);
        let effective_mode = gateway
            .human_source_mode
            .as_deref()
            .unwrap_or("owned_sources");
        assert_eq!(effective_mode, "owned_sources");
        assert!(
            gateway_config::validate_human_mode(
                effective_mode,
                gateway.human_sources_manifest.as_deref(),
                gateway.human_credentials_envelope.as_deref(),
                gateway.tenants_file.as_deref(),
                gateway.initialize_supervised_stores.is_some(),
                gateway.initialize_oidc_audit,
            )
            .is_err(),
            "default owned_sources mode must require an explicit closure manifest"
        );
    }

    #[test]
    fn v10_ingress_cli_accepts_dedicated_control_listen() {
        let parsed = Cli::try_parse_from([
            "agentsandbox",
            "ingress",
            "--gateway-listen",
            "127.0.0.1:8787",
            "--dashboard-listen",
            "127.0.0.1:4000",
            "--control-listen",
            "127.0.0.1:8788",
            "--gateway-upstream",
            "http://gateway:8787",
            "--control-upstream",
            "http://gateway:8788",
            "--dashboard-upstream",
            "http://dashboard:4000",
        ])
        .unwrap();
        let Command::Ingress(args) = parsed.command else {
            panic!("expected Ingress command");
        };
        assert_eq!(
            args.control_listen,
            Some("127.0.0.1:8788".parse::<SocketAddr>().unwrap())
        );
    }
}
