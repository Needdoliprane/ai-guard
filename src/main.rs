#[cfg(test)]
use agentsandbox::{api::TenantGateway, audit::Store};
use agentsandbox::{
    api::{self, GatewayState},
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
};
use anyhow::{Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use futures_util::FutureExt;
#[cfg(not(unix))]
use std::io::Read;
use std::sync::Arc;
use std::{
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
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
    /// Inspect an explicitly configured Kubernetes authority without admitting workers.
    Kubernetes(agentsandbox::kubernetes_cli::KubernetesArgs),
    /// Opt-in Hector Local Pro non-interactive local confinement profile (validate, plan, run).
    LocalPro(agentsandbox::local_pro::LocalProArgs),
    /// Long-lived single-tenant persistent container sessions with workspace checkpoints and live kill-switch.
    PersistentSession(agentsandbox::persistent_session::PersistentSessionArgs),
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
    /// OPUS-031 Phase 2: Dedicated Web Egress CONNECT Mediator PEP for worker-v2-web pods.
    WebEgressMediator(agentsandbox::egress::web_mediator_cli::WebEgressMediatorArgs),
    /// Guided Gate G07 OAuth subscription qualification (Codex + Claude Code, zero-secret receipt).
    #[command(name = "qualify-g07-oauth")]
    QualifyG07Subscription(agentsandbox::qualify_g07_oauth::QualifyG07SubscriptionArgs),
    /// Provision local TLS volumes explicitly, without starting model/gateway.
    ModelTls(agentsandbox::model_tls::ModelTlsArgs),
    #[command(name = "__model-tls-import", hide = true)]
    InternalModelTlsImport,
    /// Offline audit retention: plan, apply, verify and export archives for native owned sources.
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
    /// Native zero-shell container initialization and marker-file probes (distroless runtime).
    ContainerInit(agentsandbox::container_init::ContainerInitArgs),
    #[command(flatten)]
    Operator(OperatorCommand),
}
#[derive(Args)]
struct GatewayArgs {
    /// Require the exact native volume identity retained by the local Compose operator.
    #[arg(long, requires = "human_sources_manifest")]
    require_native_compose_binding: bool,
    /// Explicit human source protocol; V1 operates exclusively in owned_sources mode.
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
    /// Versioned registry of owned tenant storage and policy configurations.
    #[arg(long, conflicts_with_all = ["runner_token_file", "viewer_token_file"])]
    tenants_file: Option<PathBuf>,
    /// Explicit private OIDC gateway configuration; absent means no SSO/IdP calls.
    #[arg(long)]
    oidc_config: Option<PathBuf>,
    /// Trust the anonymous OIDC client key named by the ai-guard dashboard relay
    /// (OPUS-028). Only where a NetworkPolicy limits the gateway's peers.
    #[arg(long, requires = "oidc_config")]
    oidc_trust_relay_client_key: bool,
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
    /// Disable reasoning/thinking tokens via `chat_template_kwargs` (`local-openai` only).
    #[arg(long, env = "JEV_LOCAL_DISABLE_THINKING", default_value_t = false)]
    jev_local_disable_thinking: bool,
    /// Version 1 exact argv catalogue in an existing private file; otherwise built-in.
    #[arg(long)]
    jev_rules_catalog: Option<PathBuf>,
    /// Explicit public CA bundle; replaces embedded roots for this backend only.
    #[arg(long, env = "JEV_CA_FILE", hide_env_values = true)]
    jev_ca_file: Option<PathBuf>,
    /// Optional mTLS client certificate chain PEM for the Jev backend (requires `--jev-client-key`).
    #[arg(
        long,
        env = "JEV_CLIENT_CERT_FILE",
        hide_env_values = true,
        requires = "jev_client_key"
    )]
    jev_client_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM for the Jev backend (requires `--jev-client-cert`).
    #[arg(
        long,
        env = "JEV_CLIENT_KEY_FILE",
        hide_env_values = true,
        requires = "jev_client_cert"
    )]
    jev_client_key: Option<PathBuf>,
    /// Optional Mode 2 AIFM-023 control plane configuration; omitted means Standalone Mode 1.
    #[arg(long)]
    aifm_config: Option<PathBuf>,
    /// Native TLS server certificate chain PEM (TLS 1.2+ / TLS 1.3 via rustls).
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Native TLS server private key PEM (requires --tls-cert).
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Mandatory client CA certificate PEM for strict mTLS (`WebPkiClientVerifier`).
    #[arg(long, requires_all = ["tls_cert", "tls_key"])]
    mtls_ca_cert: Option<PathBuf>,
    /// Dedicated strict-mTLS machine-to-machine interconnect listener (e.g. `0.0.0.0:8443`)
    /// serving ONLY `/healthz`, GuardPort `/v1/*`, and AIFM Mode 2 `/api/v1/installations/*`.
    #[arg(
        long,
        requires_all = ["interconnect_tls_cert", "interconnect_tls_key", "interconnect_mtls_ca_cert"]
    )]
    interconnect_listen: Option<SocketAddr>,
    /// Server TLS certificate chain PEM for `--interconnect-listen`.
    #[arg(long, requires = "interconnect_listen")]
    interconnect_tls_cert: Option<PathBuf>,
    /// Server TLS private key PEM for `--interconnect-listen`.
    #[arg(long, requires = "interconnect_listen")]
    interconnect_tls_key: Option<PathBuf>,
    /// Mandatory client CA certificate PEM for strict mTLS on `--interconnect-listen`.
    #[arg(long, requires = "interconnect_listen")]
    interconnect_mtls_ca_cert: Option<PathBuf>,
    /// Optional Unleash GuardPort v1 / v1.1 (`EXT-GUARD`) configuration JSON file.
    #[arg(long)]
    guard_v1_config: Option<PathBuf>,
    /// Optional URL path prefix (e.g. `/tenant-a`) mounted in addition to `/v1/*`.
    #[arg(long, requires = "guard_v1_config")]
    guard_v1_prefix: Option<String>,
    /// Optional private `0700` state directory enabling managed persistent container sessions
    /// and automatic live kill-switch container destruction on `POST /v1/revocations`.
    #[arg(long, env = "AI_GUARD_PERSISTENT_SESSIONS_DIR")]
    persistent_sessions_dir: Option<PathBuf>,
    /// Container engine for managed persistent sessions (`docker` or `podman`).
    #[arg(long, default_value = "docker", requires = "persistent_sessions_dir")]
    persistent_sessions_engine: String,
    /// Operator allowlist of read-only GuardPort credential volumes mountable by persistent sessions.
    #[arg(long, requires = "persistent_sessions_dir")]
    persistent_sessions_allow_guard_creds_volume: Vec<String>,
    /// Operator allowlist of read-only public CA volumes mountable by persistent sessions.
    #[arg(long, requires = "persistent_sessions_dir")]
    persistent_sessions_allow_public_ca_volume: Vec<String>,
    /// Operator allowlist of isolated `--internal` container networks usable by persistent sessions.
    #[arg(long, requires = "persistent_sessions_dir")]
    persistent_sessions_allow_internal_network: Vec<String>,
    /// Operator allowlist of Egress Control Plane proxy URLs usable by persistent sessions.
    #[arg(long, requires = "persistent_sessions_dir")]
    persistent_sessions_allow_egress_proxy_url: Vec<String>,
    /// Also delete a persistent session's `/workspace` volume when destroyed by a live kill-switch.
    #[arg(long, default_value_t = false, requires = "persistent_sessions_dir")]
    persistent_sessions_remove_workspace_on_kill: bool,
    /// Adaptive deployment profile advertised by `/api/v1/status` and `/api/v1/human/capabilities`.
    /// Defaults automatically from active configuration (`kubernetes`, `enterprise`, or `local_compose`).
    #[arg(long, env = "AI_GUARD_DEPLOYMENT_MODE", value_parser = ["local_compose", "enterprise", "kubernetes"])]
    deployment_mode: Option<String>,
    /// Optional opt-in local/internal OpenAI-compatible AI policy explanation endpoint.
    #[arg(long, env = "AI_GUARD_AI_ASSISTANT_URL")]
    ai_assistant_url: Option<String>,
    /// Model identifier for the optional AI policy assistant (requires `--ai-assistant-url`).
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_MODEL",
        requires = "ai_assistant_url"
    )]
    ai_assistant_model: Option<String>,
    /// Optional private 0600 API key file for the AI policy assistant (requires `--ai-assistant-url`).
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_KEY_FILE",
        requires = "ai_assistant_url"
    )]
    ai_assistant_key_file: Option<PathBuf>,
    /// Optional explicit public CA bundle PEM for the AI policy assistant HTTPS endpoint.
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_CA_FILE",
        requires = "ai_assistant_url"
    )]
    ai_assistant_ca_file: Option<PathBuf>,
    /// Optional mTLS client certificate chain PEM for the AI policy assistant.
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_CLIENT_CERT_FILE",
        hide_env_values = true,
        requires_all = ["ai_assistant_url", "ai_assistant_client_key"]
    )]
    ai_assistant_client_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM for the AI policy assistant.
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_CLIENT_KEY_FILE",
        hide_env_values = true,
        requires_all = ["ai_assistant_url", "ai_assistant_client_cert"]
    )]
    ai_assistant_client_key: Option<PathBuf>,
    /// Disable reasoning/thinking tokens via `chat_template_kwargs` for the AI policy assistant.
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_DISABLE_THINKING",
        default_value_t = false,
        requires = "ai_assistant_url"
    )]
    ai_assistant_disable_thinking: bool,
    /// Total request deadline in seconds for the AI policy assistant (default 6).
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_TIMEOUT_SECONDS",
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=api::ai_assistant::MAX_AI_ASSISTANT_TIMEOUT_SECONDS),
        requires = "ai_assistant_url"
    )]
    ai_assistant_timeout_seconds: Option<u64>,
    /// Explicitly allow plain HTTP to loopback ONLY (`127.0.0.1`/`[::1]`/`localhost`) for local AI assistant.
    #[arg(
        long,
        env = "AI_GUARD_AI_ASSISTANT_ALLOW_LOCAL_HTTP",
        default_value_t = false,
        requires = "ai_assistant_url"
    )]
    ai_assistant_allow_local_http: bool,
    /// Optional operator-configured worker images advertised in `/api/v1/human/capabilities`.
    #[arg(long, env = "AI_GUARD_WORKER_IMAGES", value_delimiter = ',')]
    worker_images: Vec<String>,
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
        || args.jev_local_key_file.is_some()
        || args.jev_local_disable_thinking;
    let mtls_paired = args.jev_client_cert.is_some() == args.jev_client_key.is_some();
    let has_mtls = args.jev_client_cert.is_some() || args.jev_client_key.is_some();
    let selected = match selection {
        Some(("typesafe", source)) => SelectedJev::TypeSafe(source),
        Some(("rust-rules", source)) => SelectedJev::RustRules(source),
        Some(("local-openai", source)) => SelectedJev::Local(source),
        Some(_) => anyhow::bail!("Invalid Jev backend selection"),
        None if args.jev_url.is_some() => {
            anyhow::bail!(
                "Implicit legacy Jev selection via --jev-url is removed in V1; pass --jev-backend typesafe explicitly"
            )
        }
        None => SelectedJev::Disabled,
    };
    let valid = match selected {
        SelectedJev::Disabled => {
            !typesafe
                && !local
                && args.jev_rules_catalog.is_none()
                && !args.jev_allow_local_http
                && args.jev_ca_file.is_none()
                && !has_mtls
        }
        SelectedJev::TypeSafe(_) => {
            !local
                && args.jev_rules_catalog.is_none()
                && mtls_paired
                && args.jev_url.is_some()
                && args.jev_key_file.is_some()
                && args.jev_model.is_some()
                && args
                    .jev_min_confidence
                    .is_none_or(|value| (0.0..=1.0).contains(&value))
        }
        SelectedJev::RustRules(_) => {
            !typesafe
                && !local
                && !args.jev_allow_local_http
                && args.jev_ca_file.is_none()
                && !has_mtls
        }
        SelectedJev::Local(_) => {
            !typesafe
                && args.jev_rules_catalog.is_none()
                && mtls_paired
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
    let mut trust = args
        .jev_ca_file
        .as_deref()
        .map(JevTrust::from_ca_file)
        .transpose()?
        .unwrap_or_default();
    if let (Some(cert), Some(key)) = (&args.jev_client_cert, &args.jev_client_key) {
        trust = trust.with_client_identity_files(cert, key)?;
    }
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
    /// Relay the client key set by the ai-guard ingress instead of naming this
    /// listener's TCP peer (OPUS-028). Requires a dashboard NetworkPolicy.
    #[arg(long, requires = "oidc_web_origin")]
    trust_ingress_client_key: bool,
    /// Adaptive deployment profile advertised by dashboard `/api/v1/status`.
    #[arg(long, env = "AI_GUARD_DEPLOYMENT_MODE", default_value = "local_compose", value_parser = ["local_compose", "enterprise", "kubernetes"])]
    deployment_mode: String,
    /// Enable dashboard proxying of `/api/v1/human/persistent-sessions*` when the gateway has
    /// `--persistent-sessions-dir` configured. Disabled routes stay opaque `404`.
    #[arg(
        long,
        env = "AI_GUARD_PERSISTENT_SESSIONS_ENABLED",
        default_value_t = false
    )]
    persistent_sessions_enabled: bool,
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
    /// CIDR of the reverse proxies (Traefik Pods) whose last X-Forwarded-For
    /// hop names the browser on the dashboard relay (OPUS-028). Comma list.
    #[arg(long = "trusted-forwarder", value_name = "CIDR", value_delimiter = ',')]
    trusted_forwarders: Vec<String>,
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

#[cfg(unix)]
fn read_projected_compose_secret_in(parent_dir: &Path, path: &Path) -> Result<String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let abs_parent = absolute_path(parent_dir)?;
    let abs = absolute_path(path)?;
    anyhow::ensure!(
        abs.parent() == Some(abs_parent.as_path()),
        "Le secret projeté doit résider directement dans le répertoire de secrets monté"
    );
    let parent_meta = std::fs::symlink_metadata(&abs_parent)
        .context("Impossible de vérifier le répertoire des secrets montés")?;
    anyhow::ensure!(
        parent_meta.file_type().is_dir() && parent_meta.mode() & 0o022 == 0,
        "Le répertoire des secrets montés doit être un répertoire non modifiable par groupe/autres"
    );
    let open = || {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&abs)
            .context("Impossible de lire le fichier de secret projeté")
    };
    let mut file = open()?;
    let facts = file.metadata()?;
    anyhow::ensure!(
        facts.is_file()
            && facts.nlink() == 1
            && matches!(facts.mode() & 0o7777, 0o400 | 0o444 | 0o600)
            && facts.len() <= 1025,
        "Le fichier de secret projeté exige un fichier régulier à lien unique en mode 0400, 0444 ou 0600"
    );
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(1026)
        .read_to_end(&mut bytes)?;
    let identity = |m: &std::fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.nlink(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    anyhow::ensure!(
        bytes.len() as u64 == facts.len()
            && bytes.len() <= 1025
            && identity(&facts) == identity(&file.metadata()?)
            && identity(&facts) == identity(&open()?.metadata()?),
        "Le fichier de secret projeté a changé pendant sa lecture"
    );
    agentsandbox::human_authority::private_input::parse_private_token_file(&bytes)
}

#[cfg(unix)]
fn gateway_secret_policy(
    path: &Path,
    container_listen: bool,
) -> agentsandbox::secret_reload::SecretFilePolicy {
    if container_listen
        && absolute_path(path)
            .ok()
            .is_some_and(|abs| abs.starts_with(Path::new("/run/secrets")))
    {
        agentsandbox::secret_reload::SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData
    } else {
        agentsandbox::secret_reload::SecretFilePolicy::PrivateOrK8sAtomicData
    }
}

#[cfg(unix)]
fn read_gateway_secret_file(path: &Path, container_listen: bool) -> Result<String> {
    if container_listen
        && absolute_path(path)
            .ok()
            .is_some_and(|abs| abs.parent() == Some(Path::new("/run/secrets")))
    {
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let read = agentsandbox::secret_reload::read_secret_file(
                path,
                1025,
                agentsandbox::secret_reload::SecretFilePolicy::ContainerProjectedSecretOrK8sAtomicData,
            )?;
            return agentsandbox::human_authority::private_input::parse_private_token_file(
                read.bytes(),
            );
        }
        return read_projected_compose_secret_in(Path::new("/run/secrets"), path);
    }
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        let read = agentsandbox::secret_reload::read_secret_file(
            path,
            1025,
            gateway_secret_policy(path, container_listen),
        )?;
        return agentsandbox::human_authority::private_input::parse_private_token_file(
            read.bytes(),
        );
    }
    read_token(path)
}

#[cfg(not(unix))]
fn read_gateway_secret_file(path: &Path, _container_listen: bool) -> Result<String> {
    read_token(path)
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
    service: &'static str,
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
                agentsandbox::observability::log_service_event(
                    service,
                    "warn",
                    "service.drain_timeout",
                    &[("drain_timeout_s", serde_json::json!(5))],
                );
            }
        }
    }
    Ok(())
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
        args.human_source_mode == "owned_sources",
        "--human-source-mode legacy is removed in V1: dashboard operates exclusively in owned_sources mode with --shared-tenants"
    );
    anyhow::ensure!(
        args.shared_tenants,
        "owned human dashboard requires --shared-tenants; no viewer fallback"
    );
    Ok(())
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

type AifmAttachment = (
    std::sync::Arc<agentsandbox::aifm::AifmService>,
    std::sync::Arc<agentsandbox::policy::LivePolicyHandle>,
    Redactor,
);

async fn serve_owned_human_gateway(
    args: &GatewayArgs,
    tenants: Vec<gateway_config::ConfiguredTenant>,
    policy: Policy,
    policy_bytes: Vec<u8>,
    jev: Option<JevBackend>,
    redactor: Redactor,
) -> Result<()> {
    let guard_v1_config = match args.guard_v1_config.as_deref() {
        Some(path) => {
            let mut cfg = agentsandbox::guard_v1::policy::GuardV1Config::load_from_file(path)?;
            if let Some(prefix) = &args.guard_v1_prefix {
                cfg.set_path_prefix_override(prefix.clone())?;
            }
            Some(cfg)
        }
        None => None,
    };
    let redactor = match &guard_v1_config {
        Some(cfg) => redactor.union(&Redactor::new(cfg.redaction_secrets())),
        None => redactor,
    };
    let aifm_attachment = match args.aifm_config.as_deref() {
        Some(aifm_path) => Some(agentsandbox::aifm::AifmService::open_from_config(
            aifm_path,
            policy.clone(),
            &policy_bytes,
            Some(args.policy.clone()),
            &redactor,
        )?),
        None => None,
    };
    let redactor = match &aifm_attachment {
        Some((_, _, aifm_redactor)) => redactor.union(aifm_redactor),
        None => redactor,
    };
    let ai_assistant = match args.ai_assistant_url.as_deref() {
        Some(endpoint) => {
            let model = args
                .ai_assistant_model
                .clone()
                .context("--ai-assistant-model is required with --ai-assistant-url")?;
            let api_key = args
                .ai_assistant_key_file
                .as_deref()
                .map(|path| read_gateway_secret_file(path, args.container_listen))
                .transpose()?;
            let mut trust = args
                .ai_assistant_ca_file
                .as_deref()
                .map(JevTrust::from_ca_file)
                .transpose()?
                .unwrap_or_default();
            if let (Some(cert), Some(key)) = (
                &args.ai_assistant_client_cert,
                &args.ai_assistant_client_key,
            ) {
                trust = trust.with_client_identity_files(cert, key)?;
            }
            let client =
                api::ai_assistant::AiAssistantClient::new(api::ai_assistant::AiAssistantConfig {
                    endpoint: endpoint.to_owned(),
                    model,
                    api_key,
                    allow_local_http: args.ai_assistant_allow_local_http,
                    trust,
                    timeout_seconds: args
                        .ai_assistant_timeout_seconds
                        .unwrap_or(api::ai_assistant::DEFAULT_AI_ASSISTANT_TIMEOUT_SECONDS),
                })?
                .with_disable_thinking(args.ai_assistant_disable_thinking);
            Some(client)
        }
        None => None,
    };
    let redactor = match &ai_assistant {
        Some(client) => redactor.union(&Redactor::new(client.redaction_secrets())),
        None => redactor,
    };
    let public_tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(
            agentsandbox::tls::ServerIdentity::from_files_with_client_ca(
                cert,
                key,
                args.mtls_ca_cert.as_deref(),
            )?,
        ),
        _ => None,
    };
    let interconnect_tls = match (
        args.interconnect_listen,
        &args.interconnect_tls_cert,
        &args.interconnect_tls_key,
        &args.interconnect_mtls_ca_cert,
    ) {
        (Some(addr), Some(cert), Some(key), Some(ca)) => {
            validate_bind(addr, args.container_listen)?;
            anyhow::ensure!(
                addr.port() == 0 || (addr != args.listen && args.control_listen != Some(addr)),
                "--interconnect-listen must not collide with --listen or --control-listen"
            );
            Some((
                addr,
                agentsandbox::tls::ServerIdentity::from_files_with_client_ca(
                    cert,
                    key,
                    Some(ca.as_path()),
                )?,
            ))
        }
        (None, None, None, None) => None,
        _ => anyhow::bail!(
            "--interconnect-listen requires --interconnect-tls-cert, --interconnect-tls-key, and --interconnect-mtls-ca-cert"
        ),
    };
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
    serve_prepared_owned_human_gateway(
        args,
        tenants,
        prepared,
        policy,
        jev,
        redactor,
        aifm_attachment,
        guard_v1_config,
        ai_assistant,
        public_tls,
        interconnect_tls,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_prepared_owned_human_gateway(
    args: &GatewayArgs,
    tenants: Vec<gateway_config::ConfiguredTenant>,
    prepared: gateway_config::human_sources::OwnedGatewaySources,
    policy: Policy,
    jev: Option<JevBackend>,
    redactor: Redactor,
    aifm_attachment: Option<AifmAttachment>,
    guard_v1_config: Option<agentsandbox::guard_v1::policy::GuardV1Config>,
    ai_assistant: Option<api::ai_assistant::AiAssistantClient>,
    public_tls: Option<agentsandbox::tls::ServerIdentity>,
    interconnect_tls: Option<(SocketAddr, agentsandbox::tls::ServerIdentity)>,
) -> Result<()> {
    let policies = GatewaySessionPolicies::from_tenants(&tenants);
    let mysql_tenants = tenants
        .iter()
        .filter(|tenant| tenant.storage.is_owned_mysql())
        .map(|tenant| tenant.tenant_id.clone())
        .collect::<Vec<_>>();
    let mut state = GatewayState::for_owned_human_sources(prepared.bundle, policy, jev, redactor)?;
    if let Some(raw_mode) = args.deployment_mode.as_deref() {
        let mode = agentsandbox::build_identity::DeploymentMode::from_str_checked(raw_mode)
            .context("unsupported --deployment-mode value")?;
        state = state.with_deployment_mode(mode);
    }
    if !args.worker_images.is_empty() {
        state = state.with_worker_images(args.worker_images.clone());
    }
    if let Some(assistant) = ai_assistant {
        state = state.with_ai_assistant(assistant)?;
    }
    let aifm_banner = if let Some((aifm_service, _live_policy, aifm_redactor)) = aifm_attachment {
        let banner = (aifm_service.tenant_id(), aifm_service.installation_id());
        state = state.with_aifm(aifm_service, aifm_redactor)?;
        Some(banner)
    } else {
        None
    };
    let guard_v1_enabled = guard_v1_config.is_some();
    if let Some(cfg) = guard_v1_config {
        state = state.with_guard_v1(cfg)?;
    }
    let persistent_sessions_watcher = if let Some(ps_dir) = &args.persistent_sessions_dir {
        let engine = match args.persistent_sessions_engine.as_str() {
            "docker" => agentsandbox::persistent_session::ContainerEngineKind::Docker,
            "podman" => agentsandbox::persistent_session::ContainerEngineKind::Podman,
            other => anyhow::bail!(
                "unsupported --persistent-sessions-engine `{other}` (expected `docker` or `podman`)"
            ),
        };
        let ps_policy = agentsandbox::persistent_session::PersistentSessionPolicyV1 {
            allowed_guard_creds_volumes: args
                .persistent_sessions_allow_guard_creds_volume
                .iter()
                .cloned()
                .collect(),
            allowed_public_ca_volumes: args
                .persistent_sessions_allow_public_ca_volume
                .iter()
                .cloned()
                .collect(),
            allowed_internal_networks: args
                .persistent_sessions_allow_internal_network
                .iter()
                .cloned()
                .collect(),
            allowed_egress_proxy_urls: args
                .persistent_sessions_allow_egress_proxy_url
                .iter()
                .cloned()
                .collect(),
        };
        ps_policy
            .validate()
            .map_err(|err| anyhow::anyhow!("invalid persistent session policy: {err}"))?;
        let revocation_source =
            Arc::new(api::GatewayPersistentRevocationSource::new(state.clone()));
        let runtime = Arc::new(agentsandbox::persistent_session::CliContainerRuntime::new(
            engine,
        ));
        let ps_cfg = agentsandbox::persistent_session::PersistentSessionManagerConfig {
            policy: ps_policy,
            kill_switch: Some(Arc::clone(state.kill_switch())),
            revocation_source: Some(Arc::clone(&revocation_source) as _),
            ..agentsandbox::persistent_session::PersistentSessionManagerConfig::default()
        };
        let manager = Arc::new(
            agentsandbox::persistent_session::PersistentSessionManager::open_with_config(
                ps_dir, runtime, ps_cfg,
            )
            .map_err(|err| anyhow::anyhow!("failed to open persistent session manager: {err}"))?,
        );
        let watcher = manager.spawn_reconciling_kill_switch_watcher(
            state.kill_switch(),
            revocation_source,
            agentsandbox::persistent_session::KillSwitchWatcherConfig {
                remove_workspace_volume: args.persistent_sessions_remove_workspace_on_kill,
                ..agentsandbox::persistent_session::KillSwitchWatcherConfig::default()
            },
        );
        state = state.with_persistent_sessions(manager);
        Some(watcher)
    } else {
        None
    };
    let persistent_sessions_enabled = persistent_sessions_watcher.is_some();
    let tls_banner = public_tls.as_ref().map(|id| {
        if id.requires_client_auth() {
            "TLS 1.2+/1.3 + strict mTLS"
        } else {
            "TLS 1.2+/1.3"
        }
    });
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
    // AUD-P5-AIGUARD-010 & AUD-P5-AIGUARD-024: Background maintenance loop for
    // (a) retrying unconfirmed AIFM kill-switch K8s Job deletions,
    // (b) reaping TTL-expired and idle_sleep persistent workspaces, and
    // (c) hot-draining GuardPort revocation catch-up debt without cold restarts.
    let maintenance_state = state.clone();
    let maintenance_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // First tick fires immediately to reconcile any residual state on startup.
        loop {
            interval.tick().await;
            maintenance_state.run_background_maintenance_tick().await;
        }
    });
    let control = args
        .control_listen
        .map(|address| (address, api::gateway_control_router(state.clone())));
    let interconnect = interconnect_tls.map(|(address, tls)| {
        (
            address,
            api::gateway_interconnect_router(state.clone()),
            tls,
        )
    });
    let router = api::gateway_router(state);
    let router = if args.oidc_trust_relay_client_key {
        api::trust_relay_client_key(router)
    } else {
        router
    };
    let serve_result = server
        .serve_with_tls_and_interconnect(
            (args.listen, router),
            control,
            interconnect,
            public_tls,
            shutdown_signal()?,
            move |listen, _, interconnect_addr| {
                agentsandbox::observability::log_service_event(
                    agentsandbox::observability::SERVICE_GATEWAY,
                    "info",
                    "service.started",
                    &[
                        ("listen", serde_json::json!(listen.to_string())),
                        ("human_source_mode", serde_json::json!("owned_sources")),
                        ("tls_transport", serde_json::json!(tls_banner)),
                        (
                            "interconnect_listen",
                            serde_json::json!(interconnect_addr.map(|a| a.to_string())),
                        ),
                        ("guard_v1_enabled", serde_json::json!(guard_v1_enabled)),
                        (
                            "persistent_sessions_enabled",
                            serde_json::json!(persistent_sessions_enabled),
                        ),
                        (
                            "aifm_tenant_id",
                            serde_json::json!(aifm_banner.map(|(t, _)| t.to_string())),
                        ),
                        (
                            "aifm_installation_id",
                            serde_json::json!(aifm_banner.map(|(_, i)| i.to_string())),
                        ),
                        ("mysql_tenants", serde_json::json!(mysql_tenants)),
                    ],
                );
                Ok(())
            },
        )
        .await;
    maintenance_task.abort();
    if let Some(watcher) = persistent_sessions_watcher {
        watcher.abort();
    }
    serve_result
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
    let matches = Cli::command().get_matches();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .context("build tokio runtime")?;
    runtime.block_on(run(matches))
}

async fn run(matches: clap::ArgMatches) -> Result<()> {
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
        Command::Kubernetes(args) => agentsandbox::kubernetes_cli::execute(args).await?,
        Command::LocalPro(args) => agentsandbox::local_pro::execute(args).await?,
        Command::PersistentSession(args) => {
            agentsandbox::persistent_session::run_persistent_session_cli(args)?
        }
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
            let tenants_path = args
                .tenants_file
                .as_deref()
                .context("owned human tenant configuration required")?;
            let tenants = gateway_config::load_owned_tenants(tenants_path)?;
            let mut secrets = Vec::new();
            let jev = match selected_jev {
                SelectedJev::Disabled => None,
                SelectedJev::TypeSafe(source) => {
                    let key_path = args
                        .jev_key_file
                        .as_deref()
                        .context("TypeSafe key file required")?;
                    let key = read_gateway_secret_file(key_path, args.container_listen)?;
                    validate_credential_separation(&key, secrets.iter().map(String::as_str))?;
                    secrets.push(key);
                    #[cfg(unix)]
                    let client = JevClient::new_with_key_file(
                        args.jev_url.as_deref().context("TypeSafe URL required")?,
                        key_path,
                        gateway_secret_policy(key_path, args.container_listen),
                        args.jev_model
                            .clone()
                            .context("TypeSafe requested model required")?,
                        args.jev_min_confidence.unwrap_or(0.85),
                        args.jev_allow_local_http,
                        jev_trust.clone(),
                    )?;
                    #[cfg(not(unix))]
                    let client = JevClient::new_with_trust(
                        args.jev_url.as_deref().context("TypeSafe URL required")?,
                        secrets.last().cloned().unwrap_or_default(),
                        args.jev_model
                            .clone()
                            .context("TypeSafe requested model required")?,
                        args.jev_min_confidence.unwrap_or(0.85),
                        args.jev_allow_local_http,
                        jev_trust.clone(),
                    )?;
                    Some(JevBackend::typesafe(client, source))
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
                        .map(|path| read_gateway_secret_file(path, args.container_listen))
                        .transpose()?;
                    if let Some(key) = &key {
                        validate_credential_separation(key, secrets.iter().map(String::as_str))?;
                        secrets.push(key.clone());
                    }
                    Some(
                        JevBackend::local_openai_with_trust_and_timeout(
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
                        )?
                        .with_local_disable_thinking(args.jev_local_disable_thinking),
                    )
                }
            };
            let redactor = Redactor::new(vec![]).union(&Redactor::new(secrets));
            if let Some(backend) = &jev {
                backend.validate_redaction(&redactor)?;
            }
            let policy_bytes = read_trusted_policy_file(&args.policy)?;
            let policy: Policy =
                serde_json::from_slice(&policy_bytes).context("Politique locale invalide")?;
            gateway_config::validate_policies_for(&tenants, args.max_events, args.audit_max_bytes)?;
            return serve_owned_human_gateway(&args, tenants, policy, policy_bytes, jev, redactor)
                .await;
        }
        Command::Dashboard(args) => {
            validate_bind(args.listen, args.container_listen)?;
            validate_dashboard_args(&args)?;
            anyhow::ensure!(
                args.front_dir.join("index.html").is_file(),
                "Front absent : exécuter npm ci && npm run build dans front/"
            );
            let deployment_mode = agentsandbox::build_identity::DeploymentMode::from_str_checked(
                &args.deployment_mode,
            )
            .context("unsupported --deployment-mode value")?;
            let router = api::dashboard_router_with_options(
                &args.upstream,
                None,
                args.front_dir,
                args.oidc_web_origin,
                true,
                deployment_mode,
                args.persistent_sessions_enabled,
            )?;
            let router = if args.trust_ingress_client_key {
                api::trust_relay_client_key(router)
            } else {
                router
            };
            let shutdown = shutdown_signal()?;
            let listener = tokio::net::TcpListener::bind(args.listen).await?;
            agentsandbox::observability::log_service_event(
                agentsandbox::observability::SERVICE_DASHBOARD,
                "info",
                "service.started",
                &[
                    (
                        "listen",
                        serde_json::json!(listener.local_addr()?.to_string()),
                    ),
                    (
                        "human_source_mode",
                        serde_json::json!(args.human_source_mode.to_string()),
                    ),
                ],
            );
            serve_http(
                agentsandbox::observability::SERVICE_DASHBOARD,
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
            let mut dashboard = agentsandbox::ingress::ingress_router(&args.dashboard_upstream)?;
            if !args.trusted_forwarders.is_empty() {
                let cidrs = args
                    .trusted_forwarders
                    .iter()
                    .map(|raw| {
                        agentsandbox::egress::IpCidrV1::parse(raw)
                            .map_err(|_| anyhow::anyhow!("invalid --trusted-forwarder {raw}"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                dashboard = agentsandbox::ingress::trust_forwarders(dashboard, cidrs);
            }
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
            agentsandbox::observability::log_service_event(
                agentsandbox::observability::SERVICE_INGRESS,
                "info",
                "service.started",
                &[
                    (
                        "gateway_listen",
                        serde_json::json!(gateway_listener.local_addr()?.to_string()),
                    ),
                    (
                        "dashboard_listen",
                        serde_json::json!(dashboard_listener.local_addr()?.to_string()),
                    ),
                    (
                        "control_listen",
                        serde_json::json!(
                            control_listener
                                .as_ref()
                                .and_then(|l| l.local_addr().ok())
                                .map(|a| a.to_string())
                        ),
                    ),
                ],
            );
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
                        agentsandbox::observability::log_service_event(
                            agentsandbox::observability::SERVICE_INGRESS,
                            "warn",
                            "service.drain_timeout",
                            &[("drain_timeout_s", serde_json::json!(5))],
                        );
                    }
                }
            }
        }
        Command::HttpRelay(args) => {
            validate_bind(args.listen, args.container_listen)?;
            let router = agentsandbox::ingress::ingress_router(&args.upstream)?;
            let shutdown = shutdown_signal()?;
            let listener = tokio::net::TcpListener::bind(args.listen).await?;
            agentsandbox::observability::log_service_event(
                agentsandbox::observability::SERVICE_HTTP_RELAY,
                "info",
                "service.started",
                &[(
                    "listen",
                    serde_json::json!(listener.local_addr()?.to_string()),
                )],
            );
            serve_http(
                agentsandbox::observability::SERVICE_HTTP_RELAY,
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
            agentsandbox::observability::log_service_event(
                agentsandbox::observability::SERVICE_MODEL_INGRESS,
                "info",
                "service.started",
                &[
                    (
                        "listen",
                        serde_json::json!(listener.local_addr()?.to_string()),
                    ),
                    (
                        "exchange_timeout_seconds",
                        serde_json::json!(args.exchange_timeout_seconds),
                    ),
                ],
            );
            agentsandbox::tls::serve(listener, router, identity, shutdown).await?;
        }
        Command::WebEgressMediator(args) => {
            agentsandbox::egress::web_mediator_cli::run_cli(args).await?;
        }
        Command::QualifyG07Subscription(args) => {
            agentsandbox::qualify_g07_oauth::run_cli(args)?;
        }
        Command::ContainerInit(args) => {
            agentsandbox::container_init::execute(args)?;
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
            role_name,
            installation_id,
        } => {
            let root = absolute_path(&root)
                .and_then(|root| Directory::open_existing(&root))
                .map_err(|_| anyhow::anyhow!("private enforcer root validation failed"))?;
            if !full3_fresh {
                anyhow::ensure!(
                    role_name.is_none() && installation_id.is_none(),
                    "existing/recovery role does not accept fresh role metadata"
                );
            }
            if full3_fresh {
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
                anyhow::bail!(
                    "legacy unsealed __broker-enforcer mode is removed in V1; use --full3-fresh, --full3-existing, or --recovery-only"
                );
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
    fn legacy_human_subcommands_are_removed_in_v1() {
        let gateway = Cli::try_parse_from(["agentsandbox", "gateway"]).unwrap();
        assert!(matches!(
            gateway.command,
            Command::Gateway(args) if args.max_events == 100_000
        ));

        for removed in [
            "provision",
            "resume-provision",
            "apply",
            "provision-legacy-session-target",
            "prepare-legacy-session",
            "confirm-legacy-session",
        ] {
            assert!(
                Cli::try_parse_from(["agentsandbox", "human", removed]).is_err(),
                "legacy human subcommand `{removed}` must be refused in V1"
            );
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
    fn v1_gateway_and_dashboard_refuse_legacy_mode_and_removed_local_flags() {
        for flag in [
            "--audit-capacity-file",
            "--workload-audit-file",
            "--relay-retention-file",
            "--egress-policy-file",
            "--initialize-supervised-stores",
            "--data",
        ] {
            let Err(error) = Cli::try_parse_from(["agentsandbox", "gateway", flag, "value"]) else {
                panic!("removed legacy gateway flag accepted: {flag}");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        }
        assert!(
            Cli::try_parse_from(["agentsandbox", "gateway", "--initialize-oidc-audit"]).is_err()
        );
        assert!(
            gateway_config::validate_human_mode("legacy", None, None, None).is_err(),
            "gateway --human-source-mode legacy must be refused in V1"
        );
        let legacy_dashboard = match Cli::try_parse_from([
            "agentsandbox",
            "dashboard",
            "--human-source-mode",
            "legacy",
            "--shared-tenants",
        ])
        .unwrap()
        .command
        {
            Command::Dashboard(args) => args,
            _ => unreachable!(),
        };
        assert!(
            validate_dashboard_args(&legacy_dashboard).is_err(),
            "dashboard --human-source-mode legacy must fail closed in V1"
        );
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
        let implicit_legacy = gateway_arguments(&[
            "--jev-url",
            "https://example.invalid/v1/systemone",
            "--jev-model",
            "fixture",
            "--jev-key-file",
            "/nonexistent-fixture/key",
        ]);
        assert!(
            select_jev(&implicit_legacy, None).is_err(),
            "implicit legacy --jev-url without --jev-backend typesafe must fail closed in V1"
        );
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
    fn jev_and_ai_assistant_mtls_and_disable_thinking_flags_fail_closed() {
        // Missing pair member rejected by clap for both Jev and AI assistant.
        for bad_cli in [
            vec!["--jev-client-cert", "/tmp/c.pem"],
            vec!["--jev-client-key", "/tmp/k.pem"],
            vec![
                "--ai-assistant-url",
                "https://local-llm.ovtp-local-llm.svc.cluster.local:8443/v1/chat/completions",
                "--ai-assistant-model",
                "nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB",
                "--ai-assistant-client-cert",
                "/tmp/c.pem",
            ],
            vec![
                "--ai-assistant-url",
                "https://local-llm.ovtp-local-llm.svc.cluster.local:8443/v1/chat/completions",
                "--ai-assistant-model",
                "nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB",
                "--ai-assistant-timeout-seconds",
                "13",
            ],
            vec!["--ai-assistant-disable-thinking"],
        ] {
            assert!(
                Cli::try_parse_from(["agentsandbox", "gateway"].into_iter().chain(bad_cli))
                    .is_err()
            );
        }
        // mTLS flags rejected when Jev is Disabled or RustRules; disable-thinking only on local-openai.
        for bad_sel in [
            vec![
                "--jev-client-cert",
                "/tmp/c.pem",
                "--jev-client-key",
                "/tmp/k.pem",
            ],
            vec![
                "--jev-backend",
                "rust-rules",
                "--jev-client-cert",
                "/tmp/c.pem",
                "--jev-client-key",
                "/tmp/k.pem",
            ],
            vec!["--jev-local-disable-thinking"],
            vec![
                "--jev-backend",
                "rust-rules",
                "--jev-local-disable-thinking",
            ],
            vec![
                "--jev-backend",
                "typesafe",
                "--jev-url",
                "https://api.typesafe.ai/v1/systemone",
                "--jev-key-file",
                "/tmp/k",
                "--jev-model",
                "jev-latest",
                "--jev-local-disable-thinking",
            ],
        ] {
            assert!(select_jev(&gateway_arguments(&bad_sel), None).is_err());
        }
        // Valid local-openai mTLS + disable-thinking + ai-assistant mTLS + disable-thinking + timeout 8.
        let ok = gateway_arguments(&[
            "--jev-backend",
            "local-openai",
            "--jev-local-url",
            "https://local-llm.ovtp-local-llm.svc.cluster.local:8443/v1/chat/completions",
            "--jev-local-model",
            "nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB",
            "--jev-local-disable-thinking",
            "--jev-ca-file",
            "/run/local-llm/ca.crt",
            "--jev-client-cert",
            "/run/local-llm/tls.crt",
            "--jev-client-key",
            "/run/local-llm/tls.key",
            "--ai-assistant-url",
            "https://local-llm.ovtp-local-llm.svc.cluster.local:8443/v1/chat/completions",
            "--ai-assistant-model",
            "nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB",
            "--ai-assistant-ca-file",
            "/run/local-llm/ca.crt",
            "--ai-assistant-client-cert",
            "/run/local-llm/tls.crt",
            "--ai-assistant-client-key",
            "/run/local-llm/tls.key",
            "--ai-assistant-disable-thinking",
            "--ai-assistant-timeout-seconds",
            "12",
        ]);
        assert!(matches!(select_jev(&ok, None), Ok(SelectedJev::Local(_))));
        assert!(ok.jev_local_disable_thinking);
        assert!(ok.ai_assistant_disable_thinking);
        assert_eq!(ok.ai_assistant_timeout_seconds, Some(12));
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
    fn legacy_fresh_enforcer_flag_is_removed_in_v1() {
        let base = [
            "agentsandbox",
            "__broker-enforcer",
            "--root",
            "/private/fixture",
            "--max-slots",
            "1",
        ];
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--legacy-fresh",
                "--role-name",
                "native-legacy",
            ]))
            .is_err(),
            "--legacy-fresh must be rejected in V1"
        );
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

    #[cfg(unix)]
    #[test]
    fn v11_projected_compose_secret_accepts_0444_without_weakening_host_read_token() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let secrets_dir = root.path().join("secrets");
        std::fs::create_dir(&secrets_dir).unwrap();
        std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let secret = "jev-compose-secret-0123456789abcdef";
        let jev_0444 = secrets_dir.join("jev");
        std::fs::write(&jev_0444, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&jev_0444, std::fs::Permissions::from_mode(0o444)).unwrap();

        // Host mode (!container_listen) MUST still reject 0444.
        assert!(read_gateway_secret_file(&jev_0444, false).is_err());
        // Projected Compose mount accepts regular single-link 0444 secret.
        assert_eq!(
            read_projected_compose_secret_in(&secrets_dir, &jev_0444).unwrap(),
            secret
        );

        // Writable 0644, executable 0445, symlink, and hardlink remain rejected.
        let bad_0644 = secrets_dir.join("jev.0644");
        std::fs::write(&bad_0644, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&bad_0644, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_projected_compose_secret_in(&secrets_dir, &bad_0644).is_err());

        let bad_exec = secrets_dir.join("jev.0445");
        std::fs::write(&bad_exec, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&bad_exec, std::fs::Permissions::from_mode(0o445)).unwrap();
        assert!(read_projected_compose_secret_in(&secrets_dir, &bad_exec).is_err());

        let sym = secrets_dir.join("jev.sym");
        std::os::unix::fs::symlink(&jev_0444, &sym).unwrap();
        assert!(read_projected_compose_secret_in(&secrets_dir, &sym).is_err());

        let hard = secrets_dir.join("jev.hard");
        let hard_alias = secrets_dir.join("jev.hard.alias");
        std::fs::write(&hard, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::hard_link(&hard, &hard_alias).unwrap();
        assert!(read_projected_compose_secret_in(&secrets_dir, &hard).is_err());
    }
}
