//! Operator entry for the R2 lifecycle, read-only workspace observation, and
//! Mode 1 effectful Kubernetes session execution (`run`, `export`, `stop`,
//! `reconcile`, `status`, `prepare`, `abandon`, `observe-workspace`).
use super::{
    DoctorArgs, LoadedConnection, load_activation, load_connection, write_inspection_report,
};
use crate::{
    broker::held_create_client::{
        HeldCreateClientScope,
        sessions::{SessionControlClientV2, SessionControlErrorV2},
    },
    control::kubernetes_session::{
        KubernetesSessionReservationIntentV2, KubernetesSessionReservationStateDataV2,
        effects::{
            KubernetesSessionDeadlineArmV2, KubernetesSessionEffectStateV2,
            KubernetesSessionEffectSubjectV2 as Subject,
        },
    },
    control_fs::{Directory, PrivateFile},
    redaction::Redactor,
    runtime::kubernetes::{
        KubernetesError, KubernetesRuntime, KubernetesSessionWorkspaceClaimV2,
        bootstrap::{BootstrapCapacity, RESERVED_BYTES},
        session::{
            SessionBootstrapBindingV2, SessionJournal, SessionJournalProtection, SessionPhaseV2,
        },
        session_admission::{KubernetesSessionActivationV2, KubernetesSessionAdmissionV2},
        session_attach::AttachAttemptV2,
        session_driver::{
            SessionDriverErrorV2, SessionDriverV2, SessionDriverWaitsV2,
            observe_provisioned_workspace,
        },
        session_instance::{KubernetesSessionRuntimeError, SessionInstanceV2},
        session_lifecycle::remote::{self, RemoteSessionErrorV2},
        session_pod::{
            KubernetesSessionPodRequestV2, SessionPodPurposeV2, session_workspace_claim_name,
        },
        session_protocol::{HandoffV3, MAX_BOOTSTRAP_PAYLOAD_BYTES, SessionModeV3, StopReasonV3},
        session_run::{
            InteractiveInputV3, SessionExportEndV2, SessionOutputV2, SessionRunEndV2,
            SessionRunWaitsV2, run_export, run_session, run_session_interactive,
        },
    },
};
use chrono::{SecondsFormat, Utc};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    time::Instant,
};
use uuid::Uuid;

#[derive(Args)]
pub(super) struct SessionArgs {
    #[command(subcommand)]
    command: SessionCommand,
}
#[derive(Subcommand)]
enum SessionCommand {
    /// Reserve and live-confirm the exact intent, then prepare or reopen its private journal. No Pod is created.
    Prepare {
        #[command(flatten)]
        connection: Connection,
        #[arg(long)]
        intent_file: PathBuf,
    },
    /// Retain an abandonment once and submit that exact operation; retries resume the same retained UUID.
    Abandon {
        #[command(flatten)]
        connection: Connection,
    },
    /// Read the retained journal and authenticated central state; optionally verify live cluster prerequisites.
    Status {
        #[command(flatten)]
        connection: Connection,
        /// Optional private KubernetesAuthorityV1 JSON file for live prerequisite verification.
        #[arg(long, value_name = "FILE", requires_all = ["ca_file", "activation_file"])]
        authority_file: Option<PathBuf>,
        /// Optional explicit private PEM CA file (when verifying live prerequisites).
        #[arg(long, value_name = "FILE", requires = "authority_file")]
        ca_file: Option<PathBuf>,
        /// Optional private Bearer token file (when verifying live prerequisites).
        #[arg(long, value_name = "FILE", requires = "authority_file", conflicts_with_all = ["client_cert_file", "client_key_file"])]
        token_file: Option<PathBuf>,
        /// Optional private mTLS client certificate chain.
        #[arg(long, value_name = "FILE", requires_all = ["authority_file", "client_key_file"], conflicts_with = "token_file")]
        client_cert_file: Option<PathBuf>,
        /// Optional private mTLS client key.
        #[arg(long, value_name = "FILE", requires_all = ["authority_file", "client_cert_file"], conflicts_with = "token_file")]
        client_key_file: Option<PathBuf>,
        /// Explicit KubernetesSessionActivationV2 JSON file; `execution_available` is true ONLY when verified fail-closed.
        #[arg(long, value_name = "FILE", requires = "authority_file")]
        activation_file: Option<PathBuf>,
        /// Optional `name:handler` RuntimeClass checked fail-closed alongside admission prerequisites.
        #[arg(long, value_name = "NAME:HANDLER", requires = "authority_file")]
        runtime_class: Option<String>,
    },
    /// Observe the exact Bound workspace claim confirmed for this reservation.
    ObserveWorkspace {
        #[command(flatten)]
        connection: Connection,
        #[command(flatten)]
        authority: DoctorArgs,
    },
    /// Execute a prepared Kubernetes session end-to-end (effect permits, Pod v3 attach, handoff, terminal UID observation, optional export, quota settlement & cleanup).
    Run(SessionRunArgs),
    /// Export the workspace of a completed session via a read-only ExportPod into a brand-new exclusive directory.
    Export(SessionExportArgs),
    /// Stop an active session Pod by exact confirmed UID, observe terminal state, release its finalizer and optionally settle quota.
    Stop(SessionStopArgs),
    /// Reconcile an existing reservation against live Kubernetes state (record terminal, release finalizers, clean up orphaned objects, settle quota).
    Reconcile(SessionReconcileArgs),
}

#[derive(Args, Debug, Clone)]
pub struct Connection {
    /// Absolute path to a private SessionControlConfigV2 JSON file. Broker token is read from its private file.
    #[arg(long)]
    pub control_file: PathBuf,
    /// Explicit private journal directory. Prepare may create it; other commands require it to exist.
    #[arg(long)]
    pub journal_dir: PathBuf,
}

#[derive(Args, Debug, Clone)]
pub struct SessionRunArgs {
    #[command(flatten)]
    pub connection: Connection,
    #[command(flatten)]
    pub authority: DoctorArgs,
    /// Explicit private KubernetesSessionActivationV2 JSON file verified fail-closed before any effect.
    #[arg(long, value_name = "FILE")]
    pub activation_file: PathBuf,
    /// Private 0600 provider bootstrap credential JSON file (never passed in argv or logs).
    #[arg(long, value_name = "FILE")]
    pub bootstrap_file: PathBuf,
    /// Pre-packed tar workspace archive matching the confirmed reservation profile commitment.
    #[arg(long, value_name = "FILE")]
    pub archive_file: PathBuf,
    /// Business program committed in the reservation profile (defaults to `/usr/local/bin/ai-guard-provider`).
    #[arg(long, default_value = crate::provider::BOOTSTRAP_PROGRAM)]
    pub program: String,
    /// Exact provider invocation arguments committed in the reservation profile.
    #[arg(long = "provider-arg", value_name = "ARG")]
    pub provider_args: Vec<String>,
    /// Optional stdin file streamed to the provider after Start (batch mode).
    #[arg(long, value_name = "FILE")]
    pub stdin_file: Option<PathBuf>,
    /// Attach an interactive POSIX PTY inside the worker Pod (protocol v3 Resize + live stdin).
    #[arg(long)]
    pub interactive: bool,
    /// Optional brand-new destination directory for post-session ExportPod workspace extraction.
    #[arg(long, value_name = "DIR")]
    pub export_dir: Option<PathBuf>,
    /// Preserve the workspace PVC after settlement instead of deleting it by UID.
    #[arg(long)]
    pub keep_workspace_claim: bool,
    /// Optional qualified RuntimeClass `name:handler` (e.g. `gvisor:runsc`) verified fail-closed before admission.
    #[arg(long, value_name = "NAME:HANDLER")]
    pub runtime_class: Option<String>,
    /// Maximum session duration in seconds (1..=86400, default 300).
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub timeout_seconds: u64,
}

impl SessionRunArgs {
    #[allow(clippy::too_many_arguments)]
    pub fn from_run_command(
        control_file: PathBuf,
        journal_dir: PathBuf,
        authority: DoctorArgs,
        activation_file: PathBuf,
        bootstrap_file: PathBuf,
        archive_file: PathBuf,
        provider_args: Vec<String>,
        interactive: bool,
        export_dir: Option<PathBuf>,
        runtime_class: Option<String>,
        timeout_seconds: u64,
    ) -> Self {
        Self {
            connection: Connection {
                control_file,
                journal_dir,
            },
            authority,
            activation_file,
            bootstrap_file,
            archive_file,
            program: crate::provider::BOOTSTRAP_PROGRAM.to_owned(),
            provider_args,
            stdin_file: None,
            interactive,
            export_dir,
            keep_workspace_claim: false,
            runtime_class,
            timeout_seconds: timeout_seconds.clamp(1, 86_400),
        }
    }
}

#[derive(Args, Debug, Clone)]
struct SessionExportArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(flatten)]
    authority: DoctorArgs,
    #[arg(long, value_name = "FILE")]
    activation_file: PathBuf,
    /// Brand-new destination directory for ExportPod workspace extraction (never overwrites existing path).
    #[arg(long, value_name = "DIR")]
    export_dir: PathBuf,
    #[arg(long)]
    keep_workspace_claim: bool,
    #[arg(long, value_name = "NAME:HANDLER")]
    runtime_class: Option<String>,
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout_seconds: u64,
}

#[derive(Args, Debug, Clone)]
struct SessionStopArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(flatten)]
    authority: DoctorArgs,
    #[arg(long, value_name = "FILE")]
    activation_file: PathBuf,
    #[arg(long)]
    settle: bool,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_seconds: u64,
}

#[derive(Args, Debug, Clone)]
struct SessionReconcileArgs {
    #[command(flatten)]
    connection: Connection,
    #[command(flatten)]
    authority: DoctorArgs,
    #[arg(long, value_name = "FILE")]
    activation_file: PathBuf,
    #[arg(long)]
    delete_workspace_claim: bool,
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionControlConfigV2 {
    version: u32,
    gateway: String,
    tenant_id: String,
    control_namespace_uuid: String,
    broker_id: String,
    incarnation_id: String,
    credential_id: String,
    broker_token_file: PathBuf,
    #[serde(default)]
    gateway_ca_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionCliErrorV2 {
    Configuration,
    Intent,
    Journal,
    Identity,
    Forbidden,
    NotFound,
    Conflict,
    Capacity,
    Unavailable,
    ReceptionUnknown,
    InvalidAck,
    NoRetainedAbandonment,
    WorkspaceAuthority,
    WorkspaceNotConfirmed,
    WorkspaceStale,
    WorkspaceReplaced,
    WorkspacePending,
    WorkspaceUnavailable,
    AdmissionRefused,
    RuntimeClassNotQualified,
    ExecutionFailed,
    ExportFailed,
    Output,
}
impl std::fmt::Display for SessionCliErrorV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Configuration => "session control configuration or private credential is invalid; verify the explicit unchanged files",
            Self::Intent => "session reservation intent is invalid or contains protected material; use the unchanged closed V2 intent",
            Self::Journal => "session journal is busy, changed or inconsistent; preserve it and retry or inspect it privately",
            Self::Identity => "session control authentication or expected broker scope differs; no fallback identity was used",
            Self::Forbidden => "current broker scope or configured tenant policy refuses the session operation",
            Self::NotFound => "the exact session reservation or retained operation was not found; preserve the journal",
            Self::Conflict => "session operation conflicts with durable state; preserve the same intent and retained operation",
            Self::Capacity => "session quota or audit capacity is unavailable; no success is assumed",
            Self::Unavailable => "session lifecycle control is unavailable; verify the native owned broker port and tenant source (formats 15–16)",
            Self::ReceptionUnknown => "session control ACK was lost or unavailable; reception is unknown, retry with the same intent or retained abandonment UUID",
            Self::InvalidAck => "session control ACK failed exact validation; reception is unknown, preserve the same request and journal",
            Self::NoRetainedAbandonment => "no abandonment is retained and this incarnation cannot create one; use the authorized control recovery procedure",
            Self::WorkspaceAuthority => "workspace observation requires valid private Kubernetes files for the exact authority of the retained reservation",
            Self::WorkspaceNotConfirmed => "the current reservation has no confirmed workspace claim for this observation. Inspect the retained reservation and effect state",
            Self::WorkspaceStale => "the workspace observation became stale because the control state changed. Retry the observation against the current reservation",
            Self::WorkspaceReplaced => "the Kubernetes workspace claim no longer has the confirmed UID. Preserve the journal and inspect the reservation",
            Self::WorkspacePending => "the confirmed Kubernetes workspace claim is still Pending. Verify the configured StorageClass and retry the observation",
            Self::WorkspaceUnavailable => "workspace observation is unavailable. Verify the current broker grant, effect ledger and Bound ReadWriteOncePod claim",
            Self::AdmissionRefused => "Kubernetes session admission prerequisites failed closed; run `agentsandbox kubernetes doctor --check-permissions --activation-file <file>` to inspect gaps",
            Self::RuntimeClassNotQualified => "requested Kubernetes RuntimeClass is absent, deleting, or does not match the expected handler",
            Self::ExecutionFailed => "Kubernetes session execution did not complete cleanly; inspect the ledger and reconcile before releasing quota",
            Self::ExportFailed => "Kubernetes workspace export failed or destination already exists; preserve the original workspace",
            Self::Output => "session report could not be safely written; preserve the journal and retry status",
        })
    }
}
impl std::error::Error for SessionCliErrorV2 {}
impl From<SessionControlErrorV2> for SessionCliErrorV2 {
    fn from(error: SessionControlErrorV2) -> Self {
        use SessionControlErrorV2 as E;
        match error {
            E::InvalidInput => Self::Intent,
            E::Scope | E::Authentication => Self::Identity,
            E::Forbidden => Self::Forbidden,
            E::NotFound => Self::NotFound,
            E::Conflict => Self::Conflict,
            E::Capacity => Self::Capacity,
            E::Unavailable => Self::Unavailable,
            E::Protocol => Self::InvalidAck,
            E::ReceptionUnknown => Self::ReceptionUnknown,
        }
    }
}
impl From<RemoteSessionErrorV2> for SessionCliErrorV2 {
    fn from(error: RemoteSessionErrorV2) -> Self {
        match error {
            RemoteSessionErrorV2::Control(error) => error.into(),
            RemoteSessionErrorV2::Journal(_) => Self::Journal,
            RemoteSessionErrorV2::NoRetainedAbandonment => Self::NoRetainedAbandonment,
            RemoteSessionErrorV2::WorkerUnavailable => Self::Unavailable,
        }
    }
}
impl From<SessionDriverErrorV2> for SessionCliErrorV2 {
    fn from(error: SessionDriverErrorV2) -> Self {
        match error {
            SessionDriverErrorV2::Control(error) => error.into(),
            SessionDriverErrorV2::LedgerReceptionUnknown => Self::ReceptionUnknown,
            SessionDriverErrorV2::WorkspaceResumeUnavailable => Self::WorkspaceNotConfirmed,
            SessionDriverErrorV2::WorkspaceObservationStale => Self::WorkspaceStale,
            SessionDriverErrorV2::ClaimReplaced => Self::WorkspaceReplaced,
            SessionDriverErrorV2::Runtime(KubernetesSessionRuntimeError::WorkspaceClaimPending) => {
                Self::WorkspacePending
            }
            SessionDriverErrorV2::Runtime(KubernetesSessionRuntimeError::Kubernetes(
                KubernetesError::AuthorityChanged,
            )) => Self::WorkspaceAuthority,
            SessionDriverErrorV2::PodNotRunning | SessionDriverErrorV2::PodNotTerminal => {
                Self::ExecutionFailed
            }
            _ => Self::WorkspaceUnavailable,
        }
    }
}

struct Loaded {
    client: SessionControlClientV2,
    root: Directory,
    protection: SessionJournalProtection,
    reopen_protection: SessionJournalProtection,
    redactor: Redactor,
    intent: Option<KubernetesSessionReservationIntentV2>,
}
fn load(connection: Connection, intent_file: Option<PathBuf>) -> Result<Loaded, SessionCliErrorV2> {
    let source = PrivateFile::open(&connection.control_file, 16 * 1024)
        .map_err(|_| SessionCliErrorV2::Configuration)?;
    let value = crate::json::decode_unique(source.bytes(), 16)
        .map_err(|_| SessionCliErrorV2::Configuration)?;
    let config: SessionControlConfigV2 =
        serde_json::from_value(value).map_err(|_| SessionCliErrorV2::Configuration)?;
    if config.version != 2
        || !config.broker_token_file.is_absolute()
        || config
            .gateway_ca_file
            .as_ref()
            .is_some_and(|p| !p.is_absolute())
    {
        return Err(SessionCliErrorV2::Configuration);
    }
    let token = PrivateFile::open(&config.broker_token_file, 4097)
        .map_err(|_| SessionCliErrorV2::Configuration)?;
    let bearer =
        std::str::from_utf8(token.bytes()).map_err(|_| SessionCliErrorV2::Configuration)?;
    let secret = bearer.strip_suffix('\n').unwrap_or(bearer).to_owned();
    let ca = config
        .gateway_ca_file
        .as_ref()
        .map(|p| PrivateFile::open(p, 64 * 1024).map_err(|_| SessionCliErrorV2::Configuration))
        .transpose()?;
    let mut files = vec![source, token.clone()];
    if let Some(ca) = &ca {
        files.push(ca.clone());
    }
    let secrets = vec![secret];
    let redactor = Redactor::new(secrets.clone());
    let client = SessionControlClientV2::new_owned(
        HeldCreateClientScope {
            gateway: config.gateway,
            tenant_id: config.tenant_id,
            control_namespace_uuid: config.control_namespace_uuid,
            broker_id: config.broker_id,
            credential_id: config.credential_id,
            incarnation_id: config.incarnation_id,
        },
        token,
        ca,
        secrets.clone(),
    )
    .map_err(|_| SessionCliErrorV2::Configuration)?;
    let preparing = intent_file.is_some();
    let intent = intent_file
        .map(|path| {
            let file =
                PrivateFile::open(&path, 64 * 1024).map_err(|_| SessionCliErrorV2::Intent)?;
            let value = crate::json::decode_unique(file.bytes(), 64)
                .map_err(|_| SessionCliErrorV2::Intent)?;
            if redactor.value_unclipped(&value) != value {
                return Err(SessionCliErrorV2::Intent);
            }
            let intent = KubernetesSessionReservationIntentV2::retained_from_value(value)
                .map_err(|_| SessionCliErrorV2::Intent)?;
            files.push(file);
            Ok(intent)
        })
        .transpose()?;
    let root = if preparing {
        Directory::open_or_create(&connection.journal_dir)
    } else {
        Directory::open_existing(&connection.journal_dir)
    }
    .map_err(|_| SessionCliErrorV2::Journal)?;
    let reopen_protection = SessionJournalProtection::new(files.clone(), secrets.clone())
        .map_err(|_| SessionCliErrorV2::Configuration)?;
    let protection = SessionJournalProtection::new(files, secrets)
        .map_err(|_| SessionCliErrorV2::Configuration)?;
    Ok(Loaded {
        client,
        root,
        protection,
        reopen_protection,
        redactor,
        intent,
    })
}

#[derive(Serialize)]
struct Report<'a> {
    version: u32,
    reservation_id: &'a str,
    local_phase: SessionPhaseV2,
    central_state: Option<&'a KubernetesSessionReservationStateDataV2>,
    execution_available: bool,
    runtime_state: &'static str,
}
#[derive(Serialize)]
struct WorkspaceObservationReport<'a> {
    version: u32,
    reservation_id: &'a str,
    execution_available: bool,
    claim: KubernetesSessionWorkspaceClaimV2,
}
#[derive(Serialize)]
struct SessionRunReportJson<'a> {
    version: u32,
    reservation_id: &'a str,
    execution_available: bool,
    max_concurrent_attach: usize,
    workspace_claim_uid: String,
    session_pod_uid: String,
    declared_exit_code: Option<i32>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_files: Option<usize>,
    settled: bool,
}
#[derive(Serialize)]
struct SessionExportReportJson<'a> {
    version: u32,
    reservation_id: &'a str,
    execution_available: bool,
    export_pod_uid: String,
    exported_files: usize,
    exported_bytes: u64,
    manifest_sha256: Option<String>,
    workspace_claim_deleted: bool,
}
#[derive(Serialize)]
struct SessionReconcileReportJson<'a> {
    version: u32,
    reservation_id: &'a str,
    execution_available: bool,
    effect_state: KubernetesSessionEffectStateV2,
}

fn print_json_checked(
    value: &impl Serialize,
    redactor: &Redactor,
) -> Result<(), SessionCliErrorV2> {
    let value = serde_json::to_value(value).map_err(|_| SessionCliErrorV2::Output)?;
    if redactor.value_unclipped(&value) != value {
        return Err(SessionCliErrorV2::Output);
    }
    let mut bytes = serde_json::to_vec(&value).map_err(|_| SessionCliErrorV2::Output)?;
    if bytes.len() > 16_384 {
        return Err(SessionCliErrorV2::Output);
    }
    bytes.push(b'\n');
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.flush())
        .map_err(|_| SessionCliErrorV2::Output)
}

fn print_report(report: &Report<'_>, redactor: &Redactor) -> Result<(), SessionCliErrorV2> {
    print_json_checked(report, redactor)
}

fn parse_runtime_class_spec(spec: &str) -> Result<(&str, &str), SessionCliErrorV2> {
    let (name, handler) = spec
        .split_once(':')
        .filter(|(n, h)| !n.is_empty() && !h.is_empty())
        .ok_or(SessionCliErrorV2::RuntimeClassNotQualified)?;
    Ok((name, handler))
}

/// CDX-GUARD-006: Fail closed unless the preflight-verified `--runtime-class` matches
/// the `runtime_class_name` committed in the confirmed reservation profile (which is
/// actually rendered into `PodSpec.runtimeClassName`).
fn verify_committed_runtime_class(
    cli_runtime_class: Option<&str>,
    profile_runtime_class: Option<&str>,
) -> Result<(), SessionCliErrorV2> {
    match (cli_runtime_class, profile_runtime_class) {
        (Some(spec), Some(committed)) => {
            let (cli_name, _) = parse_runtime_class_spec(spec)?;
            if cli_name == committed {
                Ok(())
            } else {
                Err(SessionCliErrorV2::RuntimeClassNotQualified)
            }
        }
        (Some(_), None) | (None, Some(_)) => Err(SessionCliErrorV2::RuntimeClassNotQualified),
        (None, None) => Ok(()),
    }
}

async fn verify_execution_prerequisites(
    runtime: &KubernetesRuntime,
    activation: &KubernetesSessionActivationV2,
    runtime_class: Option<&str>,
) -> Result<KubernetesSessionAdmissionV2, SessionCliErrorV2> {
    let (_diagnostics, _prerequisites) = runtime
        .doctor_with_prerequisites()
        .await
        .map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
    let admission = runtime
        .admit_session_workload(activation)
        .await
        .map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
    if let Some(spec) = runtime_class {
        let (name, handler) = parse_runtime_class_spec(spec)?;
        runtime
            .verify_runtime_class(name, handler)
            .await
            .map_err(|_| SessionCliErrorV2::RuntimeClassNotQualified)?;
    }
    Ok(admission)
}

fn build_deadline_arm(
    reservation_id: &str,
    timeout_seconds: u64,
) -> KubernetesSessionDeadlineArmV2 {
    let arm_id = Uuid::new_v4().to_string();
    let deadline_at = (Utc::now() + chrono::Duration::seconds(timeout_seconds as i64))
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut digest = Sha256::new();
    digest.update(b"ai-guard:kubernetes-session-deadline-arm:v2\0");
    digest.update(reservation_id.as_bytes());
    digest.update(b"\0");
    digest.update(arm_id.as_bytes());
    digest.update(b"\0");
    digest.update(deadline_at.as_bytes());
    KubernetesSessionDeadlineArmV2 {
        version: 1,
        arm_id,
        deadline_at,
        enforcer_receipt_sha256: hex::encode(digest.finalize()),
    }
}

async fn reopen_binding(
    client: &SessionControlClientV2,
    root: Directory,
    reopen_protection: SessionJournalProtection,
    intent: &KubernetesSessionReservationIntentV2,
) -> Result<SessionBootstrapBindingV2, SessionCliErrorV2> {
    let confirmed = client.confirm(intent).await?;
    let intent_owned = intent.clone();
    let permit = client.filesystem_permit()?;
    let binding = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let journal =
            SessionJournal::prepare_or_resume(root, reopen_protection, &intent_owned, &confirmed)
                .map_err(|_| SessionCliErrorV2::Journal)?;
        journal
            .bootstrap_binding()
            .map_err(|_| SessionCliErrorV2::Journal)
    })
    .await
    .map_err(|_| SessionCliErrorV2::Unavailable)??;
    Ok(binding)
}

struct StderrForwardOutput;
impl SessionOutputV2 for StderrForwardOutput {
    fn stdout(&mut self, bytes: &[u8]) {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(bytes);
        let _ = stderr.flush();
    }
    fn stderr(&mut self, bytes: &[u8]) {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(bytes);
        let _ = stderr.flush();
    }
}

fn fresh_bootstrap_capacity() -> Result<BootstrapCapacity, SessionCliErrorV2> {
    let pool = Arc::new(Semaphore::new(RESERVED_BYTES as usize));
    let permit = pool
        .try_acquire_many_owned(RESERVED_BYTES)
        .map_err(|_| SessionCliErrorV2::Capacity)?;
    BootstrapCapacity::new(permit).map_err(|_| SessionCliErrorV2::Capacity)
}

/// Public entrypoint shared by `agentsandbox kubernetes session run` and
/// `agentsandbox run --runtime kubernetes`.
pub async fn execute_session_run(args: SessionRunArgs) -> Result<(), super::KubernetesCliError> {
    run_session_cmd(args)
        .await
        .map_err(super::KubernetesCliError::Session)
}

async fn run_session_cmd(args: SessionRunArgs) -> Result<(), SessionCliErrorV2> {
    let permit = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .map_err(|_| SessionCliErrorV2::Capacity)?;
    let conn_arg = args.connection.clone();
    let auth_arg = args.authority.clone();
    let activation_path = args.activation_file.clone();
    let bootstrap_path = args.bootstrap_file.clone();
    let archive_path = args.archive_file.clone();
    let stdin_path = args.stdin_file.clone();
    let (loaded, k8s, activation, bootstrap_text, archive_bytes, stdin_bytes) =
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let loaded = load(conn_arg, None)?;
            let k8s =
                load_connection(auth_arg).map_err(|_| SessionCliErrorV2::WorkspaceAuthority)?;
            let activation = load_activation(&activation_path)
                .map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
            let bootstrap_file =
                PrivateFile::open(&bootstrap_path, MAX_BOOTSTRAP_PAYLOAD_BYTES as u64)
                    .map_err(|_| SessionCliErrorV2::Configuration)?;
            let bootstrap_text = std::str::from_utf8(bootstrap_file.bytes())
                .map_err(|_| SessionCliErrorV2::Configuration)?
                .to_owned();
            let max_archive = crate::workspace::Limits::default().max_archive_bytes() as u64;
            let archive_meta = std::fs::symlink_metadata(&archive_path)
                .map_err(|_| SessionCliErrorV2::Configuration)?;
            if !archive_meta.is_file() || archive_meta.len() > max_archive {
                return Err(SessionCliErrorV2::Configuration);
            }
            let archive_bytes =
                std::fs::read(&archive_path).map_err(|_| SessionCliErrorV2::Configuration)?;
            let stdin_bytes = match stdin_path {
                Some(path) => {
                    let meta = std::fs::symlink_metadata(&path)
                        .map_err(|_| SessionCliErrorV2::Configuration)?;
                    if !meta.is_file() || meta.len() > 1024 * 1024 {
                        return Err(SessionCliErrorV2::Configuration);
                    }
                    std::fs::read(&path).map_err(|_| SessionCliErrorV2::Configuration)?
                }
                None => Vec::new(),
            };
            Ok::<_, SessionCliErrorV2>((
                loaded,
                k8s,
                activation,
                bootstrap_text,
                archive_bytes,
                stdin_bytes,
            ))
        })
        .await
        .map_err(|_| SessionCliErrorV2::Unavailable)??;

    let Loaded {
        client,
        root,
        protection,
        reopen_protection,
        redactor,
        ..
    } = loaded;
    let LoadedConnection {
        runtime, protected, ..
    } = k8s;
    let redactor = redactor.union(&Redactor::new(protected));
    let admission =
        verify_execution_prerequisites(&runtime, &activation, args.runtime_class.as_deref())
            .await?;

    let view = remote::inspect(&client, root.clone(), protection).await?;
    let intent = view.intent().clone();
    // CDX-GUARD-006: Ensure `--runtime-class` is actually committed in PodSpec.runtimeClassName.
    verify_committed_runtime_class(
        args.runtime_class.as_deref(),
        intent.profile().retained_runtime_class_name(),
    )?;
    // CDX-GUARD-026: Fail closed when a reservation commits BrokerEgress and this CLI
    // runner has no active G05 egress relay attached (never silently drop `take_egress()`).
    if intent.profile().retained_network()
        == crate::runtime::kubernetes::session_profile::KubernetesSessionNetworkV2::BrokerEgress
    {
        return Err(SessionCliErrorV2::Configuration);
    }
    let binding = reopen_binding(&client, root, reopen_protection, &intent).await?;
    let tenant_id = client.scope().tenant_id.clone();

    let mut driver = SessionDriverV2::open(
        &runtime,
        &client,
        intent.clone(),
        &tenant_id,
        SessionDriverWaitsV2::default(),
    )
    .await?;

    // 1. Provision or observe Bound RWOP workspace claim.
    let claim = match observe_provisioned_workspace(&runtime, &client, &intent, &tenant_id).await {
        Ok(claim) => claim,
        Err(SessionDriverErrorV2::WorkspaceResumeUnavailable) => {
            driver.provision_workspace(&activation.storage).await?
        }
        Err(error) => return Err(error.into()),
    };

    // 2. Render & CREATE held SessionPod, verify NetworkPolicy & release scheduling gate.
    let pod_request = KubernetesSessionPodRequestV2::render_effectful(
        &intent,
        &binding,
        &claim,
        SessionPodPurposeV2::Session,
    )
    .map_err(|_| SessionCliErrorV2::ExecutionFailed)?;
    let instance = driver.create_pod(Subject::SessionPod, &pod_request).await?;
    let deadline_arm = build_deadline_arm(intent.reservation_id(), args.timeout_seconds);
    driver
        .release_pod(Subject::SessionPod, &instance, &admission, &deadline_arm)
        .await?;

    // 3. Wait for running Pod, attach v3 stream, drive Handoff + Archive + Start + stdio/PTY.
    let run_deadline = Instant::now() + Duration::from_secs(args.timeout_seconds);
    driver
        .wait_for_pod_running(&instance, Instant::now() + Duration::from_secs(120))
        .await?;
    let slot = runtime
        .reserve_attach_capacity()
        .map_err(|_| SessionCliErrorV2::Capacity)?;
    let attempt = AttachAttemptV2::new(slot);
    let channel = driver
        .attach_pod(
            Subject::SessionPod,
            &instance,
            binding.clone(),
            &attempt,
            fresh_bootstrap_capacity()?,
            Instant::now() + Duration::from_secs(14),
            run_deadline,
            SessionModeV3::Session,
        )
        .await?;

    let archive_sha256 = hex::encode(Sha256::digest(&archive_bytes));
    let handoff = HandoffV3::new(
        intent.profile(),
        &bootstrap_text,
        &args.program,
        &args.provider_args,
        archive_bytes.len() as u64,
        &archive_sha256,
    )
    .map_err(|_| SessionCliErrorV2::ExecutionFailed)?;

    let (_stop_tx, mut stop_rx) = watch::channel::<Option<StopReasonV3>>(None);
    let mut output = StderrForwardOutput;
    let waits = SessionRunWaitsV2 {
        import: Duration::from_secs(600),
        start: Duration::from_secs(120),
        end: Duration::from_secs(10),
    };
    let run_report = if args.interactive {
        let (stdin_tx, stdin_rx) = mpsc::channel(16);
        let (resize_tx, resize_rx) = mpsc::channel(8);
        // CDX-GUARD-026: Forward live stdin chunks (or provided stdin_file) and terminal
        // dimensions over protocol v3 Resize/Stdin channels instead of immediately dropping.
        if let (Ok(cols_raw), Ok(rows_raw)) = (std::env::var("COLUMNS"), std::env::var("LINES"))
            && let (Ok(cols), Ok(rows)) = (cols_raw.parse::<u16>(), rows_raw.parse::<u16>())
            && cols > 0
            && rows > 0
        {
            let _ = resize_tx
                .try_send(crate::runtime::kubernetes::session_protocol::ResizeV3 { cols, rows });
        }
        let stdin_pump = if !stdin_bytes.is_empty() {
            let _ = stdin_tx.send(stdin_bytes).await;
            drop(stdin_tx);
            None
        } else {
            Some(tokio::spawn(async move {
                use tokio::io::AsyncReadExt as _;
                let mut stdin = tokio::io::stdin();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stdin.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stdin_tx.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }))
        };
        let report = run_session_interactive(
            channel,
            handoff,
            &archive_bytes,
            InteractiveInputV3 {
                stdin: stdin_rx,
                resize: resize_rx,
            },
            &mut output,
            &mut stop_rx,
            waits,
        )
        .await;
        if let Some(handle) = stdin_pump {
            handle.abort();
        }
        drop(resize_tx);
        report
    } else {
        run_session(
            channel,
            handoff,
            &archive_bytes,
            &stdin_bytes,
            &mut output,
            &mut stop_rx,
            waits,
        )
        .await
    };
    let _ = attempt.join().await;
    let declared_exit_code = match run_report.end {
        SessionRunEndV2::Exited(exited) => exited.code,
        _ => None,
    };

    // 4. Observe terminal container state by exact Pod UID (D5), release finalizer & DELETE Pod.
    driver
        .wait_for_pod_terminal(&instance, Instant::now() + Duration::from_secs(60))
        .await?;
    let (observed_terminal, _) = driver
        .record_terminal(Subject::SessionPod, &instance, declared_exit_code)
        .await?;
    driver
        .release_finalizer(Subject::SessionPod, &instance, &observed_terminal)
        .await?;
    let _ = driver
        .delete_pod(Subject::SessionPod, &instance, &observed_terminal)
        .await;

    // 5. Optional post-session ExportPod into a brand-new exclusive destination directory.
    let mut export_manifest_sha256 = None;
    let mut export_files = None;
    if let Some(export_dir) = args.export_dir.as_deref() {
        let export = run_export_pod(
            &mut driver,
            &runtime,
            &intent,
            &binding,
            &claim,
            &admission,
            export_dir,
            args.timeout_seconds,
        )
        .await?;
        export_manifest_sha256 = export.manifest_sha256;
        export_files = Some(export.exported_files);
    }

    // 6. Delete workspace PVC (unless kept) & settle quota durably.
    if !args.keep_workspace_claim {
        let _ = driver.delete_workspace_claim(&claim).await;
    }
    let settled_state = driver.settle().await?;

    print_json_checked(
        &SessionRunReportJson {
            version: 2,
            reservation_id: intent.reservation_id(),
            execution_available: true,
            max_concurrent_attach: runtime.max_concurrent_attach(),
            workspace_claim_uid: claim.uid().to_owned(),
            session_pod_uid: instance.pod_uid().to_owned(),
            declared_exit_code,
            stdout_bytes: run_report.stdout_bytes,
            stderr_bytes: run_report.stderr_bytes,
            export_manifest_sha256,
            export_files,
            settled: settled_state.settled,
        },
        &redactor,
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_export_pod(
    driver: &mut SessionDriverV2<'_, SessionControlClientV2>,
    runtime: &KubernetesRuntime,
    intent: &KubernetesSessionReservationIntentV2,
    binding: &SessionBootstrapBindingV2,
    claim: &KubernetesSessionWorkspaceClaimV2,
    admission: &KubernetesSessionAdmissionV2,
    destination: &Path,
    timeout_seconds: u64,
) -> Result<crate::runtime::kubernetes::session_run::SessionExportReportV2, SessionCliErrorV2> {
    let export_req = KubernetesSessionPodRequestV2::render_effectful(
        intent,
        binding,
        claim,
        SessionPodPurposeV2::Export,
    )
    .map_err(|_| SessionCliErrorV2::ExportFailed)?;
    let export_instance = driver.create_pod(Subject::ExportPod, &export_req).await?;
    let arm = build_deadline_arm(intent.reservation_id(), timeout_seconds);
    driver
        .release_pod(Subject::ExportPod, &export_instance, admission, &arm)
        .await?;
    driver
        .wait_for_pod_running(&export_instance, Instant::now() + Duration::from_secs(120))
        .await?;
    let slot = runtime
        .reserve_attach_capacity()
        .map_err(|_| SessionCliErrorV2::Capacity)?;
    let attempt = AttachAttemptV2::new(slot);
    let channel = driver
        .attach_pod(
            Subject::ExportPod,
            &export_instance,
            binding.clone(),
            &attempt,
            fresh_bootstrap_capacity()?,
            Instant::now() + Duration::from_secs(14),
            Instant::now() + Duration::from_secs(timeout_seconds),
            SessionModeV3::Export,
        )
        .await?;
    let (_stop_tx, mut stop_rx) = watch::channel::<Option<StopReasonV3>>(None);
    let waits = SessionRunWaitsV2 {
        import: Duration::from_secs(timeout_seconds),
        start: Duration::from_secs(60),
        end: Duration::from_secs(10),
    };
    let report = run_export(channel, destination, &mut stop_rx, waits).await;
    let _ = attempt.join().await;
    driver
        .wait_for_pod_terminal(&export_instance, Instant::now() + Duration::from_secs(60))
        .await?;
    let (observed_terminal, _) = driver
        .record_terminal(Subject::ExportPod, &export_instance, Some(0))
        .await?;
    driver
        .release_finalizer(Subject::ExportPod, &export_instance, &observed_terminal)
        .await?;
    let _ = driver
        .delete_pod(Subject::ExportPod, &export_instance, &observed_terminal)
        .await;
    if report.end != SessionExportEndV2::Complete {
        return Err(SessionCliErrorV2::ExportFailed);
    }
    Ok(report)
}

async fn run_export_cmd(args: SessionExportArgs) -> Result<(), SessionCliErrorV2> {
    let loaded = load(args.connection, None)?;
    let k8s = load_connection(args.authority).map_err(|_| SessionCliErrorV2::WorkspaceAuthority)?;
    let activation =
        load_activation(&args.activation_file).map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
    let redactor = loaded.redactor.union(&Redactor::new(k8s.protected));
    let admission =
        verify_execution_prerequisites(&k8s.runtime, &activation, args.runtime_class.as_deref())
            .await?;
    let view = remote::inspect(&loaded.client, loaded.root.clone(), loaded.protection).await?;
    let intent = view.intent().clone();
    let binding = reopen_binding(
        &loaded.client,
        loaded.root,
        loaded.reopen_protection,
        &intent,
    )
    .await?;
    let tenant_id = loaded.client.scope().tenant_id.clone();
    let state = loaded.client.effect_state(intent.reservation_id()).await?;
    let claim_uid = state
        .workspace_claim_uid
        .as_deref()
        .ok_or(SessionCliErrorV2::WorkspaceNotConfirmed)?;
    let ids = intent.ids().map_err(|_| SessionCliErrorV2::Intent)?;
    let claim = k8s
        .runtime
        .inspect_session_workspace_claim_exact(
            &session_workspace_claim_name(ids.attempt_id),
            claim_uid,
        )
        .await
        .map_err(|_| SessionCliErrorV2::WorkspaceUnavailable)?;
    let mut driver = SessionDriverV2::open(
        &k8s.runtime,
        &loaded.client,
        intent.clone(),
        &tenant_id,
        SessionDriverWaitsV2::default(),
    )
    .await?;
    let report = run_export_pod(
        &mut driver,
        &k8s.runtime,
        &intent,
        &binding,
        &claim,
        &admission,
        &args.export_dir,
        args.timeout_seconds,
    )
    .await?;
    let deleted = if !args.keep_workspace_claim {
        driver.delete_workspace_claim(&claim).await.is_ok()
    } else {
        false
    };
    let latest_state = loaded.client.effect_state(intent.reservation_id()).await?;
    print_json_checked(
        &SessionExportReportJson {
            version: 2,
            reservation_id: intent.reservation_id(),
            execution_available: true,
            export_pod_uid: latest_state.export_pod_uid.unwrap_or_default(),
            exported_files: report.exported_files,
            exported_bytes: report.exported_bytes,
            manifest_sha256: report.manifest_sha256,
            workspace_claim_deleted: deleted,
        },
        &redactor,
    )
}

async fn run_stop_or_reconcile(
    connection: Connection,
    authority: DoctorArgs,
    activation_file: PathBuf,
    delete_claim: bool,
    settle_after: bool,
    timeout_seconds: u64,
) -> Result<(), SessionCliErrorV2> {
    let loaded = load(connection, None)?;
    let k8s = load_connection(authority).map_err(|_| SessionCliErrorV2::WorkspaceAuthority)?;
    let activation =
        load_activation(&activation_file).map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
    let redactor = loaded.redactor.union(&Redactor::new(k8s.protected));
    let _admission = verify_execution_prerequisites(&k8s.runtime, &activation, None).await?;
    let view = remote::inspect(&loaded.client, loaded.root.clone(), loaded.protection).await?;
    let intent = view.intent().clone();
    let binding = reopen_binding(
        &loaded.client,
        loaded.root,
        loaded.reopen_protection,
        &intent,
    )
    .await?;
    let tenant_id = loaded.client.scope().tenant_id.clone();
    let mut state = loaded.client.effect_state(intent.reservation_id()).await?;
    let mut driver = SessionDriverV2::open(
        &k8s.runtime,
        &loaded.client,
        intent.clone(),
        &tenant_id,
        SessionDriverWaitsV2::default(),
    )
    .await?;

    let ids = intent.ids().map_err(|_| SessionCliErrorV2::Intent)?;
    if let Some(claim_uid) = state.workspace_claim_uid.clone()
        && let Ok(claim) = k8s
            .runtime
            .inspect_session_workspace_claim_exact(
                &session_workspace_claim_name(ids.attempt_id),
                &claim_uid,
            )
            .await
    {
        if let Some(pod_uid) = state.session_pod_uid.clone()
            && !state.session_terminal
            && let Ok(pod_req) = KubernetesSessionPodRequestV2::render_effectful(
                &intent,
                &binding,
                &claim,
                SessionPodPurposeV2::Session,
            )
            && let Ok(instance) = SessionInstanceV2::rehydrate_for_reconcile(&pod_req, pod_uid)
            && let Ok(observed) = k8s.runtime.observe_session_instance(&instance).await
        {
            let _ = driver
                .delete_pod(Subject::SessionPod, &instance, &observed)
                .await;
            if driver
                .wait_for_pod_terminal(
                    &instance,
                    Instant::now() + Duration::from_secs(timeout_seconds),
                )
                .await
                .is_ok()
                && let Ok((term_obs, next_state)) = driver
                    .record_terminal(Subject::SessionPod, &instance, None)
                    .await
            {
                state = next_state;
                let _ = driver
                    .release_finalizer(Subject::SessionPod, &instance, &term_obs)
                    .await;
            }
        }
        if delete_claim && state.session_terminal {
            let _ = driver.delete_workspace_claim(&claim).await;
        }
    }
    if settle_after && !state.settled && state.session_terminal {
        state = driver.settle().await?;
    }
    print_json_checked(
        &SessionReconcileReportJson {
            version: 2,
            reservation_id: intent.reservation_id(),
            execution_available: true,
            effect_state: state,
        },
        &redactor,
    )
}

pub(super) async fn execute(args: SessionArgs) -> Result<(), SessionCliErrorV2> {
    match args.command {
        SessionCommand::Run(run_args) => return run_session_cmd(run_args).await,
        SessionCommand::Export(export_args) => return run_export_cmd(export_args).await,
        SessionCommand::Stop(stop_args) => {
            return run_stop_or_reconcile(
                stop_args.connection,
                stop_args.authority,
                stop_args.activation_file,
                false,
                stop_args.settle,
                stop_args.timeout_seconds,
            )
            .await;
        }
        SessionCommand::Reconcile(rec_args) => {
            return run_stop_or_reconcile(
                rec_args.connection,
                rec_args.authority,
                rec_args.activation_file,
                rec_args.delete_workspace_claim,
                true,
                rec_args.timeout_seconds,
            )
            .await;
        }
        _ => {}
    }

    let (
        connection,
        intent_file,
        action,
        workspace_authority,
        status_activation,
        status_runtime_class,
    ) = match args.command {
        SessionCommand::Prepare {
            connection,
            intent_file,
        } => (connection, Some(intent_file), "prepare", None, None, None),
        SessionCommand::Abandon { connection } => (connection, None, "abandon", None, None, None),
        SessionCommand::Status {
            connection,
            authority_file,
            ca_file,
            token_file,
            client_cert_file,
            client_key_file,
            activation_file,
            runtime_class,
        } => {
            let authority = match (authority_file, ca_file) {
                (Some(authority_file), Some(ca_file)) => Some(DoctorArgs {
                    authority_file,
                    ca_file,
                    token_file,
                    client_cert_file,
                    client_key_file,
                    max_concurrent_attach: crate::runtime::kubernetes::DEFAULT_MAX_CONCURRENT_ATTACH
                        as u16,
                }),
                _ => None,
            };
            (
                connection,
                None,
                "status",
                authority,
                activation_file,
                runtime_class,
            )
        }
        SessionCommand::ObserveWorkspace {
            connection,
            authority,
        } => (
            connection,
            None,
            "observe-workspace",
            Some(authority),
            None,
            None,
        ),
        SessionCommand::Run(_)
        | SessionCommand::Export(_)
        | SessionCommand::Stop(_)
        | SessionCommand::Reconcile(_) => unreachable!(),
    };
    let permit = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .map_err(|_| SessionCliErrorV2::Capacity)?;
    let (loaded, workspace, activation) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = load(connection, intent_file)?;
        let workspace = workspace_authority
            .map(load_connection)
            .transpose()
            .map_err(|_| SessionCliErrorV2::WorkspaceAuthority)?;
        let activation = status_activation
            .as_deref()
            .map(load_activation)
            .transpose()
            .map_err(|_| SessionCliErrorV2::AdmissionRefused)?;
        Ok::<_, SessionCliErrorV2>((loaded, workspace, activation))
    })
    .await
    .map_err(|_| SessionCliErrorV2::Unavailable)??;
    let Loaded {
        client,
        root,
        protection,
        reopen_protection,
        redactor,
        intent,
    } = loaded;
    if let Some(intent) = intent {
        let id = intent.reservation_id().to_owned();
        let journal = remote::prepare(&client, root, protection, intent).await?;
        let permit = client.filesystem_permit()?;
        let phase = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            journal.phase()
        })
        .await
        .map_err(|_| SessionCliErrorV2::Unavailable)?
        .map_err(|_| SessionCliErrorV2::Journal)?;
        return print_report(
            &Report {
                version: 2,
                reservation_id: &id,
                local_phase: phase,
                central_state: None,
                execution_available: false,
                runtime_state: "not_observed",
            },
            &redactor,
        );
    }
    let view = remote::inspect(&client, root.clone(), protection).await?;
    if action == "observe-workspace"
        && let Some(LoadedConnection {
            source,
            runtime,
            protected,
        }) = workspace
    {
        let redactor = redactor.union(&Redactor::new(protected));
        let intent = view.intent();
        let claim =
            observe_provisioned_workspace(&runtime, &client, intent, &client.scope().tenant_id)
                .await?;
        let report = WorkspaceObservationReport {
            version: 1,
            reservation_id: intent.reservation_id(),
            execution_available: false,
            claim,
        };
        return write_inspection_report(&report, &source, &redactor)
            .map_err(|_| SessionCliErrorV2::Output);
    }
    if action == "status" {
        let current = client.observe(view.intent()).await?;
        let (execution_available, runtime_state, final_redactor) = match (workspace, activation) {
            (
                Some(LoadedConnection {
                    runtime, protected, ..
                }),
                Some(activation),
            ) => {
                let verified = verify_execution_prerequisites(
                    &runtime,
                    &activation,
                    status_runtime_class.as_deref(),
                )
                .await
                .is_ok();
                (
                    verified,
                    if verified {
                        "admitted"
                    } else {
                        "prerequisites_unmet"
                    },
                    redactor.union(&Redactor::new(protected)),
                )
            }
            _ => (false, "not_observed", redactor),
        };
        return print_report(
            &Report {
                version: 2,
                reservation_id: view.intent().reservation_id(),
                local_phase: view.phase(),
                central_state: Some(&current.snapshot.state),
                execution_available,
                runtime_state,
            },
            &final_redactor,
        );
    }
    let close = match view.abandonment() {
        Some(close) => close.clone(),
        None => {
            let ids = view
                .intent()
                .ids()
                .map_err(|_| SessionCliErrorV2::Journal)?;
            if ids.incarnation_id.to_string() != client.scope().incarnation_id {
                return Err(SessionCliErrorV2::NoRetainedAbandonment);
            }
            let confirmed = client.confirm(view.intent()).await?;
            let intent = view.intent().clone();
            let permit = client.filesystem_permit()?;
            let journal = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                SessionJournal::prepare_or_resume(root, reopen_protection, &intent, &confirmed)
            })
            .await
            .map_err(|_| SessionCliErrorV2::Unavailable)?
            .map_err(|_| SessionCliErrorV2::Journal)?;
            remote::retain_abandonment(&client, journal).await?
        }
    };
    let result = client.abandon(view.intent(), &close).await?;
    print_report(
        &Report {
            version: 2,
            reservation_id: view.intent().reservation_id(),
            local_phase: SessionPhaseV2::Abandoned,
            central_state: Some(&result.snapshot.state),
            execution_available: false,
            runtime_state: "not_observed",
        },
        &redactor,
    )
}
