//! Explicit Kubernetes diagnostics, workspace inspection, dry-run and held-CREATE reconciliation.
//! No ambient configuration, credential discovery or workload admission.
use crate::{
    broker::held_create_client::{HeldCreateClientScope, HeldCreateControlClient},
    control::kubernetes_admission::{
        KubernetesCreateOutcomeV1, KubernetesCreateReceiptV1, KubernetesCreateUnknownReasonV1,
    },
    control_fs::{Directory, PrivateFile},
    redaction::Redactor,
    runtime::kubernetes::{
        DEFAULT_MAX_CONCURRENT_ATTACH, KubernetesAdmissionGapV1, KubernetesAuthorityV1,
        KubernetesCredentials, KubernetesDiagnosticsV1, KubernetesError, KubernetesPrerequisitesV1,
        KubernetesRuntime, KubernetesSessionWorkspaceClaimV2, MAX_CONFIGURABLE_ATTACH_SLOTS,
        admission::{
            coordinator::CoordinatorError,
            journal::{AdmissionJournal, AdmissionJournalProtection},
            journal_io::JournalIo,
            remote_coordinator::RemoteHeldCreateCoordinator,
        },
        session_admission::KubernetesSessionActivationV2,
        session_instance::KubernetesSessionRuntimeError,
    },
};
use clap::{ArgGroup, Args, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const MAX_AUTHORITY_BYTES: u64 = 16 * 1024;
const MAX_CERTIFICATE_BYTES: u64 = 64 * 1024;
const MAX_KEY_BYTES: u64 = 16 * 1024;
const MAX_TOKEN_BYTES: u64 = 8192;
const MAX_CONTROL_BYTES: u64 = 16 * 1024;
mod sessions;
pub use sessions::{SessionCliErrorV2, SessionRunArgs, execute_session_run};

#[derive(Args)]
pub struct KubernetesArgs {
    #[command(subcommand)]
    command: KubernetesCommand,
}

#[derive(Subcommand)]
enum KubernetesCommand {
    /// Prepare, inspect or abandon a durable session reservation before any runtime effect.
    Session(Box<sessions::SessionArgs>),
    /// Inspect an explicit Kubernetes authority over HTTPS; never admit work.
    Doctor(DoctorCommandArgs),
    /// Inspect one existing workspace claim in the configured namespace using GET requests only.
    InspectWorkspace(WorkspaceInspectionArgs),
    /// Confirm a retained held-CREATE result using its exact control history.
    ReconcileHeldCreate(ReconcileHeldCreateArgs),
    /// Validate or run the Mode 2 cluster-side Warm-Pool controller (fail-closed on gVisor/Kata RuntimeClass).
    WarmPoolController(WarmPoolControllerArgs),
}

#[derive(Args)]
struct WarmPoolControllerArgs {
    #[command(flatten)]
    connection: DoctorArgs,
    /// Absolute path to a private WarmPoolControllerConfigV1 JSON file (16 KiB max).
    #[arg(long, value_name = "FILE")]
    config_file: PathBuf,
    /// Optional private 0700 state directory holding `aifm_warm_pool.sqlite` for durable manager reconciliation.
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Verify cluster RuntimeClass & NetworkPolicy prerequisites fail-closed without creating Pods.
    #[arg(long)]
    check_only: bool,
    /// Repeat reconciliation at the configured interval; by default run one pass.
    #[arg(long, conflicts_with = "check_only")]
    watch: bool,
    /// Optional `coordination.k8s.io/v1` Lease name for active-passive leader election (replicas >= 2).
    #[arg(long, value_name = "NAME", requires = "lease_holder")]
    lease_name: Option<String>,
    /// Unique holder identity (e.g. Pod name via Downward API) when `--lease-name` is set.
    #[arg(long, value_name = "IDENTITY", requires = "lease_name")]
    lease_holder: Option<String>,
    /// Lease validity duration in seconds (default 15, range 1..=120).
    #[arg(
        long,
        default_value_t = crate::runtime::kubernetes::lease::DEFAULT_LEASE_DURATION_SECS,
        requires = "lease_name"
    )]
    lease_duration_secs: u64,
    /// Leader renewal cadence in seconds (default 5, must be < lease_duration_secs).
    #[arg(
        long,
        default_value_t = crate::runtime::kubernetes::lease::DEFAULT_LEASE_RENEW_SECS,
        requires = "lease_name"
    )]
    lease_renew_secs: u64,
    /// Optional readiness marker file touched on healthy API/Lease loop ticks and removed on exit.
    #[arg(long, value_name = "FILE")]
    ready_file: Option<PathBuf>,
}

#[derive(Args)]
struct DoctorCommandArgs {
    #[command(flatten)]
    connection: DoctorArgs,
    /// Query the current identity's explicit permissions with SSAR POSTs; never grant admission.
    #[arg(long)]
    check_permissions: bool,
    /// Optional explicit KubernetesSessionActivationV2 JSON file; when passed with
    /// `--check-permissions`, verifies all R7 workload admission prerequisites fail-closed.
    #[arg(long, value_name = "FILE", requires = "check_permissions")]
    activation_file: Option<PathBuf>,
}

#[derive(Args)]
struct WorkspaceInspectionArgs {
    #[command(flatten)]
    connection: DoctorArgs,
    /// Exact DNS label of an existing workspace claim in the configured namespace.
    #[arg(long, value_name = "NAME")]
    claim_name: String,
}

#[derive(Args)]
struct ReconcileHeldCreateArgs {
    /// Absolute path to an existing private held-CREATE journal directory.
    #[arg(long, value_name = "DIRECTORY")]
    journal_dir: PathBuf,
    /// Absolute path to a private broker reconciliation control JSON file.
    #[arg(long, value_name = "FILE")]
    control_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KubernetesReconciliationControlV1 {
    version: u32,
    gateway: String,
    credential_id: String,
    broker_token_file: PathBuf,
    #[serde(default)]
    gateway_ca_file: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
#[command(group(ArgGroup::new("authentication")
    .required(true)
    .multiple(false)
    .args(["token_file", "client_cert_file"])))]
pub struct DoctorArgs {
    /// Absolute path to a private KubernetesAuthorityV1 JSON file (16 KiB max).
    #[arg(long, value_name = "FILE")]
    pub authority_file: PathBuf,
    /// Absolute path to the explicit private PEM CA file (64 KiB max).
    #[arg(long, value_name = "FILE")]
    pub ca_file: PathBuf,
    /// Absolute path to a private static Bearer token file (8 KiB max).
    #[arg(long, value_name = "FILE", conflicts_with_all = ["client_cert_file", "client_key_file"])]
    pub token_file: Option<PathBuf>,
    /// Absolute path to the private PEM client chain (64 KiB max).
    #[arg(
        long,
        value_name = "FILE",
        requires = "client_key_file",
        conflicts_with = "token_file"
    )]
    pub client_cert_file: Option<PathBuf>,
    /// Absolute path to the private PEM client key (16 KiB max).
    #[arg(
        long,
        value_name = "FILE",
        requires = "client_cert_file",
        conflicts_with = "token_file"
    )]
    pub client_key_file: Option<PathBuf>,
    /// Maximum concurrent streaming attach sessions for this runtime (1..=256, default 100).
    #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_ATTACH as u16, value_parser = clap::value_parser!(u16).range(1..=(MAX_CONFIGURABLE_ATTACH_SLOTS as i64)))]
    pub max_concurrent_attach: u16,
}

/// Closed categories never retain parser, filesystem, credential or HTTP data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KubernetesCliError {
    Session(SessionCliErrorV2),
    InvalidAuthority,
    InvalidCredentials,
    Inspection(KubernetesError),
    InvalidWorkspaceClaimName,
    InvalidWorkspaceObservation,
    WorkspaceClaimPending,
    WorkspaceClaimAccessMode,
    WorkspaceClaimStorageClass,
    ProtectedWorkspaceInput,
    ProtectedOutput,
    OutputUnavailable,
    InvalidReconciliationControl,
    ReconciliationJournalUnavailable,
    ReconciliationRefused,
    ReconciliationUnavailable,
    ReconciliationReportUnavailable,
    WarmPoolNetworkPolicyNotQualified,
    WarmPoolEffectUncertain,
}
impl std::fmt::Display for KubernetesCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(error) => std::fmt::Display::fmt(error, f),
            Self::InvalidAuthority => f.write_str("Kubernetes authority configuration is invalid or unavailable; use an unchanged private authority file"),
            Self::InvalidCredentials => f.write_str("Kubernetes private credentials or trust are invalid or unavailable; verify the explicit private files"),
            Self::Inspection(error) => std::fmt::Display::fmt(error, f),
            Self::InvalidWorkspaceClaimName => f.write_str("Kubernetes workspace claim name must be a lowercase DNS label of at most 63 characters"),
            Self::InvalidWorkspaceObservation => f.write_str("Kubernetes workspace inspection returned an invalid namespace or claim observation; verify the configured namespace and the Bound ReadWriteOncePod claim"),
            Self::WorkspaceClaimPending => f.write_str("Kubernetes workspace claim is Pending. Verify that its StorageClass supports ReadWriteOncePod through CSI and uses Immediate binding"),
            Self::WorkspaceClaimAccessMode => f.write_str("Kubernetes workspace claim requires ReadWriteOncePod as its only access mode"),
            Self::WorkspaceClaimStorageClass => f.write_str("Kubernetes workspace claim has no named StorageClass. Use a claim with a StorageClass that supports ReadWriteOncePod through CSI and uses Immediate binding"),
            Self::ProtectedWorkspaceInput => f.write_str("Kubernetes workspace claim name contains protected credential material; use the name of the existing claim"),
            Self::ProtectedOutput => f.write_str("Kubernetes diagnostic output contains protected credential material; inspect the source privately"),
            Self::OutputUnavailable => f.write_str("Kubernetes diagnostic output is unavailable"),
            Self::InvalidReconciliationControl => f.write_str("held CREATE reconciliation control or broker credential is invalid or unavailable; verify the explicit private files"),
            Self::ReconciliationJournalUnavailable => f.write_str("held CREATE reconciliation journal is unavailable, busy or inconsistent; preserve it for operator inspection"),
            Self::ReconciliationRefused => f.write_str("held CREATE reconciliation was refused or its historical claim was not found; inspect the exact retained request and current broker identity and grant"),
            Self::ReconciliationUnavailable => f.write_str("held CREATE reconciliation confirmation is unavailable; preserve the journal and retry the same reconciliation"),
            Self::ReconciliationReportUnavailable => f.write_str("held CREATE reconciliation report is unavailable; the result may already be confirmed, preserve the journal and retry the same reconciliation"),
            Self::WarmPoolNetworkPolicyNotQualified => f.write_str("warm-pool namespace lacks the configured active namespace-wide deny-all egress policy or another policy opens egress"),
            Self::WarmPoolEffectUncertain => f.write_str("warm-pool effect is unconfirmed; preserve the namespace and reconcile its exact Pods before retrying; no destruction or readiness is inferred"),
        }
    }
}
impl std::error::Error for KubernetesCliError {}

#[derive(Serialize)]
struct KubernetesDoctorReportV1 {
    version: u32,
    admission_available: bool,
    diagnostics: KubernetesDiagnosticsV1,
    admission_gap_reasons: Vec<AdmissionGapReasonV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prerequisites: Option<KubernetesPrerequisitesV1>,
}

#[derive(Serialize)]
struct AdmissionGapReasonV1 {
    gap: KubernetesAdmissionGapV1,
    reason: &'static str,
}

fn credential(path: &Path, limit: u64) -> Result<PrivateFile, KubernetesCliError> {
    PrivateFile::open(path, limit).map_err(|_| KubernetesCliError::InvalidCredentials)
}

/// Protect complete retained material and individual PEM lines. Comparing
/// decoded typed values also catches JSON escaping; a collision refuses the
/// report rather than replacing an observed identity with a redacted string.
fn protect(file: &PrivateFile, values: &mut Vec<String>) -> Result<(), KubernetesCliError> {
    let material =
        std::str::from_utf8(file.bytes()).map_err(|_| KubernetesCliError::InvalidCredentials)?;
    values.push(material.to_owned());
    values.extend(material.lines().map(str::trim).map(str::to_owned));
    Ok(())
}

pub async fn execute(args: KubernetesArgs) -> Result<(), KubernetesCliError> {
    match args.command {
        KubernetesCommand::Session(args) => sessions::execute(*args)
            .await
            .map_err(KubernetesCliError::Session),
        KubernetesCommand::Doctor(args) => doctor(args).await,
        KubernetesCommand::InspectWorkspace(args) => inspect_workspace(args).await,
        KubernetesCommand::ReconcileHeldCreate(args) => reconcile_held_create(args).await,
        KubernetesCommand::WarmPoolController(args) => warm_pool_controller(args).await,
    }
}

fn controller_shutdown()
-> Result<impl std::future::Future<Output = Result<(), KubernetesCliError>>, KubernetesCliError> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt =
            signal(SignalKind::interrupt()).map_err(|_| KubernetesCliError::OutputUnavailable)?;
        let mut terminate =
            signal(SignalKind::terminate()).map_err(|_| KubernetesCliError::OutputUnavailable)?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => Ok(()),
                _ = terminate.recv() => Ok(()),
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async {
            tokio::signal::ctrl_c()
                .await
                .map_err(|_| KubernetesCliError::OutputUnavailable)
        })
    }
}

fn validate_ready_file(path: &Path) -> Result<(), KubernetesCliError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(KubernetesCliError::InvalidAuthority);
    }
    Ok(())
}

fn touch_ready_file(path: Option<&Path>) {
    if let Some(path) = path {
        let _ = std::fs::write(path, b"ready\n");
    }
}

fn clear_ready_file(path: Option<&Path>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

async fn warm_pool_controller(args: WarmPoolControllerArgs) -> Result<(), KubernetesCliError> {
    let shutdown_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    if args.watch {
        let listener = controller_shutdown()?;
        let flag = std::sync::Arc::clone(&shutdown_flag);
        let notify = std::sync::Arc::clone(&shutdown_notify);
        tokio::spawn(async move {
            let _ = listener.await;
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            notify.notify_waiters();
        });
    }
    let shutdown = async {
        if !args.watch {
            return std::future::pending::<Result<(), KubernetesCliError>>().await;
        }
        loop {
            let notified = shutdown_notify.notified();
            if shutdown_flag.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
            notified.await;
        }
    };
    tokio::pin!(shutdown);
    let mono_origin = std::time::Instant::now();
    let mono_now_ms =
        || -> i64 { i64::try_from(mono_origin.elapsed().as_millis()).unwrap_or(i64::MAX) };
    let config_file = PrivateFile::open(&args.config_file, MAX_AUTHORITY_BYTES)
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let value = crate::json::decode_unique(config_file.bytes(), 16)
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let config: crate::aifm::warm_pool_controller::WarmPoolControllerConfigV1 =
        serde_json::from_value(value).map_err(|_| KubernetesCliError::InvalidAuthority)?;
    config
        .validate()
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let lease_cfg = match (args.lease_name, args.lease_holder) {
        (Some(name), Some(holder)) => Some(
            crate::runtime::kubernetes::lease::LeaseElectionConfigV1::new(
                name,
                holder,
                args.lease_duration_secs,
                args.lease_renew_secs,
            )
            .map_err(|_| KubernetesCliError::InvalidAuthority)?,
        ),
        (None, None) => None,
        _ => return Err(KubernetesCliError::InvalidAuthority),
    };
    if let Some(path) = args.ready_file.as_deref() {
        validate_ready_file(path)?;
    }
    let ready_file = args.ready_file.as_deref();
    clear_ready_file(ready_file);
    let LoadedConnection {
        source,
        runtime,
        protected,
    } = load_connection(args.connection)?;
    let redactor = Redactor::new(protected);

    if let Some(state_dir) = args.state_dir.as_deref().filter(|_| !args.check_only) {
        // CDX-GUARD-011: Durable manager reconciliation against `aifm_warm_pool.sqlite`.
        let wp_cfg = crate::aifm::WarmPoolConfigV1 {
            enabled: true,
            max_virgin_pods: config.max_ready,
            virgin_pod_ttl_ms: config.virgin_pod_ttl_ms,
            ..crate::aifm::WarmPoolConfigV1::default()
        };
        let manager = crate::aifm::WarmPoolManager::open_durable(
            &state_dir.join("aifm_warm_pool.sqlite"),
            wp_cfg,
        )
        .map_err(|_| KubernetesCliError::ReconciliationUnavailable)?;
        loop {
            config_file
                .revalidate()
                .map_err(|_| KubernetesCliError::InvalidAuthority)?;
            source
                .revalidate()
                .map_err(|_| KubernetesCliError::InvalidAuthority)?;
            let mut lease_auth = None;
            if let Some(lease) = lease_cfg.as_ref() {
                let req_started_mono = mono_now_ms();
                let obs = runtime
                    .try_acquire_or_renew_lease(lease, chrono::Utc::now())
                    .await
                    .map_err(KubernetesCliError::Inspection)?;
                let completed_mono = mono_now_ms();
                touch_ready_file(ready_file);
                let acquired =
                    crate::runtime::kubernetes::lease::LeaseAuthorityV1::from_observation(
                        lease.clone(),
                        &obs,
                        req_started_mono,
                        completed_mono,
                    );
                if acquired.is_none() {
                    let standby = serde_json::json!({
                        "version": 1,
                        "schema": crate::aifm::warm_pool_controller::WARM_POOL_CONTROLLER_SCHEMA_V1,
                        "namespace": config.namespace,
                        "role": "standby",
                        "lease_name": lease.lease_name,
                        "leader": obs.holder_identity,
                        "lease_transitions": obs.lease_transitions,
                    });
                    write_inspection_report(
                        &warm_pool_report_value(&standby, args.watch, "info")?,
                        &source,
                        &redactor,
                    )?;
                    if !args.watch {
                        clear_ready_file(ready_file);
                        return Ok(());
                    }
                    tokio::select! {
                        biased;
                        res = &mut shutdown => {
                            clear_ready_file(ready_file);
                            return res;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(lease.standby_poll_secs())) => continue,
                    }
                }
                lease_auth = acquired;
            }
            let rc_result = runtime
                .verify_runtime_class(&config.runtime_class_name, &config.expected_runtime_handler)
                .await;
            let runtime_class_qualified = rc_result.is_ok();
            let netpol_result = runtime
                .verify_deny_all_egress_network_policy(&config.namespace)
                .await;
            let network_policy_verified = netpol_result.is_ok();
            if !runtime_class_qualified || !network_policy_verified {
                clear_ready_file(ready_file);
                if let Some(lease) = lease_cfg.as_ref() {
                    runtime.release_lease_best_effort(lease).await;
                }
                return Err(KubernetesCliError::Session(
                    SessionCliErrorV2::RuntimeClassNotQualified,
                ));
            }
            // ASTRA-125: Observe live cluster warm-pool Pod UIDs (failing closed on partial
            // lists or duplicate UIDs) so durable reconciliation never exceeds `max_ready`
            // across `--state-dir` restarts.
            let observed_cluster_uids = runtime
                .observe_warm_pool_pod_uids(&config)
                .await
                .map_err(|_| KubernetesCliError::ReconciliationUnavailable)?;
            let now_ms = chrono::Utc::now().timestamp_millis().max(1);
            let handle = tokio::runtime::Handle::current();
            let lease_cell = std::cell::RefCell::new(lease_auth);
            let aborted_reason = std::cell::Cell::new(0u8); // 1 = lease lost, 2 = shutdown
            let reconcile = tokio::task::block_in_place(|| {
                crate::aifm::warm_pool_controller::reconcile_warm_pool_once_with_inventory(
                    &config,
                    &manager,
                    runtime_class_qualified,
                    network_policy_verified,
                    now_ms,
                    Some(&observed_cluster_uids),
                    |_pod_name, manifest| {
                        // ASTRA-121: Verify namespace authority + monotonic lease immediately
                        // before every Pod POST.
                        handle
                            .block_on(runtime.verify_namespace_authority())
                            .map_err(|_| {
                                crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "kubernetes authority check failed",
                                )
                            })?;
                        if shutdown_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            aborted_reason.set(2);
                            return Err(crate::aifm::WarmPoolError::DurableStoreFailure(
                                "warm-pool shutdown requested",
                            ));
                        }
                        if let Some(auth) = lease_cell.borrow_mut().as_mut() {
                            let mut clock = || (chrono::Utc::now(), mono_now_ms());
                            if handle
                                .block_on(
                                    runtime.ensure_lease_authority_with_clock(auth, &mut clock),
                                )
                                .is_err()
                            {
                                aborted_reason.set(1);
                                return Err(crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "warm-pool lease lost before create",
                                ));
                            }
                        }
                        let (name, uid_raw) = handle
                            .block_on(runtime.create_warm_pool_pod(&config.namespace, manifest))
                            .map_err(|_| {
                                crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "kubernetes create warm-pool pod failed",
                                )
                            })?;
                        let pod_uid = crate::aifm::PodUidV1::parse(&uid_raw)?;
                        Ok(crate::aifm::warm_pool_controller::ObservedClusterPodV1 {
                            pod_uid,
                            pod_name: name,
                        })
                    },
                    |pod_uid| {
                        let Some(pod_name) = manager.pod_name_for_uid(pod_uid)? else {
                            return Ok(false);
                        };
                        // ASTRA-121: Verify namespace authority + monotonic lease immediately
                        // before every Pod DELETE.
                        handle
                            .block_on(runtime.verify_namespace_authority())
                            .map_err(|_| {
                                crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "kubernetes authority check failed",
                                )
                            })?;
                        if shutdown_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            aborted_reason.set(2);
                            return Err(crate::aifm::WarmPoolError::DurableStoreFailure(
                                "warm-pool shutdown requested",
                            ));
                        }
                        if let Some(auth) = lease_cell.borrow_mut().as_mut() {
                            let mut clock = || (chrono::Utc::now(), mono_now_ms());
                            if handle
                                .block_on(
                                    runtime.ensure_lease_authority_with_clock(auth, &mut clock),
                                )
                                .is_err()
                            {
                                aborted_reason.set(1);
                                return Err(crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "warm-pool lease lost before delete",
                                ));
                            }
                        }
                        handle
                            .block_on(runtime.delete_warm_pool_pod_by_uid(
                                &config.namespace,
                                &pod_name,
                                pod_uid.as_str(),
                            ))
                            .map_err(|_| {
                                crate::aifm::WarmPoolError::DurableStoreFailure(
                                    "kubernetes delete warm-pool pod failed",
                                )
                            })
                    },
                )
            });
            let lease_auth = lease_cell.into_inner();
            let reconcile = match reconcile {
                Ok(r) => r,
                Err(_) if aborted_reason.get() == 2 => {
                    clear_ready_file(ready_file);
                    if let Some(lease) = lease_cfg.as_ref() {
                        runtime.release_lease_best_effort(lease).await;
                    }
                    return Ok(());
                }
                Err(_) if aborted_reason.get() == 1 => {
                    if let Some(lease) = lease_cfg.as_ref() {
                        let standby = serde_json::json!({
                            "version": 1,
                            "schema": crate::aifm::warm_pool_controller::WARM_POOL_CONTROLLER_SCHEMA_V1,
                            "namespace": config.namespace,
                            "role": "standby",
                            "lease_name": lease.lease_name,
                            "lease_lost": true,
                        });
                        write_inspection_report(
                            &warm_pool_report_value(&standby, args.watch, "warn")?,
                            &source,
                            &redactor,
                        )?;
                        if args.watch {
                            tokio::select! {
                                biased;
                                res = &mut shutdown => {
                                    clear_ready_file(ready_file);
                                    return res;
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_secs(lease.standby_poll_secs())) => continue,
                            }
                        }
                    }
                    clear_ready_file(ready_file);
                    return Err(KubernetesCliError::WarmPoolEffectUncertain);
                }
                Err(_) => {
                    clear_ready_file(ready_file);
                    if let Some(lease) = lease_cfg.as_ref() {
                        runtime.release_lease_best_effort(lease).await;
                    }
                    return Err(KubernetesCliError::ReconciliationUnavailable);
                }
            };
            touch_ready_file(ready_file);
            write_inspection_report(
                &warm_pool_report_value(&reconcile, args.watch, "info")?,
                &source,
                &redactor,
            )?;
            if !args.watch {
                clear_ready_file(ready_file);
                if let Some(lease) = lease_cfg.as_ref() {
                    runtime.release_lease_best_effort(lease).await;
                }
                return Ok(());
            }
            let max_sleep_ms = config.reconcile_interval_secs.saturating_mul(1000);
            let sleep_ms = lease_auth
                .as_ref()
                .map(|auth| max_sleep_ms.min(auth.remaining_until_renew_ms(mono_now_ms())))
                .unwrap_or(max_sleep_ms);
            tokio::select! {
                biased;
                res = &mut shutdown => {
                    clear_ready_file(ready_file);
                    if let Some(lease) = lease_cfg.as_ref() {
                        runtime.release_lease_best_effort(lease).await;
                    }
                    return res;
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)) => {}
            }
        }
    }

    loop {
        config_file
            .revalidate()
            .map_err(|_| KubernetesCliError::InvalidAuthority)?;
        source
            .revalidate()
            .map_err(|_| KubernetesCliError::InvalidAuthority)?;
        let mut lease_obs = None;
        let mut lease_auth = None;
        if let Some(lease) = lease_cfg.as_ref().filter(|_| !args.check_only) {
            let req_started_mono = mono_now_ms();
            let obs = runtime
                .try_acquire_or_renew_lease(lease, chrono::Utc::now())
                .await
                .map_err(KubernetesCliError::Inspection)?;
            let completed_mono = mono_now_ms();
            touch_ready_file(ready_file);
            let acquired = crate::runtime::kubernetes::lease::LeaseAuthorityV1::from_observation(
                lease.clone(),
                &obs,
                req_started_mono,
                completed_mono,
            );
            if acquired.is_none() {
                let standby = serde_json::json!({
                    "version": 1,
                    "schema": crate::aifm::warm_pool_controller::WARM_POOL_CONTROLLER_SCHEMA_V1,
                    "namespace": config.namespace,
                    "role": "standby",
                    "lease_name": lease.lease_name,
                    "leader": obs.holder_identity,
                    "lease_transitions": obs.lease_transitions,
                    "watch": args.watch,
                });
                write_inspection_report(
                    &warm_pool_report_value(&standby, args.watch, "info")?,
                    &source,
                    &redactor,
                )?;
                if !args.watch {
                    clear_ready_file(ready_file);
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    res = &mut shutdown => {
                        clear_ready_file(ready_file);
                        return res;
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(lease.standby_poll_secs())) => continue,
                }
            }
            lease_obs = Some(obs);
            lease_auth = acquired;
        }
        let qualification = runtime
            .verify_runtime_class(&config.runtime_class_name, &config.expected_runtime_handler)
            .await;
        let mut report = serde_json::json!({
            "version": 1,
            "schema": crate::aifm::warm_pool_controller::WARM_POOL_CONTROLLER_SCHEMA_V1,
            "namespace": config.namespace,
            "runtime_class_name": config.runtime_class_name,
            "expected_runtime_handler": config.expected_runtime_handler,
            "runtime_class_qualified": qualification.is_ok(),
            "min_ready": config.min_ready,
            "max_ready": config.max_ready,
            "virgin_pod_ttl_ms": config.virgin_pod_ttl_ms,
            "check_only": args.check_only,
            "watch": args.watch,
            "manager_admission_available": false,
        });
        if let (Some(lease), Some(obs)) = (lease_cfg.as_ref(), lease_obs.as_ref()) {
            report["role"] = serde_json::json!("leader");
            report["lease_name"] = serde_json::json!(lease.lease_name);
            report["lease_transitions"] = serde_json::json!(obs.lease_transitions);
        }
        if let Err(failure) = qualification {
            write_inspection_report(
                &warm_pool_report_value(&report, args.watch, "warn")?,
                &source,
                &redactor,
            )?;
            clear_ready_file(ready_file);
            if let Some(lease) = lease_cfg.as_ref() {
                runtime.release_lease_best_effort(lease).await;
            }
            return Err(match failure {
                crate::runtime::kubernetes::runtime_class::RuntimeClassCheckFailure::NotQualified(_) => {
                    KubernetesCliError::Session(SessionCliErrorV2::RuntimeClassNotQualified)
                }
                crate::runtime::kubernetes::runtime_class::RuntimeClassCheckFailure::TransientUnavailable(error) => {
                    KubernetesCliError::Inspection(error)
                }
            });
        }
        let reconciliation = runtime
            .reconcile_warm_pool_with_lease(
                &config,
                args.check_only,
                chrono::Utc::now().timestamp_millis(),
                lease_auth.as_mut(),
                || (chrono::Utc::now(), mono_now_ms()),
                || shutdown_flag.load(std::sync::atomic::Ordering::SeqCst),
                || touch_ready_file(ready_file),
            )
            .await;
        match reconciliation {
            Ok(result) => {
                let result = serde_json::to_value(result)
                    .map_err(|_| KubernetesCliError::OutputUnavailable)?;
                if let (Some(report), Some(result)) = (report.as_object_mut(), result.as_object()) {
                    report.extend(result.clone());
                }
            }
            Err(crate::runtime::kubernetes::warm_pool::WarmPoolReconciliationError::ShutdownRequested) => {
                clear_ready_file(ready_file);
                if let Some(lease) = lease_cfg.as_ref() {
                    runtime.release_lease_best_effort(lease).await;
                }
                return Ok(());
            }
            Err(crate::runtime::kubernetes::warm_pool::WarmPoolReconciliationError::LeaseLost) => {
                report["role"] = serde_json::json!("standby");
                report["lease_lost"] = serde_json::json!(true);
                write_inspection_report(
                    &warm_pool_report_value(&report, args.watch, "warn")?,
                    &source,
                    &redactor,
                )?;
                if let Some(lease) = lease_cfg.as_ref().filter(|_| args.watch) {
                    tokio::select! {
                        biased;
                        res = &mut shutdown => {
                            clear_ready_file(ready_file);
                            return res;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(lease.standby_poll_secs())) => continue,
                    }
                }
                clear_ready_file(ready_file);
                return Err(KubernetesCliError::WarmPoolEffectUncertain);
            }
            Err(error) => {
                use crate::runtime::kubernetes::warm_pool::WarmPoolReconciliationError;
                report["effects_uncertain"] = serde_json::json!(matches!(
                    error,
                    WarmPoolReconciliationError::EffectUncertain
                ));
                write_inspection_report(
                    &warm_pool_report_value(&report, args.watch, "warn")?,
                    &source,
                    &redactor,
                )?;
                clear_ready_file(ready_file);
                if let Some(lease) = lease_cfg.as_ref() {
                    runtime.release_lease_best_effort(lease).await;
                }
                return Err(match error {
                    WarmPoolReconciliationError::Inspection(error) => {
                        KubernetesCliError::Inspection(error)
                    }
                    WarmPoolReconciliationError::NetworkPolicyNotQualified => {
                        KubernetesCliError::WarmPoolNetworkPolicyNotQualified
                    }
                    WarmPoolReconciliationError::EffectUncertain
                    | WarmPoolReconciliationError::LeaseLost
                    | WarmPoolReconciliationError::ShutdownRequested => {
                        KubernetesCliError::WarmPoolEffectUncertain
                    }
                });
            }
        }
        touch_ready_file(ready_file);
        write_inspection_report(
            &warm_pool_report_value(&report, args.watch, "info")?,
            &source,
            &redactor,
        )?;
        if !args.watch {
            clear_ready_file(ready_file);
            if let Some(lease) = lease_cfg.as_ref() {
                runtime.release_lease_best_effort(lease).await;
            }
            return Ok(());
        }
        let max_sleep_ms = config.reconcile_interval_secs.saturating_mul(1000);
        let sleep_ms = lease_auth
            .as_ref()
            .map(|auth| max_sleep_ms.min(auth.remaining_until_renew_ms(mono_now_ms())))
            .unwrap_or(max_sleep_ms);
        tokio::select! {
            biased;
            res = &mut shutdown => {
                clear_ready_file(ready_file);
                if let Some(lease) = lease_cfg.as_ref() {
                    runtime.release_lease_best_effort(lease).await;
                }
                return res;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)) => {}
        }
    }
}

struct LoadedConnection {
    source: PrivateFile,
    runtime: KubernetesRuntime,
    protected: Vec<String>,
}

#[derive(Serialize)]
struct WorkspaceInspectionReportV1 {
    version: u32,
    admission_available: bool,
    authority_id: Uuid,
    claim: KubernetesSessionWorkspaceClaimV2,
}

fn load_connection(args: DoctorArgs) -> Result<LoadedConnection, KubernetesCliError> {
    let source = PrivateFile::open(&args.authority_file, MAX_AUTHORITY_BYTES)
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let authority: KubernetesAuthorityV1 =
        serde_json::from_slice(source.bytes()).map_err(|_| KubernetesCliError::InvalidAuthority)?;
    authority
        .validate()
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;

    let ca = credential(&args.ca_file, MAX_CERTIFICATE_BYTES)?;
    let mut protected = Vec::new();
    protect(&ca, &mut protected)?;
    let credentials = match (args.token_file, args.client_cert_file, args.client_key_file) {
        (Some(path), None, None) => {
            let token = credential(&path, MAX_TOKEN_BYTES)?;
            protect(&token, &mut protected)?;
            KubernetesCredentials::bearer(ca, token)
        }
        (None, Some(certificate), Some(key)) => {
            let certificate = credential(&certificate, MAX_CERTIFICATE_BYTES)?;
            let key = credential(&key, MAX_KEY_BYTES)?;
            protect(&certificate, &mut protected)?;
            protect(&key, &mut protected)?;
            KubernetesCredentials::mutual_tls(ca, certificate, key)
        }
        _ => return Err(KubernetesCliError::InvalidCredentials),
    };
    source
        .revalidate()
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let runtime = KubernetesRuntime::connect_with_attach_limit(
        authority,
        credentials,
        usize::from(args.max_concurrent_attach),
    )
    .map_err(KubernetesCliError::Inspection)?;
    Ok(LoadedConnection {
        source,
        runtime,
        protected,
    })
}

fn load_activation(path: &Path) -> Result<KubernetesSessionActivationV2, KubernetesCliError> {
    let file = PrivateFile::open(path, MAX_AUTHORITY_BYTES)
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let value = crate::json::decode_unique(file.bytes(), 16)
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let activation: KubernetesSessionActivationV2 =
        serde_json::from_value(value).map_err(|_| KubernetesCliError::InvalidAuthority)?;
    activation
        .validate()
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    Ok(activation)
}

async fn doctor(args: DoctorCommandArgs) -> Result<(), KubernetesCliError> {
    let activation = args
        .activation_file
        .as_deref()
        .map(load_activation)
        .transpose()?;
    let LoadedConnection {
        source,
        runtime,
        protected,
    } = load_connection(args.connection)?;
    let redactor = Redactor::new(protected);
    let (diagnostics, prerequisites) = if args.check_permissions {
        let (diagnostics, prerequisites) = runtime
            .doctor_with_prerequisites()
            .await
            .map_err(KubernetesCliError::Inspection)?;
        (diagnostics, Some(prerequisites))
    } else {
        (
            runtime
                .doctor()
                .await
                .map_err(KubernetesCliError::Inspection)?,
            None,
        )
    };
    let admission_available = match (&activation, &prerequisites) {
        (Some(activation), Some(_)) => runtime.admit_session_workload(activation).await.is_ok(),
        _ => false,
    };
    let admission_gap_reasons = diagnostics
        .admission_gaps
        .iter()
        .copied()
        .map(|gap| AdmissionGapReasonV1 {
            gap,
            reason: gap.reason(),
        })
        .collect();
    let report = KubernetesDoctorReportV1 {
        version: 1,
        admission_available,
        diagnostics,
        admission_gap_reasons,
        prerequisites,
    };
    write_inspection_report(&report, &source, &redactor)
}

async fn inspect_workspace(args: WorkspaceInspectionArgs) -> Result<(), KubernetesCliError> {
    let LoadedConnection {
        source,
        runtime,
        protected,
    } = load_connection(args.connection)?;
    let redactor = Redactor::new(protected);
    if redactor.text(&args.claim_name) != args.claim_name {
        return Err(KubernetesCliError::ProtectedWorkspaceInput);
    }
    let claim = runtime
        .inspect_session_workspace_claim_detailed(&args.claim_name)
        .await
        .map_err(|error| match error {
            KubernetesSessionRuntimeError::Kubernetes(KubernetesError::InvalidAuthority) => {
                KubernetesCliError::InvalidWorkspaceClaimName
            }
            KubernetesSessionRuntimeError::Kubernetes(KubernetesError::InvalidResponse) => {
                KubernetesCliError::InvalidWorkspaceObservation
            }
            KubernetesSessionRuntimeError::Kubernetes(error) => {
                KubernetesCliError::Inspection(error)
            }
            KubernetesSessionRuntimeError::WorkspaceClaimPending => {
                KubernetesCliError::WorkspaceClaimPending
            }
            KubernetesSessionRuntimeError::WorkspaceClaimAccessMode => {
                KubernetesCliError::WorkspaceClaimAccessMode
            }
            KubernetesSessionRuntimeError::WorkspaceClaimStorageClass => {
                KubernetesCliError::WorkspaceClaimStorageClass
            }
            _ => KubernetesCliError::InvalidWorkspaceObservation,
        })?;
    let report = WorkspaceInspectionReportV1 {
        version: 1,
        admission_available: false,
        authority_id: runtime.binding().authority_id(),
        claim,
    };
    write_inspection_report(&report, &source, &redactor)
}

fn warm_pool_report_value(
    report: &impl Serialize,
    watch: bool,
    level: &str,
) -> Result<serde_json::Value, KubernetesCliError> {
    let mut value =
        serde_json::to_value(report).map_err(|_| KubernetesCliError::OutputUnavailable)?;
    if watch {
        let fields = value
            .as_object_mut()
            .ok_or(KubernetesCliError::OutputUnavailable)?;
        fields.insert(
            "timestamp".into(),
            serde_json::json!(crate::observability::now_rfc3339_utc()),
        );
        fields.insert("level".into(), serde_json::json!(level));
        fields.insert(
            "service".into(),
            serde_json::json!("ai-guard-warm-pool-controller"),
        );
        fields.insert("message".into(), serde_json::json!("warm_pool.reconcile"));
    }
    Ok(value)
}

fn write_inspection_report(
    report: &impl Serialize,
    source: &PrivateFile,
    redactor: &Redactor,
) -> Result<(), KubernetesCliError> {
    let value = serde_json::to_value(report).map_err(|_| KubernetesCliError::OutputUnavailable)?;
    if redactor.value_unclipped(&value) != value {
        return Err(KubernetesCliError::ProtectedOutput);
    }
    source
        .revalidate()
        .map_err(|_| KubernetesCliError::InvalidAuthority)?;
    let mut bytes =
        serde_json::to_vec(report).map_err(|_| KubernetesCliError::OutputUnavailable)?;
    bytes.push(b'\n');
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.flush())
        .map_err(|_| KubernetesCliError::OutputUnavailable)
}

fn load_reconciliation(
    args: ReconcileHeldCreateArgs,
    capacity: OwnedSemaphorePermit,
) -> Result<(JournalIo, HeldCreateControlClient, Redactor), KubernetesCliError> {
    let source = PrivateFile::open(&args.control_file, MAX_CONTROL_BYTES)
        .map_err(|_| KubernetesCliError::InvalidReconciliationControl)?;
    let config: KubernetesReconciliationControlV1 = serde_json::from_slice(source.bytes())
        .map_err(|_| KubernetesCliError::InvalidReconciliationControl)?;
    if config.version != 1 || !config.broker_token_file.is_absolute() {
        return Err(KubernetesCliError::InvalidReconciliationControl);
    }
    let token = PrivateFile::open(&config.broker_token_file, 4097)
        .map_err(|_| KubernetesCliError::InvalidReconciliationControl)?;
    let secret = std::str::from_utf8(token.bytes())
        .map_err(|_| KubernetesCliError::InvalidReconciliationControl)?;
    let secret = secret.strip_suffix('\n').unwrap_or(secret).to_owned();
    if secret.is_empty() || secret.len() > 4096 {
        return Err(KubernetesCliError::InvalidReconciliationControl);
    }
    let ca = config
        .gateway_ca_file
        .as_ref()
        .map(|path| {
            PrivateFile::open(path, MAX_CERTIFICATE_BYTES)
                .map_err(|_| KubernetesCliError::InvalidReconciliationControl)
        })
        .transpose()?;
    let mut files = vec![source, token.clone()];
    if let Some(ca) = &ca {
        files.push(ca.clone());
    }
    let root = Directory::open_existing(&args.journal_dir)
        .map_err(|_| KubernetesCliError::ReconciliationJournalUnavailable)?;
    let recovered = AdmissionJournal::recover(
        root,
        AdmissionJournalProtection::new(files, vec![secret.clone()]),
    )
    .map_err(|_| KubernetesCliError::ReconciliationJournalUnavailable)?
    .ok_or(KubernetesCliError::ReconciliationJournalUnavailable)?;
    let journal = recovered.into_journal();
    // Disk values are expectations only. Every control request authenticates
    // the broker and compares this complete scope with its current identity.
    let scope = HeldCreateClientScope {
        gateway: config.gateway,
        tenant_id: journal.tenant_id().to_owned(),
        control_namespace_uuid: journal.intent().control_namespace_uuid.clone(),
        broker_id: journal.intent().broker_id.clone(),
        credential_id: config.credential_id,
        incarnation_id: journal.intent().incarnation_id.clone(),
    };
    let client = HeldCreateControlClient::new(scope, token, ca, vec![secret.clone()])
        .map_err(|_| KubernetesCliError::InvalidReconciliationControl)?;
    Ok((
        JournalIo::new(journal, capacity),
        client,
        Redactor::new(vec![secret]),
    ))
}

#[derive(Serialize)]
struct HeldCreateReconciliationReportV1 {
    version: u32,
    tenant_id: String,
    control_namespace_uuid: String,
    session_id: String,
    create_id: String,
    admission_available: bool,
    retained_result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    unknown_reason: Option<KubernetesCreateUnknownReasonV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    current_runtime_state: &'static str,
    receipt: KubernetesCreateReceiptV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    inspection_handle: Option<crate::runtime::kubernetes::KubernetesPodHandle>,
}

async fn reconcile_held_create(args: ReconcileHeldCreateArgs) -> Result<(), KubernetesCliError> {
    // One journal per invocation; ownership and its admitted filesystem work
    // survive a dropped async waiter through the blocking worker boundary.
    let capacity = Arc::new(Semaphore::new(1))
        .try_acquire_owned()
        .map_err(|_| KubernetesCliError::ReconciliationJournalUnavailable)?;
    let (owned, client, redactor) =
        tokio::task::spawn_blocking(move || load_reconciliation(args, capacity))
            .await
            .map_err(|_| KubernetesCliError::ReconciliationJournalUnavailable)??;
    let journal = owned.journal();
    let (tenant_id, control_namespace_uuid, session_id, create_id) = (
        journal.tenant_id().to_owned(),
        journal.intent().control_namespace_uuid.clone(),
        journal.intent().session_id.clone(),
        journal.intent().create_id.clone(),
    );
    let completion = RemoteHeldCreateCoordinator::new(Arc::new(client))
        .resume_result(owned)
        .await
        .map_err(|error| match error {
            CoordinatorError::InvalidContext | CoordinatorError::ControlRejected => {
                KubernetesCliError::ReconciliationRefused
            }
            CoordinatorError::ControlUnavailable => KubernetesCliError::ReconciliationUnavailable,
            CoordinatorError::JournalUnavailable => {
                KubernetesCliError::ReconciliationJournalUnavailable
            }
        })?;
    let (retained_result, unknown_reason, http_status) = match completion.outcome {
        KubernetesCreateOutcomeV1::CreatedHeld { .. } => ("created_held", None, None),
        KubernetesCreateOutcomeV1::OwnershipUnknown {
            reason,
            http_status,
        } => ("ownership_unknown", Some(reason), http_status),
    };
    let report = HeldCreateReconciliationReportV1 {
        version: 1,
        tenant_id,
        control_namespace_uuid,
        session_id,
        create_id,
        admission_available: false,
        retained_result,
        unknown_reason,
        http_status,
        current_runtime_state: "not_observed",
        receipt: completion.receipt,
        inspection_handle: completion.handle,
    };
    let value = serde_json::to_value(&report)
        .map_err(|_| KubernetesCliError::ReconciliationReportUnavailable)?;
    if redactor.value_unclipped(&value) != value {
        return Err(KubernetesCliError::ReconciliationReportUnavailable);
    }
    let mut bytes = serde_json::to_vec(&report)
        .map_err(|_| KubernetesCliError::ReconciliationReportUnavailable)?;
    bytes.push(b'\n');
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.flush())
        .map_err(|_| KubernetesCliError::ReconciliationReportUnavailable)
}

#[cfg(test)]
mod held_create_recovery_tests {
    use super::*;
    use crate::{
        broker::held_create_client::{HeldCreateClaimAttempt, tests::Fixture},
        control::QuotaPolicyV1,
    };
    use clap::Parser;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[derive(Parser)]
    struct CommandLine {
        #[command(flatten)]
        args: KubernetesArgs,
    }

    #[tokio::test]
    async fn reconcile_held_create_cli_reopens_exact_journal_without_kubernetes_credentials() {
        let fixture = Fixture::new("held-create-cli-recovery");
        let server = fixture.serve(true, QuotaPolicyV1::default()).await;
        let client = fixture.client(&server.url);
        let reservation = client.reserve(&fixture.intent).await.unwrap();
        let claim = fixture.claim();
        let journal = fixture.prepared_journal(&reservation, &claim);
        let attempt = HeldCreateClaimAttempt::begin(&journal).unwrap();
        drop(client.claim_once(attempt).await.unwrap());
        drop(journal);
        let root = fixture.directory.path().join("held-create-journal");
        let control = fixture.directory.path().join("reconcile-control.json");
        fs::write(
            &control,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "gateway": server.url,
                "credential_id": client.expected_scope().credential_id,
                "broker_token_file": fixture.directory.path().join("broker-token"),
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&control, fs::Permissions::from_mode(0o600)).unwrap();
        let command = CommandLine::try_parse_from([
            "test",
            "reconcile-held-create",
            "--journal-dir",
            root.to_str().unwrap(),
            "--control-file",
            control.to_str().unwrap(),
        ])
        .expect("the explicit reconciliation command requires no Kubernetes connection flags");

        execute(command.args).await.unwrap();

        let candidate: crate::control::kubernetes_admission::KubernetesCreateResultV1 =
            serde_json::from_slice(&fs::read(root.join("candidate.json")).unwrap()).unwrap();
        assert_eq!(candidate.claim_operation_id, claim.operation_id);
        assert_eq!(candidate.expected_revision, 2);
        assert_eq!(candidate.expected_create_epoch, 1);
        assert!(matches!(candidate.outcome,
            crate::control::kubernetes_admission::KubernetesCreateOutcomeV1::OwnershipUnknown {
                reason: crate::control::kubernetes_admission::KubernetesCreateUnknownReasonV1::RecoveredAfterClaim,
                http_status: None,
            }
        ));
        assert!(root.join("ack.json").is_file());
        assert_eq!(
            fixture
                .store()
                .worker_quota(&QuotaPolicyV1::default())
                .unwrap()
                .held_workers,
            1
        );
        assert!(fixture.store().integrity().unwrap().valid);
        server.stop().await;
    }

    #[test]
    fn astra_127_warm_pool_report_value_emits_canonical_ndjson_only_in_watch_mode() {
        let base = serde_json::json!({
            "version": 1,
            "virgin_created": 2
        });
        let once = warm_pool_report_value(&base, false, "info").unwrap();
        assert!(once.get("timestamp").is_none());
        assert!(once.get("service").is_none());
        assert_eq!(once["virgin_created"], 2);

        let watched = warm_pool_report_value(&base, true, "warn").unwrap();
        assert_eq!(watched["service"], "ai-guard-warm-pool-controller");
        assert_eq!(watched["level"], "warn");
        assert_eq!(watched["message"], "warm_pool.reconcile");
        assert!(
            watched["timestamp"]
                .as_str()
                .is_some_and(|ts| chrono::DateTime::parse_from_rfc3339(ts).is_ok()),
            "watch mode must inject RFC3339 UTC timestamp"
        );
        assert_eq!(watched["virgin_created"], 2);
    }

    #[test]
    fn astra_123_ready_marker_is_cleared_and_refreshed() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("warm-pool-controller.ready");
        touch_ready_file(Some(&marker));
        assert!(marker.is_file());
        clear_ready_file(Some(&marker));
        assert!(!marker.exists());
        // Clearing an already-absent marker is an idempotent no-op.
        clear_ready_file(Some(&marker));
        assert!(!marker.exists());
    }
}
