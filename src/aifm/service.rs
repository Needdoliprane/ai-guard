//! Core AIFM-023 control-plane orchestration service (Mode 2).
//!
//! Coordinates live policy attestation & CAS activations, durable mission
//! reservations, Kubernetes Job creation & lost-CREATE reconciliation,
//! ownerReference-verified Pod observation & replacement revocation, and
//! UID-preconditioned cleanup with quota release only after confirmed absence.
use crate::{
    aifm::{
        auth::{
            AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineIdentity, AifmMachineRole,
        },
        model::{
            AifmErrorCodeV1, AifmErrorEnvelopeV1, DATA_WORKSPACE_KILL_SWITCH_V1,
            DataWorkspaceKillSwitchResponseV1, DataWorkspaceQuotaV1, EPHEMERAL_SANDBOX_LIST_V1,
            EphemeralSandboxIsolationV1, EphemeralSandboxListResponseV1, EphemeralSandboxViewV1,
            MISSION_CANCEL_REQUEST_V1, MISSION_REMOVE_REQUEST_V1, MissionAdmissionViewV1,
            MissionMutationRequestV1, MissionObservationV1, MissionOperationRequestV1,
            MissionOperationStateV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
            POLICY_OBSERVATION_V1, PolicyActivationObservationV1, PolicyActivationRequestV1,
            PolicyObservationV1, PolicyRevisionObservationV1, PutPolicyRevisionRequestV1,
            WorkloadIdentityV1, valid_sha256_prefixed,
        },
        persistent_workspaces::{
            CreatePersistentWorkspaceRequestV1, DEFAULT_UI_SESSION_TTL_SECS,
            DEFAULT_UI_TICKET_TTL_SECS, IssueUiTicketRequestV1, KillPersistentWorkspaceRequestV1,
            MAX_UI_TICKET_TTL_SECS, MAX_WORKSPACE_SNAPSHOT_BYTES, MIN_UI_TICKET_TTL_SECS,
            PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceActionRequestV1,
            PersistentWorkspaceBackend, PersistentWorkspaceCheckpointResponseV1,
            PersistentWorkspaceDeleteResponseV1, PersistentWorkspaceListResponseV1,
            PersistentWorkspaceRecordV1, PersistentWorkspaceStateV1, UI_PROXY_PATH_PREFIX,
            UiProxyAccessError, UiTicketResponseV1, VerifiedUiProxySessionV1,
            confine_checkpoint_path, generate_proxy_hmac_key, validate_checkpoint_archive_name,
            validate_principal_id, workspace_checkpoint_target, workspace_volume_name,
            workspace_workload_name,
        },
        store::{
            ActivatePolicyOutcome, AifmStore, AifmStoreError, BeginJobCreateOutcome,
            MissionCreatePhaseV1, MissionOperationRow, PutPolicyRevisionOutcome,
            ReconciledMissionUpdate, RecordMutationOutcome, ReserveMissionOutcome,
        },
        warm_pool::{
            AttemptBindingV1, PodClaimReceiptV1, PodUidV1, TerminationReasonV1,
            VirginPodCandidateV1, WarmPoolConfigV1, WarmPoolError, WarmPoolManager,
            WarmPoolStatusSnapshotV1,
        },
    },
    control_fs,
    egress::browser_profile::{
        BrowserEgressDecisionV1, BrowserEgressDenyReasonV1, BrowserEgressProfileV1,
        C12RelayRequestV1, DurableConnectPermitV1,
    },
    guard_v1::kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
    persistent_session::kill_switch_record_matches_target,
    policy::{
        ActivePolicySnapshot, DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS, LivePolicyHandle,
        MAX_AIFM_POLICY_BYTES, Policy, canonical_policy_sha256,
    },
    redaction::Redactor,
    runtime::kubernetes::{
        DeleteJobOutcome, JobLaunchSpec, JobResumeContextV1, KubernetesAuthorityV1,
        KubernetesCredentials, KubernetesError, KubernetesJobBackend, KubernetesJobError,
        MissionRequestPurpose, MissionResourceProfileV1, MissionRuntimeBackend, ObservedJob,
        ObservedJobPod, ProjectedTokenSpec, RuntimeClassObservation, WorkerLaunchContextV1,
        WorkerMtlsIdentitySpec, deterministic_job_name, valid_dns_subdomain, valid_immutable_image,
    },
};
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

pub const AIFM_CONFIG_SCHEMA_V1: &str = "ai-guard.aifm-config.v1";
pub const MAX_ALLOWED_TENANT_IDS: usize = 64;
mod ephemeral;
mod stop;

const K8S_READ_CACHE_TTL_SECONDS: i64 = 2;
const K8S_READ_CACHE_MAX_ENTRIES: usize = 1024;
const AUTH_AUDIT_MAX_PER_MINUTE: u32 = 60;
const MAX_INFLIGHT_PER_CREDENTIAL: usize = 16;
/// CLD-068 R2: shared `egress_mediator` credential serves multiple QA replicas and tenants;
/// per-pod and per-tenant fair sub-caps below prevent one noisy Pod from starving sibling pods.
const MAX_INFLIGHT_EGRESS_MEDIATOR: usize = 64;
const MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD: usize = 4;
const MAX_INFLIGHT_MEDIATED_CONNECT_PER_TENANT: usize = 16;

pub trait AifmClock: Send + Sync {
    fn now_unix(&self) -> i64;

    fn now_unix_millis(&self) -> i64 {
        self.now_unix().saturating_mul(1_000)
    }
}

#[derive(Default)]
pub struct SystemClock;

impl AifmClock for SystemClock {
    fn now_unix(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn now_unix_millis(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
}

fn default_freshness_window() -> u64 {
    DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS
}

fn default_projected_token_expiration() -> u32 {
    600
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmAllowedImageV1 {
    pub image_digest: String,
    pub image_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmKubernetesConfigV1 {
    pub cluster_id: String,
    pub authority: KubernetesAuthorityV1,
    pub ca_file: PathBuf,
    #[serde(default)]
    pub bearer_token_file: Option<PathBuf>,
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
    pub worker_service_account: String,
    pub workload_issuer: String,
    pub projected_token_audience: String,
    #[serde(default = "default_projected_token_expiration")]
    pub projected_token_expiration_seconds: u32,
    #[serde(default)]
    pub gvisor_runtime_class_name: Option<String>,
    #[serde(default)]
    pub gvisor_runtime_class_handler: Option<String>,
    #[serde(default)]
    pub worker_mtls_secret_name: Option<String>,
    pub allowed_images: Vec<AifmAllowedImageV1>,
}

const fn default_max_browser_permit_ttl_seconds() -> u64 {
    86_400
}

/// AUD-GUARD-005 (Arbitrage A18): Server-side authoritative Mode 2 egress policy.
///
/// When configured in `AifmConfigV1`, caller-supplied `BrowserEgressProfileV1` values
/// on `/egress/browser-evaluate` and `/egress/c12-evaluate` can never relax these
/// server-owned invariants (C12 endpoint/CA pin/CIDRs, HTTP-80 ban, redirect hop cap,
/// or permit TTL ceiling).
/// OPUS-031 (G3): Off-pod web-egress mediator configuration for `worker-v2-web`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebEgressMediatorConfigV1 {
    /// Internal proxy URL injected as `HTTPS_PROXY`/`HTTP_PROXY` on `worker-v2-web` Pods
    /// (e.g. `http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128`).
    pub proxy_url: String,
    /// Projected ServiceAccount token audience presented by `worker-v2-web` to the mediator.
    #[serde(default = "default_web_egress_token_audience")]
    pub token_audience: String,
}

fn default_web_egress_token_audience() -> String {
    "ai-guard-web-egress".to_owned()
}

impl WebEgressMediatorConfigV1 {
    pub fn validate(&self) -> Result<()> {
        let rest = self
            .proxy_url
            .strip_prefix("http://")
            .or_else(|| self.proxy_url.strip_prefix("https://"))
            .ok_or_else(|| {
                anyhow::anyhow!("web_egress_mediator.proxy_url must use http:// or https://")
            })?;
        ensure!(
            !rest.contains('/')
                && !rest.contains('@')
                && !rest.contains('?')
                && !rest.contains('#'),
            "web_egress_mediator.proxy_url must be a clean http(s)://host:port origin"
        );
        let (host, port_str) = rest.rsplit_once(':').ok_or_else(|| {
            anyhow::anyhow!("web_egress_mediator.proxy_url must include host:port")
        })?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("web_egress_mediator.proxy_url has invalid port"))?;
        ensure!(
            !host.is_empty()
                && host.len() <= 253
                && port > 0
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
            "web_egress_mediator.proxy_url host/port is invalid"
        );
        ensure!(
            !self.token_audience.is_empty()
                && self.token_audience.len() <= 128
                && !self
                    .token_audience
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                && !ProjectedTokenSpec::is_forbidden_k8s_api_audience_str(&self.token_audience),
            "web_egress_mediator.token_audience is invalid or forbidden"
        );
        Ok(())
    }
}

/// Extract the Kubernetes namespace from an internal cluster-local DNS host
/// (`<service>.<namespace>.svc` or `<service>.<namespace>.svc.cluster.local`).
fn kubernetes_service_namespace(host: &str) -> Option<&str> {
    let trimmed = host.trim_end_matches('.');
    let prefix = trimmed
        .strip_suffix(".svc.cluster.local")
        .or_else(|| trimmed.strip_suffix(".svc"))?;
    let (svc, ns) = prefix.split_once('.')?;
    if ns.contains('.') || svc.is_empty() || ns.is_empty() || ns.len() > 63 {
        return None;
    }
    let valid_label = |label: &str| {
        !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    (valid_label(svc) && valid_label(ns)).then_some(ns)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmServerEgressPolicyV1 {
    /// Authoritative C12 control-plane relay endpoint (host, port, CA pin, private CIDRs).
    #[serde(default)]
    pub c12_control_endpoint: Option<crate::egress::PinnedC12EndpointV1>,
    /// Whether callers may enable cleartext HTTP port 80 (default: `false`).
    #[serde(default)]
    pub allow_http_port_80: bool,
    /// Optional hard upper bound on redirect hops allowed during browser egress evaluation.
    #[serde(default)]
    pub max_redirect_hops: Option<u8>,
    /// Maximum TTL (seconds) for browser egress permits issued via HTTP (default: 86400s / 24h).
    #[serde(default = "default_max_browser_permit_ttl_seconds")]
    pub max_browser_permit_ttl_seconds: u64,
    /// OPUS-031 (G3): Optional off-pod web-egress mediator enabling `worker-v2-web`.
    #[serde(default)]
    pub web_egress_mediator: Option<WebEgressMediatorConfigV1>,
}

impl Default for AifmServerEgressPolicyV1 {
    fn default() -> Self {
        Self {
            c12_control_endpoint: None,
            allow_http_port_80: false,
            max_redirect_hops: None,
            max_browser_permit_ttl_seconds: default_max_browser_permit_ttl_seconds(),
            web_egress_mediator: None,
        }
    }
}

impl AifmServerEgressPolicyV1 {
    pub fn validate(&self) -> Result<()> {
        let ep = self.c12_control_endpoint.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "AUD-GUARD-005 (A18): server egress_policy requires an authoritative c12_control_endpoint"
            )
        })?;
        ep.validate()
            .map_err(|err| anyhow::anyhow!("invalid server c12_control_endpoint: {err}"))?;
        ensure!(
            (1..=86_400).contains(&self.max_browser_permit_ttl_seconds),
            "max_browser_permit_ttl_seconds must be between 1 and 86400"
        );
        if let Some(max_hops) = self.max_redirect_hops {
            ensure!(max_hops <= 10, "max_redirect_hops must be <= 10");
        }
        if let Some(mediator) = &self.web_egress_mediator {
            mediator.validate()?;
        }
        Ok(())
    }
}

/// CDX-GUARD-002: Explicit runtime backend configuration for Mode 2 persistent
/// Unleash workspaces, wired directly from `--aifm-config` on `agentsandbox gateway`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PersistentWorkspaceBackendConfigV1 {
    Docker {
        #[serde(default = "default_docker_program")]
        program: PathBuf,
        internal_network: String,
        runtime: String,
        #[serde(default)]
        key_dir: Option<PathBuf>,
        #[serde(default)]
        guard_creds_volume: Option<String>,
    },
    Kubernetes {
        namespace: String,
        storage_class_name: String,
        /// CLD-077: CSI provisioners the operator vouches enforce per-volume capacity.
        /// Shared-export drivers (`nfs.csi.k8s.io`, etc.) are rejected here; dedicated workspace
        /// classes instead rely on cluster-admin label `ovtp.io/purpose=ai-guard-workspaces`.
        #[serde(default)]
        capacity_enforcing_provisioners: Vec<String>,
        service_account_name: String,
        runtime_class_name: String,
        #[serde(default)]
        mtls_secret_name: Option<String>,
        #[serde(default)]
        workspace_run_as_user: Option<u32>,
        #[serde(default)]
        workspace_run_as_group: Option<u32>,
    },
}

fn default_docker_program() -> PathBuf {
    PathBuf::from("docker")
}

impl PersistentWorkspaceBackendConfigV1 {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Docker {
                program,
                internal_network,
                runtime,
                ..
            } => {
                ensure!(
                    !program.as_os_str().is_empty(),
                    "persistent_workspaces docker program must be non-empty"
                );
                ensure!(
                    !internal_network.trim().is_empty() && internal_network.len() <= 128,
                    "persistent_workspaces internal_network must be 1..=128 chars"
                );
                ensure!(
                    crate::aifm::persistent_workspaces::is_sandboxed_docker_runtime(runtime),
                    "persistent_workspaces docker runtime must be runsc or kata*"
                );
            }
            Self::Kubernetes {
                namespace,
                storage_class_name,
                capacity_enforcing_provisioners,
                service_account_name,
                runtime_class_name,
                workspace_run_as_user,
                workspace_run_as_group,
                ..
            } => {
                let unbounded = crate::aifm::persistent_workspaces::UNBOUNDED_VOLUME_PROVISIONERS;
                ensure!(
                    capacity_enforcing_provisioners
                        .iter()
                        .all(|p| !p.trim().is_empty() && !unbounded.contains(&p.as_str())),
                    "persistent_workspaces kubernetes capacity_enforcing_provisioners must not list shared-export provisioners such as nfs.csi.k8s.io"
                );
                ensure!(
                    valid_dns_subdomain(namespace)
                        && !storage_class_name.trim().is_empty()
                        && valid_dns_subdomain(service_account_name),
                    "persistent_workspaces kubernetes namespace/storage_class/service_account invalid"
                );
                ensure!(
                    runtime_class_name.eq_ignore_ascii_case("gvisor")
                        || runtime_class_name.to_ascii_lowercase().starts_with("kata"),
                    "persistent_workspaces kubernetes runtime_class_name must be gvisor or kata*"
                );
                ensure!(
                    *workspace_run_as_user != Some(0) && *workspace_run_as_group != Some(0),
                    "persistent_workspaces kubernetes workspace_run_as_user and workspace_run_as_group must be non-root (> 0)"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmConfigV1 {
    pub schema_version: String,
    pub tenant_id: Uuid,
    /// Optional allowlist of additional canonical non-nil tenant UUIDs served by this
    /// installation (`0..=64`, no duplicates, no nil UUID; primary `tenant_id` may appear once).
    #[serde(default)]
    pub allowed_tenant_ids: Vec<Uuid>,
    /// Optional explicit mapping from human/GuardPort tenant slugs (e.g. `"entreprise-a"`,
    /// `"ai-guard-ovtp"`) to served canonical AIFM tenant UUIDs (`0..=64`). Every target UUID
    /// MUST belong to `tenant_id` or `allowed_tenant_ids` (fail-closed; never expands scope).
    #[serde(default)]
    pub human_tenant_aliases: std::collections::BTreeMap<String, Uuid>,
    pub installation_id: Uuid,
    pub state_dir: PathBuf,
    /// CLD-094: bytes of checkpoint archives `state_dir` may hold, captures in flight included
    /// (default 256 MiB, at least 64 MiB). Keep it below the size of the state volume.
    #[serde(default)]
    pub checkpoint_budget_bytes: Option<u64>,
    pub max_active_missions: u32,
    #[serde(default = "default_freshness_window")]
    pub policy_freshness_window_seconds: u64,
    #[serde(default)]
    pub watched_policy_file: Option<PathBuf>,
    pub credentials: Vec<AifmMachineCredentialConfig>,
    pub kubernetes: AifmKubernetesConfigV1,
    /// Optional Lot 3 Cloud Warm-Pool configuration (disabled by default; opt-in only).
    #[serde(default)]
    pub warm_pool: Option<WarmPoolConfigV1>,
    /// Mandatory server-side authoritative egress policy for Mode 2 (AUD-GUARD-005).
    pub egress_policy: AifmServerEgressPolicyV1,
    /// Optional dedicated isolated browser origin (e.g. `https://ws.ai-guard.example`)
    /// strictly separating `/ui-proxy/workspaces/*` from the admin/OIDC origin (PISTE-GUARD-04).
    #[serde(default)]
    pub ui_proxy_origin: Option<String>,
    /// Optional CDX-GUARD-002 persistent workspace runtime backend attached by `agentsandbox gateway`.
    #[serde(default)]
    pub persistent_workspaces: Option<PersistentWorkspaceBackendConfigV1>,
    /// When `true`, Mode 2 ephemeral runs and persistent workspaces MUST bind an explicit
    /// business `data_workspace_id` (`ovpt.workspaces.v1`). Default `false` for backward compatibility.
    #[serde(default)]
    pub require_data_workspace: bool,
    /// Optional default active ephemeral-mission cap per `(tenant_id, data_workspace_id)`,
    /// strictly bounded by global `max_active_missions`.
    #[serde(default)]
    pub max_active_missions_per_data_workspace: Option<u32>,
    /// Optional default non-killed persistent workspace cap per `(tenant_id, data_workspace_id)`.
    #[serde(default)]
    pub max_persistent_workspaces_per_data_workspace: Option<u32>,
    /// CLD-077: Optional aggregate `storage_gib` cap across non-killed persistent workspaces
    /// in this installation (default `100` GiB, range `1..=10000`).
    #[serde(default)]
    pub max_total_workspace_storage_gib: Option<u32>,
    /// Optional per-`data_workspace_id` quota overrides (each bounded by global tenant caps).
    #[serde(default)]
    pub data_workspace_quotas: std::collections::BTreeMap<Uuid, DataWorkspaceQuotaV1>,
}

impl AifmConfigV1 {
    pub fn load_private_file(path: &Path) -> Result<Self> {
        let abs = control_fs::absolute_path(path).context("AIFM config path is invalid")?;
        let bytes = control_fs::read_trusted_projected_file(&abs, 256 * 1024)
            .context("AIFM config file must be a trusted non-symlink projected file")?;
        let value = crate::json::decode_unique(&bytes, 32)
            .context("AIFM config JSON is invalid or has duplicate keys")?;
        let config: Self =
            serde_json::from_value(value).context("AIFM config schema validation failed")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == AIFM_CONFIG_SCHEMA_V1,
            "unsupported AIFM config schema_version"
        );
        ensure!(
            !self.tenant_id.is_nil() && !self.installation_id.is_nil(),
            "AIFM config requires non-nil tenant_id and installation_id"
        );
        validate_allowed_tenant_ids(self.tenant_id, &self.allowed_tenant_ids)?;
        validate_human_tenant_aliases(
            self.tenant_id,
            &self.allowed_tenant_ids,
            &self.human_tenant_aliases,
        )?;
        ensure!(
            (1..=1000).contains(&self.max_active_missions),
            "max_active_missions must be between 1 and 1000"
        );
        if let Some(limit) = self.max_active_missions_per_data_workspace {
            ensure!(
                (1..=self.max_active_missions).contains(&limit),
                "max_active_missions_per_data_workspace must be between 1 and max_active_missions"
            );
        }
        if let Some(limit) = self.max_persistent_workspaces_per_data_workspace {
            ensure!(
                (1..=1000).contains(&limit),
                "max_persistent_workspaces_per_data_workspace must be between 1 and 1000"
            );
        }
        if let Some(limit) = self.max_total_workspace_storage_gib {
            ensure!(
                (1..=10_000).contains(&limit),
                "max_total_workspace_storage_gib must be between 1 and 10000"
            );
        }
        ensure!(
            self.data_workspace_quotas.len() <= 256,
            "data_workspace_quotas supports at most 256 explicit entries"
        );
        for (ws_id, quota) in &self.data_workspace_quotas {
            ensure!(!ws_id.is_nil(), "data_workspace_quotas key cannot be nil");
            if let Some(limit) = quota.max_active_missions {
                ensure!(
                    (1..=self.max_active_missions).contains(&limit),
                    "per-workspace max_active_missions must be between 1 and global max_active_missions"
                );
            }
            if let Some(limit) = quota.max_persistent_workspaces {
                ensure!(
                    (1..=1000).contains(&limit),
                    "per-workspace max_persistent_workspaces must be between 1 and 1000"
                );
            }
        }
        ensure!(
            (1..=300).contains(&self.policy_freshness_window_seconds),
            "policy_freshness_window_seconds must be between 1 and 300"
        );
        ensure!(
            (600..=3600).contains(&self.kubernetes.projected_token_expiration_seconds),
            "projected_token_expiration_seconds must be between 600 and 3600"
        );
        ensure!(
            !self.kubernetes.worker_service_account.is_empty()
                && self.kubernetes.worker_service_account.len() <= 63,
            "invalid worker_service_account"
        );
        ensure!(
            !self.kubernetes.workload_issuer.is_empty()
                && self.kubernetes.workload_issuer.len() <= 512,
            "invalid workload_issuer"
        );
        ensure!(
            !self.kubernetes.projected_token_audience.is_empty()
                && self.kubernetes.projected_token_audience.len() <= 128,
            "invalid projected_token_audience"
        );
        if let Some(secret_name) = &self.kubernetes.worker_mtls_secret_name {
            ensure!(
                valid_dns_subdomain(secret_name),
                "invalid worker_mtls_secret_name (must be an RFC 1123 DNS subdomain)"
            );
        }
        let worker_secrets: Vec<&str> = self
            .kubernetes
            .worker_mtls_secret_name
            .as_deref()
            .into_iter()
            .collect();
        crate::secret_reload::ensure_zero_secret_worker_bindings(
            &self.kubernetes.worker_service_account,
            &worker_secrets,
        )
        .map_err(|msg| anyhow::anyhow!(msg))?;
        ensure!(
            !self.kubernetes.allowed_images.is_empty()
                && self.kubernetes.allowed_images.len() <= 64,
            "allowed_images must contain 1..=64 entries"
        );
        for image in &self.kubernetes.allowed_images {
            ensure!(
                valid_sha256_prefixed(&image.image_digest)
                    && valid_immutable_image(&image.image_ref)
                    && image
                        .image_ref
                        .ends_with(&format!("@{}", image.image_digest)),
                "allowed image entry must pin an immutable @sha256 digest matching image_digest"
            );
        }
        ensure!(
            !self.credentials.is_empty(),
            "AIFM config requires at least one machine credential"
        );
        for cred in &self.credentials {
            let tenant_allowed = cred.tenant_id == self.tenant_id
                || self.allowed_tenant_ids.contains(&cred.tenant_id);
            ensure!(
                tenant_allowed && cred.installation_id == self.installation_id,
                "AIFM credential '{}' scope does not match served tenant_id/installation_id",
                cred.credential_id
            );
        }
        self.kubernetes
            .authority
            .validate()
            .context("invalid Kubernetes authority in AIFM config")?;
        if let Some(wp) = &self.warm_pool {
            wp.validate()
                .map_err(|err| anyhow::anyhow!("invalid warm_pool config: {err}"))?;
        }
        self.egress_policy.validate()?;
        if let Some(pw) = &self.persistent_workspaces {
            pw.validate()?;
            if let PersistentWorkspaceBackendConfigV1::Kubernetes {
                namespace,
                service_account_name,
                mtls_secret_name,
                ..
            } = pw
            {
                ensure!(
                    namespace == self.kubernetes.authority.namespace(),
                    "persistent_workspaces.namespace must match kubernetes.authority.namespace"
                );
                let pw_secrets: Vec<&str> = mtls_secret_name.as_deref().into_iter().collect();
                crate::secret_reload::ensure_zero_secret_worker_bindings(
                    service_account_name,
                    &pw_secrets,
                )
                .map_err(|msg| anyhow::anyhow!(msg))?;
            }
            // OPUS-033: a workspace UI is never served on the admin/OIDC origin.
            ensure!(
                self.ui_proxy_origin.is_some(),
                "persistent_workspaces requires a dedicated ui_proxy_origin"
            );
        }
        if let Some(origin) = &self.ui_proxy_origin {
            validate_ui_proxy_origin(origin)?;
        }
        Ok(())
    }
}

fn validate_allowed_tenant_ids(
    primary_tenant_id: Uuid,
    allowed_tenant_ids: &[Uuid],
) -> Result<Vec<Uuid>> {
    ensure!(
        allowed_tenant_ids.len() <= MAX_ALLOWED_TENANT_IDS,
        "allowed_tenant_ids supports at most {MAX_ALLOWED_TENANT_IDS} entries"
    );
    let mut seen = std::collections::HashSet::with_capacity(allowed_tenant_ids.len());
    let mut extra = Vec::with_capacity(allowed_tenant_ids.len());
    for &tenant_id in allowed_tenant_ids {
        ensure!(
            !tenant_id.is_nil(),
            "allowed_tenant_ids cannot contain a nil UUID"
        );
        ensure!(
            seen.insert(tenant_id),
            "allowed_tenant_ids cannot contain duplicate tenant UUIDs"
        );
        if tenant_id != primary_tenant_id {
            extra.push(tenant_id);
        }
    }
    Ok(extra)
}

fn validate_human_tenant_aliases(
    primary_tenant_id: Uuid,
    allowed_tenant_ids: &[Uuid],
    aliases: &std::collections::BTreeMap<String, Uuid>,
) -> Result<()> {
    ensure!(
        aliases.len() <= MAX_ALLOWED_TENANT_IDS,
        "human_tenant_aliases supports at most {MAX_ALLOWED_TENANT_IDS} entries"
    );
    for (slug, &target_uuid) in aliases {
        crate::tenancy::validate_tenant_id(slug)
            .with_context(|| format!("invalid human_tenant_aliases key '{slug}'"))?;
        ensure!(
            !target_uuid.is_nil()
                && (target_uuid == primary_tenant_id || allowed_tenant_ids.contains(&target_uuid)),
            "human_tenant_aliases target for '{slug}' is not in served tenant_id / allowed_tenant_ids"
        );
    }
    Ok(())
}

pub(crate) fn validate_ui_proxy_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if let Some(suffix) =
        trimmed.strip_prefix(crate::aifm::persistent_workspaces::UI_PROXY_WORKSPACE_ORIGIN_TEMPLATE)
    {
        validate_ui_proxy_origin(&format!("https://w-{}.{suffix}", Uuid::nil().simple()))?;
        return Ok(trimmed.to_owned());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| anyhow::anyhow!("invalid ui_proxy_origin: must be a valid http(s) origin"))?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "invalid ui_proxy_origin: scheme must be http or https"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "invalid ui_proxy_origin: userinfo is forbidden"
    );
    ensure!(
        parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none(),
        "invalid ui_proxy_origin: must not contain a path, query, or fragment"
    );
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("invalid ui_proxy_origin: missing host"))?;
    if parsed.scheme() == "http" {
        let is_loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        ensure!(
            is_loopback,
            "invalid ui_proxy_origin: non-loopback origin must use https"
        );
    }
    let normalized = parsed.origin().ascii_serialization();
    ensure!(
        trimmed.trim_end_matches('/') == normalized,
        "invalid ui_proxy_origin: must be canonical scheme://host[:port]"
    );
    Ok(normalized)
}

struct CachedK8sObservation {
    cached_at_unix: i64,
    job: Option<ObservedJob>,
    pods_for_job_uid: Option<(String, Vec<ObservedJobPod>)>,
}

/// Summary of live AIFM missions stopped and deleted by a kill-switch revocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KillSwitchMissionReport {
    pub revoked_mission_ids: Vec<Uuid>,
    pub affected_operation_ids: Vec<Uuid>,
    pub deleted_job_names: Vec<String>,
    pub pod_uids: Vec<String>,
    pub cleanup_confirmed: bool,
}

/// Closed request body for `POST /api/v1/installations/{id}/warm-pool/pods/{pod_uid}/terminate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolTerminateRequestV1 {
    pub reason: TerminationReasonV1,
    #[serde(default)]
    pub confirm_destroyed: bool,
}

/// Closed request body for `POST /api/v1/installations/{id}/egress/browser-permits` (AUD-GUARD-003).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueBrowserEgressPermitRequestV1 {
    #[serde(default)]
    pub permit_id: Option<String>,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    #[serde(default = "crate::egress::browser_profile::default_web_research_mission_kind")]
    pub mission_kind: crate::egress::EgressMissionKindV1,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub not_before_ms: Option<i64>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub resolution_digest: Option<String>,
}

/// Response body for `GET /api/v1/installations/{id}/egress/browser-permits` (AUD-GUARD-003 / CDX-GUARD-024).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserEgressPermitListResponseV1 {
    pub items: Vec<DurableConnectPermitV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Response body for `DELETE /api/v1/installations/{id}/egress/browser-permits/{permit_id}` (AUD-GUARD-003).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserEgressPermitRevokeResponseV1 {
    pub permit_id: String,
    pub revoked: bool,
    pub already_revoked: bool,
}

/// Closed request body for `POST /api/v1/installations/{id}/egress/browser-evaluate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserEgressEvaluateRequestV1 {
    pub profile: BrowserEgressProfileV1,
    pub target_url: String,
    pub resolved_ips: Vec<std::net::IpAddr>,
    #[serde(default)]
    pub permits: Vec<DurableConnectPermitV1>,
    #[serde(default)]
    pub redirect_from_url: Option<String>,
    #[serde(default)]
    pub redirect_hop_index: Option<u8>,
    #[serde(default)]
    pub max_redirect_hops: Option<u8>,
    #[serde(default)]
    pub pod_uid: Option<String>,
    #[serde(default)]
    pub operation_id: Option<Uuid>,
}

/// Closed request body for `POST /api/v1/installations/{id}/egress/c12-evaluate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C12EgressEvaluateRequestV1 {
    pub profile: BrowserEgressProfileV1,
    pub request: C12RelayRequestV1,
    pub request_path: String,
    pub resolved_ips: Vec<std::net::IpAddr>,
    #[serde(default)]
    pub worker_env_keys: Vec<String>,
    #[serde(default)]
    pub pod_uid: Option<String>,
    #[serde(default)]
    pub operation_id: Option<Uuid>,
}

fn map_warm_pool_error(err: WarmPoolError) -> AifmServiceError {
    let code = match err {
        WarmPoolError::InvalidConfig(_)
        | WarmPoolError::InvalidBinding(_)
        | WarmPoolError::InvalidTimestamp => AifmErrorCodeV1::InvalidRequest,
        WarmPoolError::WarmPoolDisabled
        | WarmPoolError::PodNotFound { .. }
        | WarmPoolError::NoVirginPodAvailable => AifmErrorCodeV1::NotFound,
        WarmPoolError::TenantQuotaExceeded(_) => AifmErrorCodeV1::QuotaExceeded,
        WarmPoolError::RuntimeClassNotQualified(_)
        | WarmPoolError::VirginityViolation(_)
        | WarmPoolError::CrossTenantReuseRefused { .. } => AifmErrorCodeV1::Forbidden,
        WarmPoolError::PoolCapacityReached
        | WarmPoolError::PodAlreadyBound { .. }
        | WarmPoolError::PodAlreadyTerminated { .. }
        | WarmPoolError::AttemptAlreadyBound
        | WarmPoolError::SpecializationFailed { .. } => AifmErrorCodeV1::Conflict,
        WarmPoolError::DurableStoreFailure(_) | WarmPoolError::LockPoisoned => {
            AifmErrorCodeV1::ServiceUnavailable
        }
    };
    AifmServiceError::new(code)
}

#[derive(Clone, Debug)]
pub struct AifmServiceError {
    pub code: AifmErrorCodeV1,
    pub correlation_id: Uuid,
}

impl AifmServiceError {
    pub fn new(code: AifmErrorCodeV1) -> Self {
        Self {
            code,
            correlation_id: Uuid::new_v4(),
        }
    }

    pub fn status_code(&self) -> StatusCode {
        self.code.status_code()
    }

    pub fn envelope(&self) -> AifmErrorEnvelopeV1 {
        AifmErrorEnvelopeV1::new(self.code, self.correlation_id)
    }
}

impl From<AifmStoreError> for AifmServiceError {
    fn from(value: AifmStoreError) -> Self {
        Self::new(value.error_code())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataWorkspacePolicyConfigV1 {
    pub require_data_workspace: bool,
    pub max_active_missions_per_data_workspace: Option<u32>,
    pub max_persistent_workspaces_per_data_workspace: Option<u32>,
    pub data_workspace_quotas: std::collections::BTreeMap<Uuid, DataWorkspaceQuotaV1>,
}

pub struct AifmServiceRuntimeOptions {
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub max_active_missions: u32,
    pub policy_freshness_window_seconds: u64,
    pub watched_policy_file: Option<PathBuf>,
    pub worker_service_account: String,
    pub workload_issuer: String,
    pub projected_token_audience: String,
    pub projected_token_expiration_seconds: u32,
    pub gvisor_runtime_class_name: Option<String>,
    pub gvisor_runtime_class_handler: Option<String>,
    pub worker_mtls_secret_name: Option<String>,
    pub allowed_images: Vec<AifmAllowedImageV1>,
}

pub struct AifmService {
    tenant_id: Uuid,
    allowed_tenant_ids: Vec<Uuid>,
    human_tenant_aliases: std::sync::OnceLock<std::collections::BTreeMap<String, Uuid>>,
    installation_id: Uuid,
    authenticator: AifmAuthenticator,
    store: AifmStore,
    policy_handle: Arc<LivePolicyHandle>,
    backend: Arc<dyn MissionRuntimeBackend>,
    clock: Arc<dyn AifmClock>,
    redactor: Redactor,
    max_active_missions: u32,
    watched_policy_file: Option<PathBuf>,
    worker_service_account: String,
    workload_issuer: String,
    projected_token_audience: String,
    projected_token_expiration_seconds: u32,
    gvisor_runtime_class_name: Option<String>,
    gvisor_runtime_class_handler: Option<String>,
    worker_mtls_secret_name: Option<String>,
    allowed_images: HashMap<String, String>,
    activation_lock: Mutex<()>,
    auth_audit_rate: Mutex<(i64, u32)>,
    credential_inflight: HashMap<String, Arc<Semaphore>>,
    mediated_connect_pod_inflight: Mutex<HashMap<String, usize>>,
    mediated_connect_tenant_inflight: Mutex<HashMap<Uuid, usize>>,
    k8s_read_cache: Mutex<HashMap<String, CachedK8sObservation>>,
    warm_pool: std::sync::OnceLock<Arc<WarmPoolManager>>,
    egress_policy: std::sync::OnceLock<AifmServerEgressPolicyV1>,
    ui_proxy_origin: std::sync::OnceLock<String>,
    data_workspace_policy: std::sync::OnceLock<DataWorkspacePolicyConfigV1>,
    state_dir: PathBuf,
    checkpoint_budget: std::sync::OnceLock<u64>,
    checkpoint_reserved: Mutex<u64>,
    max_total_workspace_storage_gib: std::sync::OnceLock<u32>,
    persistent_workspace_backend: std::sync::OnceLock<Arc<dyn PersistentWorkspaceBackend>>,
    workspace_transitions: Mutex<HashMap<Uuid, bool>>,
    workspace_ui_revocations: tokio::sync::broadcast::Sender<(Uuid, u64)>,
}

// Reserve the workspace ID before reading state. Never hold the mutex during runtime I/O.
// The value records that a kill, which never reserves, asked meanwhile to remove the volume.
struct WorkspaceTransition<'a> {
    active: &'a Mutex<HashMap<Uuid, bool>>,
    id: Uuid,
}

impl<'a> WorkspaceTransition<'a> {
    fn reserve(active: &'a Mutex<HashMap<Uuid, bool>>, id: Uuid) -> Result<Self, AifmServiceError> {
        let mut active_ids = active
            .lock()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        if active_ids.contains_key(&id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        active_ids.insert(id, false);
        Ok(Self { active, id })
    }

    fn request_volume_removal(active: &Mutex<HashMap<Uuid, bool>>, id: Uuid) {
        if let Ok(mut active_ids) = active.lock()
            && let Some(remove_volume) = active_ids.get_mut(&id)
        {
            *remove_volume = true;
        }
    }

    fn volume_removal_requested(&self) -> bool {
        self.active
            .lock()
            .is_ok_and(|active_ids| active_ids.get(&self.id) == Some(&true))
    }
}

impl Drop for WorkspaceTransition<'_> {
    fn drop(&mut self) {
        if let Ok(mut active_ids) = self.active.lock() {
            active_ids.remove(&self.id);
        }
    }
}

#[test]
fn workspace_transitions_conflict_only_until_the_previous_action_finishes() {
    let active = Mutex::new(HashMap::new());
    let id = Uuid::new_v4();
    let reserve = |workspace| WorkspaceTransition::reserve(&active, workspace);
    let first = reserve(id).unwrap();
    std::thread::scope(|scope| {
        let other = scope.spawn(|| reserve(id).err().map(|err| err.code));
        assert_eq!(other.join().unwrap(), Some(AifmErrorCodeV1::Conflict));
        assert!(reserve(Uuid::new_v4()).is_ok());
    });
    drop(first);
    let pause = reserve(id).unwrap();
    assert_eq!(reserve(id).err().unwrap().status_code().as_u16(), 409);
    drop(pause);
    assert!(reserve(id).is_ok());
}

impl fmt::Debug for AifmService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmService")
            .field("tenant_id", &self.tenant_id)
            .field("allowed_tenant_ids", &self.allowed_tenant_ids)
            .field("installation_id", &self.installation_id)
            .field("max_active_missions", &self.max_active_missions)
            .finish_non_exhaustive()
    }
}

impl AifmService {
    pub fn open_from_config(
        config_path: &Path,
        initial_policy: Policy,
        initial_policy_bytes: &[u8],
        default_policy_file: Option<PathBuf>,
        base_redactor: &Redactor,
    ) -> Result<(Arc<Self>, Arc<LivePolicyHandle>, Redactor)> {
        let config = AifmConfigV1::load_private_file(config_path)?;
        let (credentials, k8s_secrets) = load_kubernetes_credentials(&config.kubernetes)?;
        let effective_redactor = if k8s_secrets.is_empty() {
            base_redactor.clone()
        } else {
            base_redactor.with_secrets(k8s_secrets)
        };
        let backend = Arc::new(
            KubernetesJobBackend::connect(
                config.kubernetes.cluster_id.clone(),
                config.kubernetes.authority.clone(),
                credentials,
            )
            .context("connect KubernetesJobBackend from AIFM config")?,
        );
        let k8s_transport = backend.transport();
        let watched_policy_file = config.watched_policy_file.clone().or(default_policy_file);
        let options = AifmServiceRuntimeOptions {
            tenant_id: config.tenant_id,
            installation_id: config.installation_id,
            max_active_missions: config.max_active_missions,
            policy_freshness_window_seconds: config.policy_freshness_window_seconds,
            watched_policy_file,
            worker_service_account: config.kubernetes.worker_service_account.clone(),
            workload_issuer: config.kubernetes.workload_issuer.clone(),
            projected_token_audience: config.kubernetes.projected_token_audience.clone(),
            projected_token_expiration_seconds: config
                .kubernetes
                .projected_token_expiration_seconds,
            gvisor_runtime_class_name: config.kubernetes.gvisor_runtime_class_name.clone(),
            gvisor_runtime_class_handler: config.kubernetes.gvisor_runtime_class_handler.clone(),
            worker_mtls_secret_name: config.kubernetes.worker_mtls_secret_name.clone(),
            allowed_images: config.kubernetes.allowed_images.clone(),
        };
        let (service, policy_handle, redactor) = Self::new_with_allowed_tenants(
            &config.state_dir,
            options,
            &config.allowed_tenant_ids,
            &config.credentials,
            initial_policy,
            initial_policy_bytes,
            backend,
            Arc::new(SystemClock),
            &effective_redactor,
        )?;
        if !config.human_tenant_aliases.is_empty() {
            service.attach_human_tenant_aliases(config.human_tenant_aliases)?;
        }
        service.attach_data_workspace_policy(DataWorkspacePolicyConfigV1 {
            require_data_workspace: config.require_data_workspace,
            max_active_missions_per_data_workspace: config.max_active_missions_per_data_workspace,
            max_persistent_workspaces_per_data_workspace: config
                .max_persistent_workspaces_per_data_workspace,
            data_workspace_quotas: config.data_workspace_quotas.clone(),
        })?;
        if let Some(bytes) = config.checkpoint_budget_bytes {
            service.attach_checkpoint_budget(bytes)?;
        }
        if let Some(wp_cfg) = config.warm_pool {
            let wp_db = config.state_dir.join("aifm_warm_pool.sqlite");
            let mgr = WarmPoolManager::open_durable(&wp_db, wp_cfg)
                .map_err(|err| anyhow::anyhow!("open AIFM durable warm-pool registry: {err}"))?;
            service.attach_warm_pool(Arc::new(mgr))?;
        }
        let peer_gateway_namespace = config.kubernetes.authority.namespace().to_owned();
        let peer_aifm_namespace = config
            .egress_policy
            .c12_control_endpoint
            .as_ref()
            .and_then(|ep| kubernetes_service_namespace(&ep.host))
            .unwrap_or("ovpt-aifm")
            .to_owned();
        service.attach_egress_policy(config.egress_policy)?;
        if let Some(pw_cfg) = config.persistent_workspaces {
            let pw_backend: Arc<dyn PersistentWorkspaceBackend> = match pw_cfg {
                PersistentWorkspaceBackendConfigV1::Docker {
                    program,
                    internal_network,
                    runtime,
                    key_dir,
                    guard_creds_volume,
                } => {
                    let keys = key_dir.unwrap_or_else(|| config.state_dir.join("workspace-keys"));
                    std::fs::create_dir_all(&keys)
                        .context("create persistent workspace key_dir")?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700));
                    }
                    Arc::new(
                        crate::aifm::persistent_workspaces::DockerPersistentWorkspaceBackend::new(
                            program,
                            internal_network,
                            runtime,
                            keys,
                            guard_creds_volume,
                        )
                        .with_ui_proxy_origin(config.ui_proxy_origin.clone()),
                    )
                }
                PersistentWorkspaceBackendConfigV1::Kubernetes {
                    namespace,
                    storage_class_name,
                    capacity_enforcing_provisioners,
                    service_account_name,
                    runtime_class_name,
                    mtls_secret_name,
                    workspace_run_as_user,
                    workspace_run_as_group,
                } => Arc::new(
                    crate::aifm::persistent_workspaces::KubernetesPersistentWorkspaceBackend::from_transport(
                        Arc::clone(&k8s_transport),
                        namespace,
                        storage_class_name,
                        service_account_name,
                        runtime_class_name,
                        mtls_secret_name,
                    )
                    .with_ui_proxy_origin(config.ui_proxy_origin.clone())
                    .with_capacity_enforcing_provisioners(capacity_enforcing_provisioners)
                    .with_peer_namespaces(peer_gateway_namespace, peer_aifm_namespace)
                    .with_workspace_uid_gid(workspace_run_as_user, workspace_run_as_group),
                ),
            };
            service.attach_persistent_workspace_backend(pw_backend)?;
        }
        if let Some(origin) = config.ui_proxy_origin {
            service.attach_ui_proxy_origin(origin)?;
        }
        if let Some(max_gib) = config.max_total_workspace_storage_gib {
            service.attach_max_total_workspace_storage_gib(max_gib)?;
        }
        Ok((service, policy_handle, redactor))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state_dir: &Path,
        options: AifmServiceRuntimeOptions,
        credentials: &[AifmMachineCredentialConfig],
        initial_policy: Policy,
        initial_policy_bytes: &[u8],
        backend: Arc<dyn MissionRuntimeBackend>,
        clock: Arc<dyn AifmClock>,
        base_redactor: &Redactor,
    ) -> Result<(Arc<Self>, Arc<LivePolicyHandle>, Redactor)> {
        Self::new_with_allowed_tenants(
            state_dir,
            options,
            &[],
            credentials,
            initial_policy,
            initial_policy_bytes,
            backend,
            clock,
            base_redactor,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_allowed_tenants(
        state_dir: &Path,
        options: AifmServiceRuntimeOptions,
        allowed_tenant_ids: &[Uuid],
        credentials: &[AifmMachineCredentialConfig],
        initial_policy: Policy,
        initial_policy_bytes: &[u8],
        backend: Arc<dyn MissionRuntimeBackend>,
        clock: Arc<dyn AifmClock>,
        base_redactor: &Redactor,
    ) -> Result<(Arc<Self>, Arc<LivePolicyHandle>, Redactor)> {
        ensure!(
            !options.tenant_id.is_nil() && !options.installation_id.is_nil(),
            "AIFM service requires non-nil tenant_id and installation_id"
        );
        let extra_allowed_tenants =
            validate_allowed_tenant_ids(options.tenant_id, allowed_tenant_ids)?;
        ensure!(
            (1..=1000).contains(&options.max_active_missions),
            "max_active_missions out of range"
        );
        ensure!(
            !options.allowed_images.is_empty(),
            "at least one allowed immutable image is required"
        );
        if let Some(secret_name) = &options.worker_mtls_secret_name {
            ensure!(
                valid_dns_subdomain(secret_name),
                "invalid worker_mtls_secret_name (must be an RFC 1123 DNS subdomain)"
            );
        }
        let mut allowed_images = HashMap::with_capacity(options.allowed_images.len());
        for entry in options.allowed_images {
            ensure!(
                valid_sha256_prefixed(&entry.image_digest)
                    && valid_immutable_image(&entry.image_ref)
                    && entry
                        .image_ref
                        .ends_with(&format!("@{}", entry.image_digest)),
                "allowed image digest/ref mismatch"
            );
            allowed_images.insert(entry.image_digest, entry.image_ref);
        }

        let mut all_tenants = Vec::with_capacity(1 + extra_allowed_tenants.len());
        all_tenants.push(options.tenant_id);
        all_tenants.extend_from_slice(&extra_allowed_tenants);
        let authenticator = AifmAuthenticator::from_configs_for_tenants(
            credentials,
            &all_tenants,
            options.installation_id,
        )?;
        let redactor = authenticator.extend_redactor(base_redactor);
        let credential_inflight = authenticator
            .credential_roles()
            .map(|(id, role)| {
                let limit = if role == AifmMachineRole::EgressMediator {
                    MAX_INFLIGHT_EGRESS_MEDIATOR
                } else {
                    MAX_INFLIGHT_PER_CREDENTIAL
                };
                (id.to_owned(), Arc::new(Semaphore::new(limit)))
            })
            .collect();

        let parsed_initial: Policy = serde_json::from_slice(initial_policy_bytes)
            .context("initial policy bytes must deserialize into Policy")?;
        ensure!(
            parsed_initial == initial_policy,
            "initial policy struct differs from initial policy bytes"
        );
        let initial_sha = canonical_policy_sha256(initial_policy_bytes);
        let initial_json = std::str::from_utf8(initial_policy_bytes)
            .context("initial policy bytes must be valid UTF-8")?;
        let initial_source = if options.watched_policy_file.is_some() {
            "file"
        } else {
            "bootstrap"
        };
        let now = clock.now_unix();

        let store = AifmStore::open(
            state_dir,
            options.installation_id,
            options.tenant_id,
            initial_json,
            &initial_sha,
            initial_source,
            now,
            redactor.clone(),
        )?;

        // 11-007 & 11-017: Strictly verify durable active policy integrity,
        // SHA-256 binding, source consistency, and AIFM privilege ceiling on startup.
        let active_meta = store
            .active_policy_meta()
            .context("load durable active policy on AIFM startup")?;
        let recomputed_sha = canonical_policy_sha256(active_meta.content_json.as_bytes());
        ensure!(
            recomputed_sha == active_meta.content_sha256,
            "durable active_policy_json SHA-256 mismatch (computed={recomputed_sha}, stored={})",
            active_meta.content_sha256
        );
        match active_meta.source.as_str() {
            "api" | "control_plane" => {
                let (rev_sha, rev_json) = store
                    .get_policy_revision_content(options.installation_id, active_meta.revision)
                    .context("verify durable API policy revision on startup")?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "durable active API policy revision {} missing from policy_revisions",
                            active_meta.revision
                        )
                    })?;
                ensure!(
                    rev_sha == active_meta.content_sha256 && rev_json == active_meta.content_json,
                    "durable active API policy revision {} diverges from policy_revisions",
                    active_meta.revision
                );
                if initial_sha != active_meta.content_sha256 {
                    crate::observability::gateway_warn_with(
                        "aifm.policy.seed_superseded",
                        Some(&options.tenant_id.to_string()),
                        None,
                    );
                }
            }
            "file" => {
                ensure!(
                    initial_sha == active_meta.content_sha256,
                    "AIFM-023 startup refused: --policy file hash ({initial_sha}) differs from durable file-sourced active policy ({}); restore the matching --policy file or activate a new revision via the AIFM API",
                    active_meta.content_sha256
                );
                if let Some(watched_path) = &options.watched_policy_file {
                    let disk_bytes = read_bounded_policy_file(watched_path)
                        .context("read watched --policy file on Mode 2 startup")?;
                    let disk_sha = canonical_policy_sha256(&disk_bytes);
                    ensure!(
                        disk_sha == active_meta.content_sha256,
                        "AIFM-023 startup refused: --policy file on disk ({disk_sha}) differs from durable file-sourced active policy ({}); restore the matching --policy file or activate a new revision via the AIFM API",
                        active_meta.content_sha256
                    );
                }
            }
            "bootstrap" => {
                ensure!(
                    initial_sha == active_meta.content_sha256,
                    "AIFM-023 startup refused: bootstrap policy hash ({initial_sha}) differs from durable active policy ({})",
                    active_meta.content_sha256
                );
            }
            other => {
                anyhow::bail!("unsupported durable active_policy_source '{other}'");
            }
        }
        let active_policy = Policy::parse_strict_aifm(active_meta.content_json.as_bytes())
            .map_err(|reason| {
                anyhow::anyhow!(
                    "durable active policy violates strict AIFM parser/privilege ceiling: {reason}"
                )
            })?;

        let snapshot = ActivePolicySnapshot {
            policy: active_policy,
            revision: active_meta.revision.to_string(),
            generation: active_meta.generation,
            content_sha256: active_meta.content_sha256,
            activated_at: active_meta.activated_at,
            observed_at: now,
            instance_id: Uuid::new_v4(),
            installation_id: Some(options.installation_id),
        };
        let policy_handle =
            LivePolicyHandle::new_managed(snapshot, options.policy_freshness_window_seconds);

        // OPUS-114: Opportunistically purge expired UI tickets/sessions on startup.
        let _ = store.sweep_expired_ui_access(now);

        let service = Arc::new(Self {
            tenant_id: options.tenant_id,
            allowed_tenant_ids: extra_allowed_tenants,
            human_tenant_aliases: std::sync::OnceLock::new(),
            installation_id: options.installation_id,
            authenticator,
            store,
            policy_handle: Arc::clone(&policy_handle),
            backend,
            clock,
            redactor: redactor.clone(),
            max_active_missions: options.max_active_missions,
            watched_policy_file: options.watched_policy_file,
            worker_service_account: options.worker_service_account,
            workload_issuer: options.workload_issuer,
            projected_token_audience: options.projected_token_audience,
            projected_token_expiration_seconds: options.projected_token_expiration_seconds,
            gvisor_runtime_class_name: options.gvisor_runtime_class_name,
            gvisor_runtime_class_handler: options.gvisor_runtime_class_handler,
            worker_mtls_secret_name: options.worker_mtls_secret_name,
            allowed_images,
            activation_lock: Mutex::new(()),
            auth_audit_rate: Mutex::new((now.saturating_sub(60), 0)),
            credential_inflight,
            mediated_connect_pod_inflight: Mutex::new(HashMap::new()),
            mediated_connect_tenant_inflight: Mutex::new(HashMap::new()),
            k8s_read_cache: Mutex::new(HashMap::new()),
            warm_pool: std::sync::OnceLock::new(),
            egress_policy: std::sync::OnceLock::new(),
            ui_proxy_origin: std::sync::OnceLock::new(),
            data_workspace_policy: std::sync::OnceLock::new(),
            state_dir: state_dir.to_path_buf(),
            checkpoint_budget: std::sync::OnceLock::new(),
            checkpoint_reserved: Mutex::new(0),
            max_total_workspace_storage_gib: std::sync::OnceLock::new(),
            persistent_workspace_backend: std::sync::OnceLock::new(),
            workspace_transitions: Mutex::new(HashMap::new()),
            workspace_ui_revocations: tokio::sync::broadcast::channel(256).0,
        });

        Ok((service, policy_handle, redactor))
    }

    /// Attach a server-side authoritative egress policy (AUD-GUARD-005 / A18).
    /// Fails closed if already attached or invalid.
    pub fn web_egress_mediator_configured(&self) -> bool {
        self.egress_policy
            .get()
            .and_then(|policy| policy.web_egress_mediator.as_ref())
            .is_some()
    }

    pub fn web_egress_mediator_proxy_url(&self) -> Option<String> {
        self.egress_policy
            .get()
            .and_then(|policy| policy.web_egress_mediator.as_ref())
            .map(|m| m.proxy_url.clone())
    }

    pub fn attach_egress_policy(&self, policy: AifmServerEgressPolicyV1) -> Result<()> {
        policy.validate()?;
        self.egress_policy
            .set(policy)
            .map_err(|_| anyhow::anyhow!("AIFM server egress policy already attached"))
    }

    fn worker_c12_origin(&self) -> Option<(String, u16)> {
        let endpoint = self.egress_policy.get()?.c12_control_endpoint.as_ref()?;
        Some((endpoint.host.clone(), endpoint.port))
    }

    /// Attach a dedicated isolated browser origin for `/ui-proxy/workspaces/*` (PISTE-GUARD-04).
    /// Fails closed if already attached or invalid.
    pub fn attach_ui_proxy_origin(&self, origin: impl AsRef<str>) -> Result<()> {
        let normalized = validate_ui_proxy_origin(origin.as_ref())?;
        self.ui_proxy_origin
            .set(normalized)
            .map_err(|_| anyhow::anyhow!("AIFM ui_proxy_origin already attached"))
    }

    /// Attach validated human tenant slug -> served AIFM tenant UUID aliases.
    /// Fails closed if already attached or if any alias points outside served tenants.
    pub fn attach_human_tenant_aliases(
        &self,
        aliases: std::collections::BTreeMap<String, Uuid>,
    ) -> Result<()> {
        validate_human_tenant_aliases(self.tenant_id, &self.allowed_tenant_ids, &aliases)?;
        self.human_tenant_aliases
            .set(aliases)
            .map_err(|_| anyhow::anyhow!("AIFM human_tenant_aliases already attached"))
    }

    /// Resolve a human or GuardPort tenant identifier (either canonical UUID or explicitly
    /// configured slug alias) into a served AIFM tenant UUID. Fails closed (`None`) for any
    /// unmapped slug or unserved UUID.
    pub fn resolve_human_tenant_uuid(&self, tenant_id: &str) -> Option<Uuid> {
        if let Ok(parsed) = Uuid::parse_str(tenant_id)
            && self.is_allowed_tenant(parsed)
        {
            return Some(parsed);
        }
        let target = self.human_tenant_aliases.get()?.get(tenant_id).copied()?;
        self.is_allowed_tenant(target).then_some(target)
    }

    /// Return all human tenant slugs explicitly aliased to `tenant_uuid` (deterministic order).
    pub fn human_tenant_ids_for_uuid(&self, tenant_uuid: Uuid) -> Vec<String> {
        let Some(aliases) = self.human_tenant_aliases.get() else {
            return Vec::new();
        };
        aliases
            .iter()
            .filter(|&(_, &uuid)| uuid == tenant_uuid)
            .map(|(slug, _)| slug.clone())
            .collect()
    }

    /// Attach business data-workspace scoping and per-workspace quota policy (`ovpt.workspaces.v1`).
    pub fn attach_data_workspace_policy(&self, policy: DataWorkspacePolicyConfigV1) -> Result<()> {
        if let Some(limit) = policy.max_active_missions_per_data_workspace {
            ensure!(
                (1..=self.max_active_missions).contains(&limit),
                "max_active_missions_per_data_workspace out of bounds"
            );
        }
        if let Some(limit) = policy.max_persistent_workspaces_per_data_workspace {
            ensure!(
                (1..=1000).contains(&limit),
                "max_persistent_workspaces_per_data_workspace out of bounds"
            );
        }
        for (ws_id, quota) in &policy.data_workspace_quotas {
            ensure!(!ws_id.is_nil(), "data_workspace_quotas key cannot be nil");
            if let Some(limit) = quota.max_active_missions {
                ensure!(
                    (1..=self.max_active_missions).contains(&limit),
                    "per-workspace max_active_missions exceeds tenant quota"
                );
            }
            if let Some(limit) = quota.max_persistent_workspaces {
                ensure!(
                    (1..=1000).contains(&limit),
                    "per-workspace max_persistent_workspaces out of bounds"
                );
            }
        }
        self.data_workspace_policy
            .set(policy)
            .map_err(|_| anyhow::anyhow!("AIFM data workspace policy already attached"))
    }

    pub fn require_data_workspace(&self) -> bool {
        self.data_workspace_policy
            .get()
            .is_some_and(|p| p.require_data_workspace)
    }

    /// CLD-077: Attach aggregate persistent-workspace `storage_gib` budget (`1..=10000`).
    pub fn attach_max_total_workspace_storage_gib(&self, max_gib: u32) -> Result<()> {
        ensure!(
            (1..=10_000).contains(&max_gib),
            "max_total_workspace_storage_gib must be between 1 and 10000"
        );
        self.max_total_workspace_storage_gib
            .set(max_gib)
            .map_err(|_| anyhow::anyhow!("AIFM max_total_workspace_storage_gib already attached"))
    }

    pub fn max_total_workspace_storage_gib(&self) -> u32 {
        self.max_total_workspace_storage_gib
            .get()
            .copied()
            .unwrap_or(AifmStore::DEFAULT_MAX_TOTAL_WORKSPACE_STORAGE_GIB)
    }

    fn verify_data_workspace_scope(
        &self,
        resource_ws: Option<Uuid>,
        requested_ws: Option<Uuid>,
    ) -> std::result::Result<(), AifmServiceError> {
        if let Some(req_ws) = requested_ws {
            if resource_ws != Some(req_ws) {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
        } else if self.require_data_workspace() && resource_ws.is_some() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        Ok(())
    }

    fn max_active_missions_for_data_workspace(
        &self,
        data_workspace_id: Option<Uuid>,
    ) -> Option<u32> {
        let ws = data_workspace_id?;
        let policy = self.data_workspace_policy.get()?;
        policy
            .data_workspace_quotas
            .get(&ws)
            .and_then(|q| q.max_active_missions)
            .or(policy.max_active_missions_per_data_workspace)
            .map(|limit| limit.min(self.max_active_missions))
    }

    fn max_persistent_workspaces_for_data_workspace(
        &self,
        data_workspace_id: Option<Uuid>,
    ) -> Option<u32> {
        let ws = data_workspace_id?;
        let policy = self.data_workspace_policy.get()?;
        policy
            .data_workspace_quotas
            .get(&ws)
            .and_then(|q| q.max_persistent_workspaces)
            .or(policy.max_persistent_workspaces_per_data_workspace)
    }

    /// Return the configured dedicated `/ui-proxy/*` origin, if set.
    pub fn ui_proxy_origin(&self) -> Option<&str> {
        self.ui_proxy_origin.get().map(String::as_str)
    }

    /// Browser origin serving `workspace_id`'s UI: the fixed origin, or the per-workspace
    /// origin derived from a `https://{workspace}.<suffix>` template (OPUS-033).
    pub fn ui_proxy_origin_for(&self, workspace_id: Uuid) -> Option<String> {
        let origin = self.ui_proxy_origin.get()?;
        Some(crate::aifm::persistent_workspaces::derive_ui_proxy_origin(
            origin,
            workspace_id,
        ))
    }

    /// Attach a durable or in-memory `WarmPoolManager` to this Mode 2 AIFM service
    /// (opt-in Lot 3 runtime wiring). Fails closed if already attached.
    pub fn attach_warm_pool(&self, manager: Arc<WarmPoolManager>) -> Result<()> {
        self.warm_pool
            .set(manager)
            .map_err(|_| anyhow::anyhow!("AIFM warm-pool manager is already attached"))
    }

    /// Return the attached `WarmPoolManager`, if configured for this installation.
    pub fn warm_pool(&self) -> Option<&Arc<WarmPoolManager>> {
        self.warm_pool.get()
    }

    /// Attach a `PersistentWorkspaceBackend` (Docker, Kubernetes, or integration harness).
    pub fn attach_persistent_workspace_backend(
        &self,
        backend: Arc<dyn PersistentWorkspaceBackend>,
    ) -> Result<()> {
        self.persistent_workspace_backend
            .set(backend)
            .map_err(|_| anyhow::anyhow!("persistent workspace backend is already attached"))
    }

    /// CLD-094: Cap the checkpoint archives kept in `state_dir`, captures in flight included.
    pub fn attach_checkpoint_budget(&self, bytes: u64) -> Result<()> {
        ensure!(
            bytes >= MAX_WORKSPACE_SNAPSHOT_BYTES,
            "checkpoint_budget_bytes must hold at least one 64 MiB checkpoint"
        );
        self.checkpoint_budget
            .set(bytes)
            .map_err(|_| anyhow::anyhow!("AIFM checkpoint budget already attached"))
    }

    /// Subscribe to immediate UI proxy session invalidation broadcasts `(workspace_id, generation)`.
    /// A `Uuid::nil()` workspace_id signals a tenant-wide Kill-Switch revocation.
    pub fn subscribe_workspace_ui_revocations(
        &self,
    ) -> tokio::sync::broadcast::Receiver<(Uuid, u64)> {
        self.workspace_ui_revocations.subscribe()
    }

    /// Current Unix timestamp from this service's authoritative clock.
    pub fn now_unix(&self) -> i64 {
        self.clock.now_unix()
    }

    pub(crate) fn ui_session_remaining(&self, expires_at: i64) -> std::time::Duration {
        let millis = expires_at
            .saturating_mul(1_000)
            .saturating_sub(self.clock.now_unix_millis());
        std::time::Duration::from_millis(millis.try_into().unwrap_or_default())
    }

    fn require_persistent_workspace_backend(
        &self,
    ) -> std::result::Result<&Arc<dyn PersistentWorkspaceBackend>, AifmServiceError> {
        self.persistent_workspace_backend
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))
    }

    // -------------------------------------------------------------------------
    // Mode 2 Persistent Unleash Workspaces (Mandat 41 — aifm.persistent-workspace.v1)
    // -------------------------------------------------------------------------

    pub fn create_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: CreatePersistentWorkspaceRequestV1,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "persistent-workspaces",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if self.require_data_workspace() && req.data_workspace_id.is_none() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, req.tenant_id)?;
        if self.store.is_tenant_revoked(effective_tenant)? {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        if let Some(dws_id) = req.data_workspace_id
            && self
                .store
                .is_data_workspace_revoked(effective_tenant, dws_id)?
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        // CDX-GUARD-002: Refuse workspace reservation fail-closed (503) if no runtime backend
        // is attached to this gateway installation.
        let _ = self.require_persistent_workspace_backend()?;
        let Some(image_ref) = self.allowed_images.get(&req.image_digest).cloned() else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        };
        let workspace_id = req.workspace_id.unwrap_or_else(Uuid::new_v4);
        let now = self.clock.now_unix();
        let owner_display_name = req
            .owner_display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&req.owner_principal_id)
            .to_owned();
        let proxy_hmac_key = generate_proxy_hmac_key()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let dws_quota = self.max_persistent_workspaces_for_data_workspace(req.data_workspace_id);
        let record = PersistentWorkspaceRecordV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            workspace_id,
            installation_id: self.installation_id,
            tenant_id: effective_tenant,
            owner_principal_id: req.owner_principal_id,
            owner_display_name,
            label: req.label.trim().to_owned(),
            state: PersistentWorkspaceStateV1::Provisioning,
            generation: 1,
            runtime_kind: req.runtime_kind,
            image_digest: req.image_digest,
            image_ref,
            volume_name: workspace_volume_name(effective_tenant, workspace_id),
            workload_name: workspace_workload_name(workspace_id),
            internal_ui_endpoint: None,
            ui_base_path: format!("{UI_PROXY_PATH_PREFIX}/{workspace_id}"),
            resources: req.resources,
            idle_sleep_secs: req.idle_sleep_secs,
            ttl_secs: req.ttl_secs,
            c14_relay_config: req.c14_relay_config,
            latest_checkpoint_sha256: None,
            latest_checkpoint_bytes: None,
            storage_bytes_used: 0,
            created_at: now,
            updated_at: now,
            last_active_at: now,
            expires_at: now.saturating_add(i64::try_from(req.ttl_secs).unwrap_or(604_800)),
            killed_at: None,
            kill_reason: None,
            data_workspace_id: req.data_workspace_id,
            data_workspace_slug: req.data_workspace_slug,
        };
        self.store
            .create_persistent_workspace_with_storage_budget(
                &record,
                &proxy_hmac_key,
                &identity.credential_id,
                dws_quota,
                self.max_total_workspace_storage_gib(),
                now,
            )
            .map_err(AifmServiceError::from)
    }

    pub fn list_persistent_workspaces(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        owner_filter: Option<&str>,
    ) -> std::result::Result<PersistentWorkspaceListResponseV1, AifmServiceError> {
        self.list_persistent_workspaces_scoped(identity, path_installation_id, owner_filter, None)
    }

    pub fn list_persistent_workspaces_scoped(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        owner_filter: Option<&str>,
        data_workspace_filter: Option<Uuid>,
    ) -> std::result::Result<PersistentWorkspaceListResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        // CDX-GUARD-024: Restrict workspace read listing strictly to `read` or `mission_operator`.
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if let Some(owner) = owner_filter {
            validate_principal_id(owner)
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        }
        if data_workspace_filter.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let items = self.store.list_persistent_workspaces(
            self.installation_id,
            effective_tenant,
            owner_filter,
            data_workspace_filter,
        )?;
        Ok(PersistentWorkspaceListResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            items,
        })
    }

    pub fn get_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        owner_scope: Option<&str>,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        self.get_persistent_workspace_scoped(
            identity,
            path_installation_id,
            workspace_id,
            owner_scope,
            None,
        )
    }

    pub fn get_persistent_workspace_scoped(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        owner_scope: Option<&str>,
        requested_data_workspace_id: Option<Uuid>,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        if let Some(owner) = owner_scope {
            validate_principal_id(owner)
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let Some(record) = self.store.get_persistent_workspace(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if let Some(owner) = owner_scope
            && record.owner_principal_id != owner
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.verify_data_workspace_scope(record.data_workspace_id, requested_data_workspace_id)?;
        Ok(record)
    }

    pub fn start_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        req: PersistentWorkspaceActionRequestV1,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil() || req.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        if self.store.is_tenant_revoked(effective_tenant)? {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let start = WorkspaceTransition::reserve(&self.workspace_transitions, workspace_id)?;
        let Some((record, proxy_hmac_key)) = self.store.get_persistent_workspace_with_hmac_key(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        self.verify_data_workspace_scope(record.data_workspace_id, req.data_workspace_id)?;
        if let Some(dws_id) = record.data_workspace_id
            && self
                .store
                .is_data_workspace_revoked(effective_tenant, dws_id)?
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let now = self.clock.now_unix();
        if !record.can_start_at(now) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let backend = self.require_persistent_workspace_backend()?;
        // CDX-GUARD-003 + CLD-077: Durable audit-before-effect intent + aggregate storage_gib
        // budget check recorded BEFORE starting runtime.
        let _ = self
            .store
            .record_persistent_workspace_start_intent_with_storage_budget(
                self.installation_id,
                effective_tenant,
                workspace_id,
                &identity.credential_id,
                self.max_total_workspace_storage_gib(),
                now,
            )?;
        // Never leave a launched workload unregistered. A kill that ran meanwhile may have
        // removed the volume this start recreated.
        let destroy_launched = || {
            if let Err(rollback_err) =
                backend.kill_workspace(&record, start.volume_removal_requested())
            {
                crate::observability::gateway_warn_with(
                    &format!(
                        "persistent workspace start rollback failed for workspace_id={} err={}",
                        workspace_id, rollback_err
                    ),
                    Some(&effective_tenant.to_string()),
                    record.data_workspace_id,
                );
            }
        };
        let endpoint = backend
            .start_workspace(&record, &proxy_hmac_key)
            .inspect_err(|_| destroy_launched())
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        match self.store.mark_persistent_workspace_running(
            self.installation_id,
            effective_tenant,
            workspace_id,
            &endpoint,
            &identity.credential_id,
            || self.clock.now_unix(),
        ) {
            Ok(updated) => Ok(updated),
            Err(err) => {
                destroy_launched();
                Err(AifmServiceError::from(err))
            }
        }
    }

    pub fn pause_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        req: PersistentWorkspaceActionRequestV1,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil() || req.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        if let Some(record) = self.store.get_persistent_workspace(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )? {
            self.verify_data_workspace_scope(record.data_workspace_id, req.data_workspace_id)?;
        }
        let reason = req.reason.as_deref().unwrap_or("operator_pause");
        self.pause_persistent_workspace_internal(
            effective_tenant,
            workspace_id,
            &identity.credential_id,
            reason,
        )
    }

    fn pause_persistent_workspace_internal(
        &self,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        let _pause = WorkspaceTransition::reserve(&self.workspace_transitions, workspace_id)?;
        let Some(record) =
            self.store
                .get_persistent_workspace(self.installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if record.state == PersistentWorkspaceStateV1::Killed {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let now = self.clock.now_unix();
        // Cut live UI sessions immediately via broadcast before stopping container/Pod.
        let _ = self
            .workspace_ui_revocations
            .send((workspace_id, record.generation));
        stop::confirmed(
            self.persistent_workspace_backend
                .get()
                .map(|backend| backend.pause_workspace(&record)),
        )?;
        let (updated, _) = self.store.mark_persistent_workspace_paused(
            self.installation_id,
            tenant_id,
            workspace_id,
            actor_id,
            reason,
            now,
        )?;
        // Cover subscribers that arrived after the first signal but before durable commit.
        let _ = self
            .workspace_ui_revocations
            .send((workspace_id, updated.generation));
        Ok(updated)
    }

    pub fn checkpoint_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
    ) -> std::result::Result<PersistentWorkspaceCheckpointResponseV1, AifmServiceError> {
        self.checkpoint_persistent_workspace_scoped(
            identity,
            path_installation_id,
            workspace_id,
            None,
        )
    }

    pub fn checkpoint_persistent_workspace_scoped(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        requested_data_workspace_id: Option<Uuid>,
    ) -> std::result::Result<PersistentWorkspaceCheckpointResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil() || requested_data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let Some(record) = self.store.get_persistent_workspace(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        self.verify_data_workspace_scope(record.data_workspace_id, requested_data_workspace_id)?;
        if record.state == PersistentWorkspaceStateV1::Killed {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let backend = self.require_persistent_workspace_backend()?;
        let ckpt_dir = self.ensure_confined_checkpoints_dir()?;
        // OPUS-036: Refuse checkpoint capture fail-closed if the gateway volume lacks headroom
        // for a 64 MiB archive plus a 64 MiB SQLite WAL reserve.
        ensure_checkpoint_disk_headroom(&ckpt_dir, MIN_CHECKPOINT_DISK_FREE_BYTES)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let _reservation = self.reserve_checkpoint_bytes(&ckpt_dir)?;
        let now = self.clock.now_unix();
        let (checkpoint_id, archive) = workspace_checkpoint_target(workspace_id, now);
        let out_path = confine_checkpoint_path(&ckpt_dir, &archive)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let (sha256, size_bytes) = backend
            .checkpoint_workspace(&record, &out_path)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o600));
        }
        let (receipt, pruned) = self
            .store
            .record_persistent_workspace_checkpoint(
                self.installation_id,
                effective_tenant,
                workspace_id,
                checkpoint_id,
                &sha256,
                size_bytes,
                &identity.credential_id,
                now,
            )
            .map_err(|error| {
                let _ = std::fs::remove_file(&out_path);
                AifmServiceError::from(error)
            })?;
        for archive in pruned {
            if let Ok(pruned_path) = confine_checkpoint_path(&ckpt_dir, &archive) {
                let _ = std::fs::remove_file(pruned_path);
            }
        }
        Ok(receipt)
    }

    fn ensure_confined_checkpoints_dir(&self) -> std::result::Result<PathBuf, AifmServiceError> {
        let unavailable = || AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable);
        if self
            .state_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(unavailable());
        }
        let canonical_state = std::fs::canonicalize(&self.state_dir).map_err(|_| unavailable())?;
        let ckpt_dir = canonical_state.join("persistent-workspace-checkpoints");
        if let Ok(meta) = std::fs::symlink_metadata(&ckpt_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(unavailable());
        }
        std::fs::create_dir_all(&ckpt_dir).map_err(|_| unavailable())?;
        let meta = std::fs::symlink_metadata(&ckpt_dir).map_err(|_| unavailable())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(unavailable());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&ckpt_dir, std::fs::Permissions::from_mode(0o700));
        }
        let canonical_ckpt = std::fs::canonicalize(&ckpt_dir).map_err(|_| unavailable())?;
        if !canonical_ckpt.starts_with(&canonical_state) {
            return Err(unavailable());
        }
        Ok(canonical_ckpt)
    }

    /// CLD-094: statvfs reads the node disk under an `emptyDir`, so the archives already in
    /// `ckpt_dir` plus every capture in flight, counted at its 64 MiB maximum, must fit the budget.
    fn reserve_checkpoint_bytes(
        &self,
        ckpt_dir: &Path,
    ) -> std::result::Result<CheckpointReservation<'_>, AifmServiceError> {
        let unavailable = || AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable);
        let mut reserved = self.checkpoint_reserved.lock().map_err(|_| unavailable())?;
        let mut used = *reserved;
        for entry in std::fs::read_dir(ckpt_dir).map_err(|_| unavailable())? {
            used = used.saturating_add(entry.and_then(|e| e.metadata()).map_or(0, |m| m.len()));
        }
        let budget = self.checkpoint_budget.get().copied();
        if used.saturating_add(MAX_WORKSPACE_SNAPSHOT_BYTES)
            > budget.unwrap_or(DEFAULT_CHECKPOINT_BUDGET)
        {
            return Err(unavailable());
        }
        *reserved += MAX_WORKSPACE_SNAPSHOT_BYTES;
        Ok(CheckpointReservation(&self.checkpoint_reserved))
    }

    pub fn issue_persistent_workspace_ui_ticket(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        req: IssueUiTicketRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<UiTicketResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil()
            || req.schema_version != PERSISTENT_WORKSPACE_SCHEMA_V1
            || req.data_workspace_id.is_some_and(|id| id.is_nil())
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        validate_principal_id(&req.owner_principal_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let ttl = req.ttl_seconds.unwrap_or(DEFAULT_UI_TICKET_TTL_SECS);
        if !(MIN_UI_TICKET_TTL_SECS..=MAX_UI_TICKET_TTL_SECS).contains(&ttl) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let tenant_str = effective_tenant.to_string();
        if self.store.is_tenant_revoked(effective_tenant)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let Some(record) = self.store.get_persistent_workspace(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if record.owner_principal_id != req.owner_principal_id {
            // Strict zero-IDOR: cross-owner UI ticket issuance is always 403 Forbidden.
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.verify_data_workspace_scope(record.data_workspace_id, req.data_workspace_id)?;
        if let Some(dws_id) = record.data_workspace_id
            && (self
                .store
                .is_data_workspace_revoked(effective_tenant, dws_id)?
                || kill_switch
                    .is_data_workspace_revoked(&tenant_str, dws_id)
                    .is_some())
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if kill_switch.is_egress_revoked(
            &tenant_str,
            &workspace_id.to_string(),
            &record.workload_name,
            None,
        ) || workspace_ui_revoked(
            kill_switch,
            &tenant_str,
            &record.owner_principal_id,
            workspace_id,
        ) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now = self.clock.now_unix();
        self.store
            .issue_persistent_workspace_ui_ticket(
                self.installation_id,
                effective_tenant,
                workspace_id,
                &req.owner_principal_id,
                req.owner_display_name.as_deref(),
                ttl,
                &identity.credential_id,
                now,
            )
            .map(|mut response| {
                response.ui_origin = self.ui_proxy_origin_for(workspace_id);
                response
            })
            .map_err(AifmServiceError::from)
    }

    pub fn exchange_persistent_workspace_ui_ticket(
        &self,
        workspace_id: Uuid,
        raw_ticket: &str,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<(String, VerifiedUiProxySessionV1), UiProxyAccessError> {
        self.exchange_persistent_workspace_ui_ticket_scoped(
            workspace_id,
            raw_ticket,
            None,
            kill_switch,
        )
    }

    pub fn exchange_persistent_workspace_ui_ticket_scoped(
        &self,
        workspace_id: Uuid,
        raw_ticket: &str,
        expected_data_workspace_id: Option<Uuid>,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<(String, VerifiedUiProxySessionV1), UiProxyAccessError> {
        if let Some(ws_tenant) = self
            .store
            .persistent_workspace_tenant(self.installation_id, workspace_id)
            .map_err(|_| UiProxyAccessError::Unavailable("query_workspace_failed"))?
        {
            if !self.is_allowed_tenant(ws_tenant) {
                return Err(UiProxyAccessError::Forbidden("tenant_not_allowed"));
            }
            let tenant_str = ws_tenant.to_string();
            if self
                .store
                .is_tenant_revoked(ws_tenant)
                .map_err(|_| UiProxyAccessError::Unavailable("query_revoked_tenant_failed"))?
                || kill_switch.is_tenant_revoked(&tenant_str).is_some()
                || kill_switch.is_egress_revoked(&tenant_str, &workspace_id.to_string(), "", None)
            {
                return Err(UiProxyAccessError::Forbidden("kill_switch_revoked"));
            }
            if let Some(dws_id) = expected_data_workspace_id
                && kill_switch
                    .is_data_workspace_revoked(&tenant_str, dws_id)
                    .is_some()
            {
                return Err(UiProxyAccessError::Forbidden("data_workspace_revoked"));
            }
        }
        let now = self.clock.now_unix();
        let (raw_session, session) = self.store.exchange_persistent_workspace_ui_ticket(
            workspace_id,
            raw_ticket,
            expected_data_workspace_id,
            DEFAULT_UI_SESSION_TTL_SECS,
            now,
        )?;
        let session_tenant_str = session.tenant_id.to_string();
        if let Some(dws_id) = session.data_workspace_id
            && kill_switch
                .is_data_workspace_revoked(&session_tenant_str, dws_id)
                .is_some()
        {
            return Err(UiProxyAccessError::Forbidden("data_workspace_revoked"));
        }
        self.validate_persistent_workspace_ui_session(workspace_id, &raw_session, kill_switch)?;
        Ok((raw_session, session))
    }

    pub fn validate_persistent_workspace_ui_session(
        &self,
        workspace_id: Uuid,
        raw_session_token: &str,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<VerifiedUiProxySessionV1, UiProxyAccessError> {
        let now = self.clock.now_unix();
        let session = self.store.validate_persistent_workspace_ui_session(
            workspace_id,
            raw_session_token,
            now,
        )?;
        if !self.is_allowed_tenant(session.tenant_id) {
            return Err(UiProxyAccessError::Forbidden("tenant_not_allowed"));
        }
        let tenant_str = session.tenant_id.to_string();
        if kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch.is_egress_revoked(&tenant_str, &workspace_id.to_string(), "", None)
            || session.data_workspace_id.is_some_and(|dws_id| {
                kill_switch
                    .is_data_workspace_revoked(&tenant_str, dws_id)
                    .is_some()
            })
            || workspace_ui_revoked(
                kill_switch,
                &tenant_str,
                &session.owner_principal_id,
                workspace_id,
            )
        {
            return Err(UiProxyAccessError::Forbidden("kill_switch_revoked"));
        }
        self.store
            .touch_persistent_workspace_activity(&session, now)?;
        Ok(session)
    }

    /// OPUS-035: Best-effort throttled activity touch during active WebSocket/SSE streams.
    pub fn touch_persistent_workspace_activity_now(&self, session: &VerifiedUiProxySessionV1) {
        let now = self.clock.now_unix();
        let _ = self.store.touch_persistent_workspace_activity(session, now);
    }

    pub fn kill_persistent_workspace(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        workspace_id: Uuid,
        req: KillPersistentWorkspaceRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<PersistentWorkspaceDeleteResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if workspace_id.is_nil() || req.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        if let Some(record) = self.store.get_persistent_workspace(
            self.installation_id,
            effective_tenant,
            workspace_id,
        )? {
            self.verify_data_workspace_scope(record.data_workspace_id, req.data_workspace_id)?;
        }
        let reason = req.reason.as_deref().unwrap_or("operator_kill_switch");
        self.kill_persistent_workspace_internal(
            effective_tenant,
            workspace_id,
            &identity.credential_id,
            reason,
            req.remove_volume,
            kill_switch,
        )
    }

    fn kill_persistent_workspace_internal(
        &self,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        reason: &str,
        remove_volume: bool,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<PersistentWorkspaceDeleteResponseV1, AifmServiceError> {
        let Some(record) =
            self.store
                .get_persistent_workspace(self.installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        let now = self.clock.now_unix();
        // 1. Immediately fire live KillSwitchCoordinator + workspace UI broadcast to cut WebSockets/SSE.
        let _ = kill_switch.activate(KillSwitchRecord {
            revocation_id: format!("pw_kill_{}", Uuid::new_v4().simple()),
            scope: KillSwitchScope::WorkerEgress {
                tenant_id: tenant_id.to_string(),
                session_id: workspace_id.to_string(),
                worker_id: record.workload_name.clone(),
            },
            reason: reason.to_owned(),
            actor_id: actor_id.to_owned(),
            revoked_at_ms: now.saturating_mul(1_000).max(1),
        });
        let _ = self.workspace_ui_revocations.send((workspace_id, u64::MAX));
        // 2. CDX-GUARD-003: Immediately revoke UI sessions/tickets & audit `kill_requested`
        //    BEFORE awaiting backend destruction, without falsely marking `Killed` yet.
        let revoked_pre = self.store.revoke_persistent_workspace_ui_access(
            self.installation_id,
            tenant_id,
            workspace_id,
            actor_id,
            reason,
            now,
        )?;
        // Cover subscribers that arrived after the first signal but before durable revocation.
        let _ = self.workspace_ui_revocations.send((workspace_id, u64::MAX));
        // After the durable request: a later start stops at `can_start_at`, and one already in
        // flight removes the volume it recreated.
        if remove_volume {
            WorkspaceTransition::request_volume_removal(&self.workspace_transitions, workspace_id);
        }
        // 3. Destroy container/Pod (and volume ONLY when remove_volume == true).
        //    If destruction fails, durable state stays non-`Killed` (retryable & idempotent).
        let volume_removed = stop::confirmed(
            self.persistent_workspace_backend
                .get()
                .map(|backend| backend.kill_workspace(&record, remove_volume)),
        )?;
        // 4. Only AFTER backend confirms workload destruction, persist durable `Killed` state.
        let (updated, revoked_post) = self.store.kill_persistent_workspace_with_receipt(
            self.installation_id,
            tenant_id,
            workspace_id,
            actor_id,
            reason,
            remove_volume,
            volume_removed,
            now,
        )?;
        let prefix = format!("ws-{workspace_id}-");
        if let Ok(ckpt_dir) = self.ensure_confined_checkpoints_dir()
            && let Ok(archives) = std::fs::read_dir(&ckpt_dir)
        {
            for entry in archives.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if name_str.starts_with(&prefix)
                    && validate_checkpoint_archive_name(name_str).is_ok()
                    && entry.file_type().is_ok_and(|ft| ft.is_file())
                    && let Ok(confined) = confine_checkpoint_path(&ckpt_dir, name_str)
                {
                    let _ = std::fs::remove_file(confined);
                }
            }
        }
        let ui_sessions_revoked = revoked_pre.saturating_add(revoked_post);
        let _ = self.store.sweep_expired_ui_access(now);
        let volume_erasure_status = Some(
            if !remove_volume {
                "not_requested"
            } else if volume_removed {
                "deleted"
            } else {
                "retained_or_purge_pending"
            }
            .to_owned(),
        );
        Ok(PersistentWorkspaceDeleteResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            workspace_id,
            state: updated.state,
            volume_removed,
            volume_erasure_status,
            ui_sessions_revoked,
        })
    }

    // --- Dashboard Human API helpers (strict tenant_id binding) ---

    pub fn list_persistent_workspaces_for_human(
        &self,
        tenant_id: Uuid,
        owner_filter: Option<&str>,
    ) -> std::result::Result<PersistentWorkspaceListResponseV1, AifmServiceError> {
        self.list_persistent_workspaces_for_human_scoped(tenant_id, owner_filter, None)
    }

    pub fn list_persistent_workspaces_for_human_scoped(
        &self,
        tenant_id: Uuid,
        owner_filter: Option<&str>,
        data_workspace_filter: Option<Uuid>,
    ) -> std::result::Result<PersistentWorkspaceListResponseV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Ok(PersistentWorkspaceListResponseV1 {
                schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
                items: Vec::new(),
            });
        }
        let items = self.store.list_persistent_workspaces(
            self.installation_id,
            tenant_id,
            owner_filter,
            data_workspace_filter,
        )?;
        Ok(PersistentWorkspaceListResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            items,
        })
    }

    pub fn pause_persistent_workspace_for_human(
        &self,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        required_owner: Option<&str>,
        reason: &str,
        data_workspace_allowed: &(dyn Fn(Option<Uuid>, Option<&str>) -> bool + Sync),
    ) -> std::result::Result<PersistentWorkspaceRecordV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let Some(record) =
            self.store
                .get_persistent_workspace(self.installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if let Some(owner) = required_owner
            && record.owner_principal_id != owner
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if !data_workspace_allowed(
            record.data_workspace_id,
            record.data_workspace_slug.as_deref(),
        ) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.pause_persistent_workspace_internal(tenant_id, workspace_id, actor_id, reason)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn kill_persistent_workspace_for_human(
        &self,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        required_owner: Option<&str>,
        reason: &str,
        remove_volume: bool,
        kill_switch: &KillSwitchCoordinator,
        data_workspace_allowed: &(dyn Fn(Option<Uuid>, Option<&str>) -> bool + Sync),
    ) -> std::result::Result<PersistentWorkspaceDeleteResponseV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let Some(record) =
            self.store
                .get_persistent_workspace(self.installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if let Some(owner) = required_owner
            && record.owner_principal_id != owner
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if !data_workspace_allowed(
            record.data_workspace_id,
            record.data_workspace_slug.as_deref(),
        ) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.kill_persistent_workspace_internal(
            tenant_id,
            workspace_id,
            actor_id,
            reason,
            remove_volume,
            kill_switch,
        )
    }

    /// AUD-P5-AIGUARD-015: Issue a short-lived single-use UI Proxy ticket for a
    /// verified human dashboard user (owner or tenant admin), strictly checking
    /// tenant/workspace revocation, owner scope, and M54 data-workspace bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_persistent_workspace_ui_ticket_for_human(
        &self,
        tenant_id: Uuid,
        workspace_id: Uuid,
        actor_id: &str,
        actor_display_name: Option<&str>,
        required_owner: Option<&str>,
        kill_switch: &KillSwitchCoordinator,
        data_workspace_allowed: &(dyn Fn(Option<Uuid>, Option<&str>) -> bool + Sync),
    ) -> std::result::Result<UiTicketResponseV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let tenant_str = tenant_id.to_string();
        if self.store.is_tenant_revoked(tenant_id)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let Some(record) =
            self.store
                .get_persistent_workspace(self.installation_id, tenant_id, workspace_id)?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if let Some(owner) = required_owner
            && record.owner_principal_id != owner
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if !data_workspace_allowed(
            record.data_workspace_id,
            record.data_workspace_slug.as_deref(),
        ) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if record.state != PersistentWorkspaceStateV1::Running {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        if let Some(dws_id) = record.data_workspace_id
            && (self.store.is_data_workspace_revoked(tenant_id, dws_id)?
                || kill_switch
                    .is_data_workspace_revoked(&tenant_str, dws_id)
                    .is_some())
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if kill_switch.is_egress_revoked(
            &tenant_str,
            &workspace_id.to_string(),
            &record.workload_name,
            None,
        ) || workspace_ui_revoked(
            kill_switch,
            &tenant_str,
            &record.owner_principal_id,
            workspace_id,
        ) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now = self.clock.now_unix();
        if now >= record.expires_at {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        self.store
            .issue_persistent_workspace_ui_ticket(
                self.installation_id,
                tenant_id,
                workspace_id,
                &record.owner_principal_id,
                actor_display_name.or(Some(record.owner_display_name.as_str())),
                DEFAULT_UI_TICKET_TTL_SECS,
                actor_id,
                now,
            )
            .map(|mut response| {
                response.ui_origin = self.ui_proxy_origin_for(workspace_id);
                response
            })
            .map_err(AifmServiceError::from)
    }

    /// AUD-P5-AIGUARD-010: Reap persistent workspaces whose absolute TTL (`expires_at`)
    /// has elapsed (killed, UI sessions revoked) or whose `idle_sleep_secs` threshold
    /// has been exceeded while `RUNNING` (paused, volume preserved).
    pub fn reap_expired_and_idle_persistent_workspaces(
        &self,
        kill_switch: &KillSwitchCoordinator,
    ) -> (usize, usize) {
        let now = self.clock.now_unix();
        let mut killed = 0usize;
        let mut paused = 0usize;
        for tenant_id in self.served_tenants() {
            let Ok(items) =
                self.store
                    .list_persistent_workspaces(self.installation_id, tenant_id, None, None)
            else {
                continue;
            };
            for record in items {
                if record.state == PersistentWorkspaceStateV1::Killed {
                    continue;
                }
                if now >= record.expires_at {
                    if self
                        .kill_persistent_workspace_internal(
                            tenant_id,
                            record.workspace_id,
                            "gateway:ttl_reaper",
                            "ttl_expired",
                            false,
                            kill_switch,
                        )
                        .is_ok()
                    {
                        killed += 1;
                    }
                } else if record.state == PersistentWorkspaceStateV1::Running
                    && record.idle_sleep_secs > 0
                    && now.saturating_sub(record.last_active_at)
                        >= i64::try_from(record.idle_sleep_secs).unwrap_or(i64::MAX)
                    && self
                        .pause_persistent_workspace_internal(
                            tenant_id,
                            record.workspace_id,
                            "gateway:idle_reaper",
                            "idle_sleep",
                        )
                        .is_ok()
                {
                    paused += 1;
                }
            }
        }
        (killed, paused)
    }

    /// AUD-P5-AIGUARD-003: Scan Kubernetes namespace for orphaned `aig-pw-*` Pods, PVCs,
    /// NetworkPolicies, and HMAC Secrets not backed by an active workspace in `self.store`.
    /// Auto-cleans dangling NetworkPolicies/Secrets with no live Pod and logs structured
    /// warnings (zero secret) for any orphaned Pods or PVCs.
    pub fn scan_and_reconcile_orphaned_k8s_resources(
        &self,
    ) -> std::result::Result<super::persistent_workspaces::K8sOrphanResourcesReport, AifmServiceError>
    {
        let Some(backend) = self.persistent_workspace_backend.get() else {
            return Ok(super::persistent_workspaces::K8sOrphanResourcesReport::default());
        };
        let mut active_ids = std::collections::HashSet::new();
        for tenant_id in self.served_tenants() {
            if let Ok(items) =
                self.store
                    .list_persistent_workspaces(self.installation_id, tenant_id, None, None)
            {
                for record in items {
                    if record.state != PersistentWorkspaceStateV1::Killed {
                        active_ids.insert(record.workspace_id);
                    }
                }
            }
        }
        let report = backend
            .scan_and_reconcile_orphans(&active_ids)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        if report.has_findings() {
            crate::observability::gateway_warn_with(
                &format!(
                    "aifm.k8s.orphan_resources_detected: orphan_pods={} orphan_pvcs={} orphan_netpols={} cleaned_netpols={} orphan_secrets={} cleaned_secrets={}",
                    report.orphan_pods.len(),
                    report.orphan_pvcs.len(),
                    report.orphan_network_policies.len(),
                    report.cleaned_network_policies.len(),
                    report.orphan_secrets.len(),
                    report.cleaned_secrets.len(),
                ),
                None,
                None,
            );
        }
        Ok(report)
    }

    fn ephemeral_sandbox_view_from_row(&self, row: &MissionOperationRow) -> EphemeralSandboxViewV1 {
        let is_awaiting_approval = row.state == MissionOperationStateV1::SuspendedForApproval
            && row.resume_operation_id.is_none()
            && !row.cancel_requested
            && !row.remove_requested;
        let ending = row.terminal
            || row.cancel_requested
            || row.remove_requested
            || row.resume_operation_id.is_some()
            || matches!(
                row.state,
                MissionOperationStateV1::Cancelled
                    | MissionOperationStateV1::Removed
                    | MissionOperationStateV1::Failed
                    | MissionOperationStateV1::Refused
            );
        let display_status = if is_awaiting_approval {
            "AWAITING_APPROVAL"
        } else if let Some(status) =
            ephemeral::cleanup_status(ending, row.resources_absent, row.cleanup_confirmed)
        {
            status
        } else if row.resumed_from_operation_id.is_some()
            || row.execution_mode.as_deref() == Some("resume")
        {
            "RESUMING"
        } else if row.state == MissionOperationStateV1::PodObserved || row.pod_name.is_some() {
            "RUNNING"
        } else {
            "PROVISIONING"
        };
        let residual_pods = u32::from(!row.resources_absent);
        EphemeralSandboxViewV1 {
            operation_id: row.operation_id,
            mission_id: row.mission_id,
            workflow: row.request.mission.workflow.clone(),
            profile: row.request.profile.clone(),
            execution_mode: row.execution_mode.clone(),
            display_status: display_status.to_owned(),
            raw_state: row.state,
            generation: row.generation,
            policy_generation: row.policy_generation,
            isolation: EphemeralSandboxIsolationV1 {
                egress_blocked: true,
                egress_policy: "default_deny".to_owned(),
                zero_secret_c14_relay: true,
                non_root_readonly_rootfs: true,
                runtime_class: self.gvisor_runtime_class_name.clone(),
                namespace: row.namespace.clone(),
                cluster_id: row.cluster_id.clone(),
            },
            residual_pods,
            terminal: row.terminal,
            cleanup_confirmed: row.cleanup_confirmed,
            resources_absent: row.resources_absent,
            quota_held: row.quota_held,
            terminal_reason: row.terminal_reason.clone(),
            revocation_reason: row.revocation_reason.clone(),
            created_at: row.created_at,
            observed_at: row.observed_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            approval_checkpoint: row.approval_checkpoint.clone(),
            resumed_from_operation_id: row.resumed_from_operation_id,
            previous_pod_uid: row.previous_pod_uid.clone(),
            pod_name: row.pod_name.clone(),
            pod_uid: row.pod_uid.clone(),
            job_name: row.job_name.clone(),
            job_uid: row.job_uid.clone(),
            data_workspace_id: row.data_workspace_id,
            data_workspace_slug: row.data_workspace_slug.clone(),
        }
    }

    pub fn list_mission_operations_scoped(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        data_workspace_filter: Option<Uuid>,
        limit: usize,
    ) -> std::result::Result<Vec<MissionObservationV1>, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if data_workspace_filter.is_some_and(|id| id.is_nil()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let now = self.clock.now_unix();
        let rows = self.store.list_mission_operations_for_tenant(
            self.installation_id,
            effective_tenant,
            data_workspace_filter,
            limit,
        )?;
        Ok(rows
            .into_iter()
            .map(|row| self.redact_observation(row.to_observation(now)))
            .collect())
    }

    pub async fn list_ephemeral_sandboxes_for_human(
        &self,
        tenant_id: Uuid,
    ) -> std::result::Result<EphemeralSandboxListResponseV1, AifmServiceError> {
        self.list_ephemeral_sandboxes_for_human_scoped(tenant_id, None)
            .await
    }

    pub async fn list_ephemeral_sandboxes_for_human_scoped(
        &self,
        tenant_id: Uuid,
        data_workspace_filter: Option<Uuid>,
    ) -> std::result::Result<EphemeralSandboxListResponseV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Ok(EphemeralSandboxListResponseV1 {
                schema_version: EPHEMERAL_SANDBOX_LIST_V1.to_owned(),
                enabled: false,
                active_count: 0,
                awaiting_approval_count: 0,
                destroyed_count: 0,
                residual_pods_total: 0,
                items: Vec::new(),
            });
        }
        let initial_rows = self.store.list_mission_operations_for_tenant(
            self.installation_id,
            tenant_id,
            data_workspace_filter,
            100,
        )?;
        // Reconcile active missions (up to 16) and any operation with pending delete/cancel
        // against K8s so live `RUNNING`/`AWAITING_APPROVAL`/`DESTROYED` states and
        // `residual_pods == 0` reflect confirmed cluster observation, never guesses.
        let mut reconciled_any = false;
        let mut live_reconcile_count = 0usize;
        let synthetic_reader = AifmMachineIdentity {
            credential_id: "human_dashboard:reconcile".to_owned(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id: self.installation_id,
            role: AifmMachineRole::Read,
            mtls_allowed_identities: Vec::new(),
        };
        for row in &initial_rows {
            let needs_cleanup_reconcile =
                (row.cancel_requested || row.remove_requested) && !row.cleanup_confirmed;
            let needs_active_reconcile = !row.terminal && live_reconcile_count < 16;
            if needs_cleanup_reconcile || needs_active_reconcile {
                if !needs_cleanup_reconcile {
                    live_reconcile_count += 1;
                }
                let _ = self
                    .get_mission_operation(
                        &synthetic_reader,
                        self.installation_id,
                        row.operation_id,
                    )
                    .await;
                reconciled_any = true;
            }
        }
        let rows = if reconciled_any {
            self.store.list_mission_operations_for_tenant(
                self.installation_id,
                tenant_id,
                data_workspace_filter,
                100,
            )?
        } else {
            initial_rows
        };
        let items: Vec<EphemeralSandboxViewV1> = rows
            .iter()
            .map(|r| self.ephemeral_sandbox_view_from_row(r))
            .collect();
        let active_count = items.iter().filter(|item| item.is_active()).count();
        let awaiting_approval_count = items
            .iter()
            .filter(|i| i.display_status == "AWAITING_APPROVAL")
            .count();
        let destroyed_count = items
            .iter()
            .filter(|i| i.display_status == "DESTROYED")
            .count();
        let residual_pods_total = items.iter().map(|i| i.residual_pods).sum();
        Ok(EphemeralSandboxListResponseV1 {
            schema_version: EPHEMERAL_SANDBOX_LIST_V1.to_owned(),
            enabled: true,
            active_count,
            awaiting_approval_count,
            destroyed_count,
            residual_pods_total,
            items,
        })
    }

    pub async fn kill_ephemeral_sandbox_for_human(
        &self,
        tenant_id: Uuid,
        operation_id: Uuid,
        actor_id: &str,
        reason: &str,
        kill_switch: &KillSwitchCoordinator,
        data_workspace_allowed: &(dyn Fn(Option<Uuid>, Option<&str>) -> bool + Sync),
    ) -> std::result::Result<EphemeralSandboxViewV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let Some(row) = self.store.get_mission_operation_for_tenant(
            self.installation_id,
            tenant_id,
            operation_id,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::NotFound));
        };
        if !data_workspace_allowed(row.data_workspace_id, row.data_workspace_slug.as_deref()) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now = self.clock.now_unix();
        let bounded_reason: String = reason.trim().chars().take(120).collect();
        let reason_final = if bounded_reason.is_empty() {
            "dashboard_emergency_kill".to_owned()
        } else {
            bounded_reason
        };
        // Immediately revoke mission permits & GuardPort evaluations before K8s deletion.
        let _ = kill_switch.activate(KillSwitchRecord {
            revocation_id: format!("eph_kill_{}", Uuid::new_v4().simple()),
            scope: KillSwitchScope::Mission {
                tenant_id: tenant_id.to_string(),
                mission_id: row.mission_id,
            },
            reason: reason_final.clone(),
            actor_id: actor_id.to_owned(),
            revoked_at_ms: now.saturating_mul(1_000).max(1),
        });
        if !row.terminal || !row.cleanup_confirmed {
            let synthetic_identity = AifmMachineIdentity {
                credential_id: format!("human_dashboard:{actor_id}"),
                principal_id: Uuid::new_v4(),
                tenant_id,
                installation_id: self.installation_id,
                role: AifmMachineRole::MissionOperator,
                mtls_allowed_identities: Vec::new(),
            };
            let req = MissionMutationRequestV1 {
                schema_version: MISSION_REMOVE_REQUEST_V1.to_owned(),
                request_id: Uuid::new_v4(),
                expected_generation: row.generation,
                job_uid: row.job_uid.clone(),
                pod_uid: row.pod_uid.clone(),
                reason: Some(reason_final),
                data_workspace_id: row.data_workspace_id,
            };
            let _ = self
                .remove_mission_operation(
                    &synthetic_identity,
                    self.installation_id,
                    operation_id,
                    req,
                )
                .await?;
            // Immediately observe confirmed cluster absence so cleanup_confirmed & residual_pods==0 seal.
            let _ = self
                .get_mission_operation(&synthetic_identity, self.installation_id, operation_id)
                .await;
        }
        let refreshed = self
            .store
            .get_mission_operation_for_tenant(self.installation_id, tenant_id, operation_id)?
            .unwrap_or(row);
        Ok(self.ephemeral_sandbox_view_from_row(&refreshed))
    }

    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    pub fn allowed_tenant_ids(&self) -> &[Uuid] {
        &self.allowed_tenant_ids
    }

    pub fn is_allowed_tenant(&self, tenant_id: Uuid) -> bool {
        !tenant_id.is_nil()
            && (tenant_id == self.tenant_id || self.allowed_tenant_ids.contains(&tenant_id))
    }

    pub fn resolve_effective_tenant(
        &self,
        identity: &AifmMachineIdentity,
        requested: Option<Uuid>,
    ) -> std::result::Result<Uuid, AifmServiceError> {
        let target = requested.unwrap_or(identity.tenant_id);
        if !self.is_allowed_tenant(target) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if identity.tenant_id != self.tenant_id && target != identity.tenant_id {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        Ok(target)
    }

    fn served_tenants(&self) -> impl Iterator<Item = Uuid> + '_ {
        std::iter::once(self.tenant_id).chain(self.allowed_tenant_ids.iter().copied())
    }

    fn require_primary_tenant(
        &self,
        identity: &AifmMachineIdentity,
    ) -> std::result::Result<(), AifmServiceError> {
        if identity.tenant_id != self.tenant_id {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        Ok(())
    }

    pub fn installation_id(&self) -> Uuid {
        self.installation_id
    }

    pub fn authenticator(&self) -> &AifmAuthenticator {
        &self.authenticator
    }

    pub fn policy_handle(&self) -> &Arc<LivePolicyHandle> {
        &self.policy_handle
    }

    pub fn store(&self) -> &AifmStore {
        &self.store
    }

    pub fn try_acquire_credential_slot(&self, credential_id: &str) -> Option<OwnedSemaphorePermit> {
        self.credential_inflight
            .get(credential_id)
            .and_then(|sem| Arc::clone(sem).try_acquire_owned().ok())
    }

    /// Emit a rate-capped (60/min) companion audit event for HTTP 401/403 refusals.
    pub fn record_auth_refusal(
        &self,
        kind: &str,
        actor_id: &str,
        method: &str,
        path: &str,
        reason: &str,
    ) {
        let now = self.clock.now_unix();
        let allowed = {
            let Ok(mut state) = self.auth_audit_rate.lock() else {
                return;
            };
            if now.saturating_sub(state.0) >= 60 {
                *state = (now, 1);
                true
            } else if state.1 < AUTH_AUDIT_MAX_PER_MINUTE {
                state.1 += 1;
                true
            } else {
                false
            }
        };
        if !allowed {
            return;
        }
        let redacted_path = self.redactor.text(path);
        let bounded_path: String = redacted_path.chars().take(256).collect();
        let redacted_reason = self.redactor.text(reason);
        let bounded_reason: String = redacted_reason.chars().take(256).collect();
        let _ = self.store.record_refusal(
            self.installation_id,
            self.tenant_id,
            actor_id,
            kind,
            &json!({
                "method": method,
                "path": bounded_path,
                "reason": bounded_reason,
            }),
            now,
        );
    }

    fn redact_observation(&self, mut obs: MissionObservationV1) -> MissionObservationV1 {
        obs.terminal_reason = obs
            .terminal_reason
            .as_deref()
            .map(|r| self.redactor.text(r));
        obs.revocation_reason = obs
            .revocation_reason
            .as_deref()
            .map(|r| self.redactor.text(r));
        obs
    }

    fn invalidate_k8s_read_cache(&self, job_name: &str) {
        if let Ok(mut cache) = self.k8s_read_cache.lock() {
            cache.remove(job_name);
        }
    }

    pub fn verify_installation_scope(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
    ) -> std::result::Result<(), AifmServiceError> {
        if identity.installation_id != path_installation_id
            || path_installation_id != self.installation_id
            || !self.is_allowed_tenant(identity.tenant_id)
        {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "SCOPE",
                &path_installation_id.to_string(),
                "installation_or_tenant_scope_mismatch",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        Ok(())
    }

    pub fn evaluate_policy_state(
        &self,
        now_unix: i64,
        refresh_observation: bool,
    ) -> std::result::Result<PolicyObservationV1, AifmServiceError> {
        let durable = self.store.active_policy_meta()?;
        let mut live = self.policy_handle.load_full();
        let replica_mismatch =
            live.generation != durable.generation || live.content_sha256 != durable.content_sha256;
        let disk_drift = if durable.source == "file" {
            match &self.watched_policy_file {
                Some(path) => match read_bounded_policy_file(path) {
                    Ok(bytes) => canonical_policy_sha256(&bytes) != live.content_sha256,
                    Err(_) => true,
                },
                None => false,
            }
        } else {
            false
        };
        let replica_divergent = replica_mismatch || disk_drift;
        self.policy_handle.set_replica_divergent(replica_divergent);
        // 11-012: Only record observed_at when an explicit durable policy
        // verification executes and confirms non-divergence.
        if refresh_observation && !replica_divergent {
            live = self.policy_handle.observe(now_unix);
        }
        let fresh = live.observed_at <= now_unix
            && now_unix.saturating_sub(live.observed_at) as u64
                <= self.policy_handle.freshness_window_seconds();
        let revision = live.revision.parse::<u64>().unwrap_or(durable.revision);
        Ok(PolicyObservationV1 {
            schema_version: POLICY_OBSERVATION_V1.into(),
            installation_id: self.installation_id,
            revision,
            content_sha256: live.content_sha256.clone(),
            policy_generation: live.generation,
            durable_policy_generation: replica_divergent.then_some(durable.generation),
            observed_at: live.observed_at,
            instance_id: live.instance_id,
            freshness_window_seconds: self.policy_handle.freshness_window_seconds(),
            fresh,
            replica_divergent,
        })
    }

    pub fn observe_policy(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
    ) -> std::result::Result<PolicyObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_observe_policy() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "GET",
                "policy-observation",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.evaluate_policy_state(self.clock.now_unix(), true)
    }

    pub fn put_policy_revision(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        path_revision: u64,
        req: PutPolicyRevisionRequestV1,
    ) -> std::result::Result<(StatusCode, PolicyRevisionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        self.require_primary_tenant(identity)?;
        if !identity.role.can_write_policy() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "PUT",
                "policy-revisions",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate(path_revision)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if req.administrator_id != identity.principal_id {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "PUT",
                "policy-revisions",
                "administrator_id_mismatch",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&req.content_base64)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if base64::engine::general_purpose::STANDARD.encode(&decoded) != req.content_base64 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        if canonical_policy_sha256(&decoded) != req.content_sha256 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let decoded_str = std::str::from_utf8(&decoded)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if let Err(reason) = Policy::parse_strict_aifm(&decoded) {
            let code = if reason.contains("privilege ceiling") {
                AifmErrorCodeV1::Forbidden
            } else {
                AifmErrorCodeV1::InvalidRequest
            };
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "policy.revision.refused",
                &json!({
                    "operation_id": req.operation_id,
                    "revision": req.revision,
                    "reason": reason,
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(code));
        }

        let now = self.clock.now_unix();
        match self.store.put_policy_revision(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            &req,
            decoded_str,
            now,
        )? {
            PutPolicyRevisionOutcome::Created(obs) => Ok((StatusCode::CREATED, obs)),
            PutPolicyRevisionOutcome::Replayed(obs) => Ok((StatusCode::OK, obs)),
        }
    }

    pub fn get_policy_revision(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        path_revision: u64,
    ) -> std::result::Result<PolicyRevisionObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        self.require_primary_tenant(identity)?;
        if !identity.role.can_read_policy_admin() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "GET",
                "policy-revisions",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if path_revision == 0 || path_revision > i64::MAX as u64 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        self.store
            .get_policy_revision(self.installation_id, path_revision, self.clock.now_unix())?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))
    }

    pub fn activate_policy(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: PolicyActivationRequestV1,
    ) -> std::result::Result<(StatusCode, PolicyActivationObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        self.require_primary_tenant(identity)?;
        if !identity.role.can_write_policy() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "policy-activations",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if req.administrator_id != identity.principal_id {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "policy-activations",
                "administrator_id_mismatch",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        // 11-001: Serialize durable activation commit + live handle swap so
        // concurrent legitimate activations can never swap out of order.
        let _activation_guard = self
            .activation_lock
            .lock()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;

        let now = self.clock.now_unix();
        let instance_id = self.policy_handle.load().instance_id;
        match self.store.activate_policy(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            instance_id,
            &req,
            now,
        )? {
            ActivatePolicyOutcome::Activated {
                observation,
                policy_json,
            } => {
                let parsed_policy = Policy::parse_strict_aifm(policy_json.as_bytes())
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                self.policy_handle.swap_active(
                    parsed_policy,
                    observation.revision.to_string(),
                    observation.policy_generation,
                    observation.content_sha256.clone(),
                    observation.activated_at,
                    now,
                    Some(self.installation_id),
                );
                Ok((StatusCode::OK, observation))
            }
            ActivatePolicyOutcome::Replayed { observation } => {
                // 11-001: NEVER call swap_active() on Replayed!
                Ok((StatusCode::OK, observation))
            }
        }
    }

    pub fn get_policy_activation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
    ) -> std::result::Result<PolicyActivationObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        self.require_primary_tenant(identity)?;
        if !identity.role.can_read_policy_admin() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "GET",
                "policy-activations",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        self.store
            .get_policy_activation(self.installation_id, operation_id, self.clock.now_unix())?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))
    }

    pub async fn submit_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: MissionOperationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "mission-operations",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if self.require_data_workspace() && req.mission.data_workspace_id.is_none() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        if req.mission.installation_id != identity.installation_id {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.scope_mismatch",
                &json!({
                    "operation_id": req.operation_id,
                    "mission_id": req.mission.mission_id,
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let effective_tenant =
            match self.resolve_effective_tenant(identity, Some(req.mission.tenant_id)) {
                Ok(tenant) => tenant,
                Err(err) => {
                    let _ = self.store.record_refusal(
                        self.installation_id,
                        self.tenant_id,
                        &identity.credential_id,
                        "mission.refused.scope_mismatch",
                        &json!({
                            "operation_id": req.operation_id,
                            "mission_id": req.mission.mission_id,
                        }),
                        self.clock.now_unix(),
                    );
                    return Err(err);
                }
            };

        let request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        // Idempotent replay check before preflight so a lost CREATE response
        // reconciles an existing Job OR re-emits CREATE if K8s confirms 404.
        if let Some(existing) =
            self.store
                .get_operation(self.installation_id, effective_tenant, req.operation_id)?
        {
            if existing.request_sha256 != request_sha256 {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
            }
            return self
                .handle_existing_mission_replay(existing, identity)
                .await;
        }

        let now = self.clock.now_unix();
        if now >= req.mission.expires_at {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.expired",
                &json!({
                    "operation_id": req.operation_id,
                    "mission_id": req.mission.mission_id,
                    "expires_at": req.mission.expires_at,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let Some(profile) = MissionResourceProfileV1::from_profile_name(&req.profile) else {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.unknown_profile",
                &json!({
                    "operation_id": req.operation_id,
                    "profile": req.profile,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        };

        let Some(image_ref) = self.allowed_images.get(&req.mission.image_digest).cloned() else {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.unapproved_image",
                &json!({
                    "operation_id": req.operation_id,
                    "image_digest": req.mission.image_digest,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        };

        let policy_obs = self.evaluate_policy_state(now, false)?;
        if policy_obs.replica_divergent
            || !policy_obs.fresh
            || self.policy_handle.load_checked().is_err()
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.policy_divergent",
                &json!({
                    "operation_id": req.operation_id,
                    "fresh": policy_obs.fresh,
                    "replica_divergent": policy_obs.replica_divergent,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::PolicyDivergent));
        }
        if policy_obs.policy_generation != req.expected_policy_generation
            || policy_obs.content_sha256 != req.mission.policy_digest
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.policy_mismatch",
                &json!({
                    "operation_id": req.operation_id,
                    "expected_policy_generation": req.expected_policy_generation,
                    "active_policy_generation": policy_obs.policy_generation,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }

        // Verify sandbox qualification (RuntimeClass gVisor + deny-all egress NetworkPolicy for J05)
        // BEFORE reserving/launching.
        let verified_rc = self
            .verify_sandbox_for_mission(
                effective_tenant,
                profile,
                req.operation_id,
                &req.profile,
                identity,
            )
            .await?;

        // Re-check expiry after async qualification verification.
        let now_after_rc = self.clock.now_unix();
        if now_after_rc >= req.mission.expires_at {
            let _ = self.store.record_refusal(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                "mission.refused.expired_after_preflight",
                &json!({ "operation_id": req.operation_id }),
                now_after_rc,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let job_name = deterministic_job_name(
            req.mission.mission_id,
            req.mission.attempt_id,
            req.mission.generation,
        );

        // Persist durable intention and enforce tenant/installation quota BEFORE K8s CREATE.
        // M183: Before rejecting on tenant or data-workspace quota saturation, reconcile any
        // held slots whose Kubernetes Jobs have already finished, expired, or disappeared (404).
        let dws_limit = self.max_active_missions_for_data_workspace(req.mission.data_workspace_id);
        let at_tenant_cap = self
            .store
            .active_quota_count(self.installation_id, effective_tenant)?
            >= self.max_active_missions;
        let at_dws_cap = match (req.mission.data_workspace_id, dws_limit) {
            (Some(dws_id), Some(limit)) => {
                self.store.active_quota_count_for_data_workspace(
                    self.installation_id,
                    effective_tenant,
                    dws_id,
                )? >= limit.min(self.max_active_missions)
            }
            _ => false,
        };
        if at_tenant_cap || at_dws_cap {
            let _ = self
                .reconcile_quota_held_missions_for_tenant(effective_tenant, &identity.credential_id)
                .await;
        }
        let reserved = match self.store.reserve_mission_operation(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            &req,
            &request_sha256,
            policy_obs.policy_generation,
            self.backend.cluster_id(),
            self.backend.namespace(),
            &job_name,
            self.max_active_missions,
            dws_limit,
            now_after_rc,
        )? {
            ReserveMissionOutcome::Existing(existing) => {
                return self
                    .handle_existing_mission_replay(existing, identity)
                    .await;
            }
            ReserveMissionOutcome::Reserved(row) => row,
        };

        self.dispatch_job_creation(reserved, profile, image_ref, verified_rc, identity)
            .await
    }

    async fn verify_sandbox_for_mission(
        &self,
        tenant_id: Uuid,
        profile: MissionResourceProfileV1,
        operation_id: Uuid,
        profile_name: &str,
        identity: &AifmMachineIdentity,
    ) -> std::result::Result<Option<RuntimeClassObservation>, AifmServiceError> {
        if profile.requires_worker_mtls_identity() && self.worker_mtls_secret_name.is_none() {
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                &identity.credential_id,
                "mission.refused.sandbox_not_qualified",
                &json!({
                    "operation_id": operation_id,
                    "profile": profile_name,
                    "reason": "missing_worker_mtls_secret_name",
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified));
        }
        // OPUS-031 (G2/G3): refuse worker-v2-web fail-closed whenever no off-pod mediator is configured.
        if profile == MissionResourceProfileV1::WorkerV2Web
            && !self.web_egress_mediator_configured()
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                &identity.credential_id,
                "mission.refused.sandbox_not_qualified",
                &json!({
                    "operation_id": operation_id,
                    "profile": profile_name,
                    "reason": "web_egress_mediator_unavailable",
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified));
        }
        // OPUS-027: worker-v2* requires the authoritative C12 origin to emit AIGUARD_C12_BASE_URL.
        if profile.is_worker_v2() && self.worker_c12_origin().is_none() {
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                &identity.credential_id,
                "mission.refused.sandbox_not_qualified",
                &json!({
                    "operation_id": operation_id,
                    "profile": profile_name,
                    "reason": "missing_c12_control_endpoint",
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified));
        }
        if profile.requires_worker_projected_token()
            && ProjectedTokenSpec::is_forbidden_k8s_api_audience_str(&self.projected_token_audience)
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                &identity.credential_id,
                "mission.refused.sandbox_not_qualified",
                &json!({
                    "operation_id": operation_id,
                    "profile": profile_name,
                    "reason": "forbidden_projected_token_audience",
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified));
        }
        self.backend
            .check_sandbox_qualified(
                profile,
                self.gvisor_runtime_class_name.as_deref(),
                self.gvisor_runtime_class_handler.as_deref(),
            )
            .await
            .map_err(|error| {
                let code = match error {
                    KubernetesJobError::SandboxNotQualified(_) => {
                        let _ = self.store.record_refusal(
                            self.installation_id,
                            tenant_id,
                            &identity.credential_id,
                            "mission.refused.sandbox_not_qualified",
                            &json!({
                                "operation_id": operation_id,
                                "profile": profile_name,
                            }),
                            self.clock.now_unix(),
                        );
                        AifmErrorCodeV1::SandboxNotQualified
                    }
                    _ => AifmErrorCodeV1::ServiceUnavailable,
                };
                AifmServiceError::new(code)
            })
    }

    async fn handle_existing_mission_replay(
        &self,
        existing: MissionOperationRow,
        identity: &AifmMachineIdentity,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        if existing.terminal && existing.job_uid.is_none() && !existing.quota_held {
            return Ok((
                StatusCode::OK,
                self.redact_observation(existing.to_observation(self.clock.now_unix())),
            ));
        }

        // 11-002 + ASTRA-008: When an exact operation_id replay finds job_uid == None
        // (prior CREATE transiently failed/timed out), NEVER re-emit CREATE if revoked,
        // cancelled, or removed; otherwise probe K8s first:
        // - Ok(Some(job)): reconcile existing Job without creating a duplicate.
        // - Ok(None) (404): Job was never created -> re-emit create_job (guarded by
        //   atomic `begin_job_create_dispatch`).
        let replay_scope_revoked = existing.revoked_at.is_some()
            || self.store.is_tenant_revoked(existing.tenant_id)?
            || self.store.is_mission_revoked(existing.mission_id)?
            || existing.data_workspace_id.is_some_and(|dws_id| {
                self.store
                    .is_data_workspace_revoked(existing.tenant_id, dws_id)
                    .unwrap_or(true)
            });
        if existing.job_uid.is_none()
            && !existing.terminal
            && !existing.cancel_requested
            && !existing.remove_requested
            && !replay_scope_revoked
            && existing.create_phase != MissionCreatePhaseV1::AbortedBeforeCreate
        {
            self.invalidate_k8s_read_cache(&existing.job_name);
            let observed = self
                .backend
                .get_job_for(MissionRequestPurpose::Mutation, &existing.job_name)
                .await
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
            if let Some(job) = observed {
                let with_job = self.store.record_job_created(
                    existing.operation_id,
                    self.installation_id,
                    existing.tenant_id,
                    &identity.credential_id,
                    &job.job_uid,
                    &job.resource_version,
                    self.clock.now_unix(),
                )?;
                let reconciled = self
                    .reconcile(
                        with_job,
                        &identity.credential_id,
                        MissionRequestPurpose::Mutation,
                        false,
                    )
                    .await?;
                return Ok((StatusCode::OK, reconciled));
            }

            let now = self.clock.now_unix();
            if now >= existing.expires_at {
                self.fail_mission_before_create(
                    &existing,
                    &identity.credential_id,
                    "mission_expired",
                )?;
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
            let Some(profile) =
                MissionResourceProfileV1::from_profile_name(&existing.request.profile)
            else {
                self.fail_mission_before_create(
                    &existing,
                    &identity.credential_id,
                    "unknown_profile",
                )?;
                return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
            };
            let Some(image_ref) = self
                .allowed_images
                .get(&existing.request.mission.image_digest)
                .cloned()
            else {
                self.fail_mission_before_create(
                    &existing,
                    &identity.credential_id,
                    "unapproved_image",
                )?;
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            };
            let policy_obs = self.evaluate_policy_state(now, false)?;
            if policy_obs.replica_divergent
                || !policy_obs.fresh
                || self.policy_handle.load_checked().is_err()
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::PolicyDivergent));
            }
            if policy_obs.policy_generation != existing.request.expected_policy_generation
                || policy_obs.content_sha256 != existing.request.mission.policy_digest
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
            }
            let verified_rc = self
                .verify_sandbox_for_mission(
                    existing.tenant_id,
                    profile,
                    existing.operation_id,
                    &existing.request.profile,
                    identity,
                )
                .await?;
            return self
                .dispatch_job_creation(existing, profile, image_ref, verified_rc, identity)
                .await;
        }

        let reconciled = self
            .reconcile(
                existing,
                &identity.credential_id,
                MissionRequestPurpose::Mutation,
                false,
            )
            .await?;
        Ok((StatusCode::OK, reconciled))
    }

    async fn dispatch_job_creation(
        &self,
        reserved: MissionOperationRow,
        profile: MissionResourceProfileV1,
        image_ref: String,
        verified_rc: Option<RuntimeClassObservation>,
        identity: &AifmMachineIdentity,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.invalidate_k8s_read_cache(&reserved.job_name);
        // 11-011 & worker-v2: Project a short-lived AIFM ServiceAccount token
        // ONLY for `bootstrap-abc-v1` (initContainer only) and `worker-v2*`
        // (read-only mount in main `worker` container for dynamic per-POST re-read).
        let projected_token = (profile.requires_bootstrap_projected_token()
            || profile.requires_worker_projected_token())
        .then(|| ProjectedTokenSpec {
            volume_name: "identite-aifm".into(),
            mount_path: "/run/aifm/identity".into(),
            path: "token".into(),
            audience: self.projected_token_audience.clone(),
            expiration_seconds: self.projected_token_expiration_seconds,
        });

        let worker_mtls_identity = if profile.requires_worker_mtls_identity() {
            let secret_name = self
                .worker_mtls_secret_name
                .clone()
                .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified))?;
            Some(WorkerMtlsIdentitySpec {
                volume_name: "identite-mtls-worker".into(),
                secret_name,
                mount_path: "/run/aifm/mtls".into(),
            })
        } else {
            None
        };

        let resume_context = match (
            &reserved.resumed_from_operation_id,
            &reserved.approval_checkpoint,
        ) {
            (Some(from_op), Some(ckpt)) => Some(JobResumeContextV1 {
                resumed_from_operation_id: *from_op,
                approval_request_id: ckpt.approval_request_id.clone(),
                checkpoint_sha256: ckpt.checkpoint_sha256.clone(),
                checkpoint_generation: ckpt.checkpoint_generation,
                previous_pod_uid: reserved
                    .previous_pod_uid
                    .clone()
                    .or_else(|| ckpt.pod1_uid.clone()),
            }),
            _ => None,
        };

        let worker_launch = match profile.is_worker_v2() {
            false => None,
            true => {
                let (host, port) = self
                    .worker_c12_origin()
                    .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified))?;
                Some(WorkerLaunchContextV1::from_c12_endpoint(
                    &host,
                    port,
                    &reserved.request.mission.policy_digest,
                ))
            }
        };

        let web_egress_proxy_url = if profile == MissionResourceProfileV1::WorkerV2Web {
            Some(
                self.web_egress_mediator_proxy_url()
                    .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified))?,
            )
        } else {
            None
        };

        let spec = JobLaunchSpec {
            cluster_id: self.backend.cluster_id().to_owned(),
            namespace: self.backend.namespace().to_owned(),
            job_name: reserved.job_name.clone(),
            mission_id: reserved.request.mission.mission_id,
            attempt_id: reserved.request.mission.attempt_id,
            operation_id: reserved.operation_id,
            generation: reserved.request.mission.generation,
            installation_id: self.installation_id,
            tenant_id: reserved.tenant_id,
            image: image_ref,
            service_account_name: self.worker_service_account.clone(),
            profile,
            runtime_class_name: verified_rc.as_ref().map(|rc| rc.name.clone()),
            runtime_class_handler: verified_rc.as_ref().map(|rc| rc.handler.clone()),
            projected_token,
            worker_mtls_identity,
            active_deadline_seconds: profile.active_deadline_seconds(),
            resume_context,
            data_workspace_id: reserved.data_workspace_id,
            data_workspace_slug: reserved.data_workspace_slug.clone(),
            worker_launch,
            web_egress_proxy_url,
        };

        // ASTRA-008: Atomic pre-dispatch arbitration under BEGIN IMMEDIATE (zero network
        // I/O inside the transaction). If revocation/cancel/remove won first, finalize
        // `AbortedBeforeCreate` without emitting CREATE; otherwise mark `InFlight` durably
        // BEFORE sending CREATE so concurrent kill-switch/remove cannot free quota early.
        let in_flight = match self.store.begin_job_create_dispatch(
            reserved.operation_id,
            self.installation_id,
            reserved.tenant_id,
            &identity.credential_id,
            self.clock.now_unix(),
        )? {
            BeginJobCreateOutcome::AbortedBeforeCreate(_) => {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
            }
            BeginJobCreateOutcome::Proceed(row) => row,
        };

        match self.backend.create_job(&spec).await {
            Ok(observed_job) => {
                let mut with_job = self.store.record_job_created(
                    in_flight.operation_id,
                    self.installation_id,
                    in_flight.tenant_id,
                    &identity.credential_id,
                    &observed_job.job_uid,
                    &observed_job.resource_version,
                    self.clock.now_unix(),
                )?;
                // Post-create race guard: if a concurrent kill-switch (tenant, mission, or
                // data workspace) or /cancel|/remove ran while `create_job` was in flight,
                // immediately compensate by deleting the newly created Job by UID so no
                // orphan Pod can survive. If compensation fails transiently, preserve
                // `job_uid`, `cleanup_confirmed = false`, and `quota_held = true` in the
                // pending kill-switch queue for restart reconciliation.
                let raced_revoked = with_job.cancel_requested
                    || with_job.remove_requested
                    || with_job.revoked_at.is_some()
                    || with_job.last_request_action == "suspend_for_approval"
                    || with_job.terminal
                    || self.store.is_mission_revoked(with_job.mission_id)?
                    || self.store.is_tenant_revoked(with_job.tenant_id)?
                    || with_job.data_workspace_id.is_some_and(|dws_id| {
                        self.store
                            .is_data_workspace_revoked(with_job.tenant_id, dws_id)
                            .unwrap_or(true)
                    });
                if raced_revoked {
                    self.invalidate_k8s_read_cache(&with_job.job_name);
                    if let Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) = self
                        .backend
                        .delete_job_with_uid(&with_job.job_name, &observed_job.job_uid)
                        .await
                        && self
                            .store
                            .mark_delete_accepted(
                                with_job.operation_id,
                                self.installation_id,
                                with_job.tenant_id,
                                &identity.credential_id,
                                self.clock.now_unix(),
                            )
                            .unwrap_or(false)
                    {
                        with_job.delete_accepted = true;
                        let _ = self
                            .reconcile(
                                with_job,
                                &identity.credential_id,
                                MissionRequestPurpose::Mutation,
                                false,
                            )
                            .await;
                    }
                    return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
                }
                let reconciled = self
                    .reconcile(
                        with_job,
                        &identity.credential_id,
                        MissionRequestPurpose::Mutation,
                        false,
                    )
                    .await?;
                Ok((StatusCode::ACCEPTED, reconciled))
            }
            Err(KubernetesJobError::AlreadyExists) => {
                let row_tenant_id = in_flight.tenant_id;
                let reconciled = self
                    .reconcile(
                        in_flight,
                        &identity.credential_id,
                        MissionRequestPurpose::Mutation,
                        false,
                    )
                    .await?;
                if let Some(mut current) = self.store.get_operation(
                    self.installation_id,
                    row_tenant_id,
                    reserved.operation_id,
                )? {
                    let raced_revoked = current.cancel_requested
                        || current.remove_requested
                        || current.revoked_at.is_some()
                        || current.terminal
                        || self.store.is_mission_revoked(current.mission_id)?
                        || self.store.is_tenant_revoked(current.tenant_id)?
                        || current.data_workspace_id.is_some_and(|dws_id| {
                            self.store
                                .is_data_workspace_revoked(current.tenant_id, dws_id)
                                .unwrap_or(true)
                        });
                    if raced_revoked && let Some(job_uid) = current.job_uid.clone() {
                        self.invalidate_k8s_read_cache(&current.job_name);
                        if let Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) =
                            self.backend
                                .delete_job_with_uid(&current.job_name, &job_uid)
                                .await
                            && self
                                .store
                                .mark_delete_accepted(
                                    current.operation_id,
                                    self.installation_id,
                                    current.tenant_id,
                                    &identity.credential_id,
                                    self.clock.now_unix(),
                                )
                                .unwrap_or(false)
                        {
                            current.delete_accepted = true;
                            let _ = self
                                .reconcile(
                                    current,
                                    &identity.credential_id,
                                    MissionRequestPurpose::Mutation,
                                    false,
                                )
                                .await;
                        }
                        return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
                    }
                }
                Ok((StatusCode::ACCEPTED, reconciled))
            }
            Err(KubernetesJobError::SandboxNotQualified(_)) => {
                self.fail_mission_before_create(
                    &in_flight,
                    &identity.credential_id,
                    "sandbox_not_qualified",
                )?;
                Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified))
            }
            Err(KubernetesJobError::InvalidSpec(_)) => {
                self.fail_mission_before_create(
                    &in_flight,
                    &identity.credential_id,
                    "invalid_job_spec",
                )?;
                Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))
            }
            Err(KubernetesJobError::Transport(KubernetesError::ApiRejected(status)))
                if (400..=499).contains(&status) && !matches!(status, 408 | 409 | 429) =>
            {
                // 11-002: Definitive K8s 4xx refusal during CREATE -> mark terminal
                // `failed` and release held quota immediately so mission_id can be retried.
                self.fail_mission_before_create(
                    &in_flight,
                    &identity.credential_id,
                    &format!("k8s_create_rejected_{status}"),
                )?;
                let code = if status == 403 {
                    AifmErrorCodeV1::Forbidden
                } else {
                    AifmErrorCodeV1::InvalidRequest
                };
                Err(AifmServiceError::new(code))
            }
            Err(KubernetesJobError::Transport(KubernetesError::ApiRejected(_))) => {
                // Explicit HTTP transient rejection (5xx/408/429) where Kubernetes rejected
                // the CREATE request before admission: mark `ApiRejectedTransient` so an
                // explicit operator `/remove` after confirmed 404 can still clear the row,
                // while preserving retryable replay semantics.
                let _ = self.store.mark_job_create_phase(
                    in_flight.operation_id,
                    self.installation_id,
                    in_flight.tenant_id,
                    MissionCreatePhaseV1::ApiRejectedTransient,
                    self.clock.now_unix(),
                );
                Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))
            }
            Err(_) => {
                // Lost CREATE response or transport timeout: keep `create_phase = InFlight`
                // and `quota_held = true` so neither kill-switch nor reconcile can declare
                // absence until Kubernetes resolves or an operator reconciles.
                Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))
            }
        }
    }

    fn fail_mission_before_create(
        &self,
        row: &MissionOperationRow,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<(), AifmServiceError> {
        let now = self.clock.now_unix();
        self.store.mark_job_create_phase(
            row.operation_id,
            self.installation_id,
            row.tenant_id,
            MissionCreatePhaseV1::RejectedBeforeCreate,
            now,
        )?;
        self.store
            .apply_reconciled_observation(ReconciledMissionUpdate {
                operation_id: row.operation_id,
                installation_id: self.installation_id,
                tenant_id: row.tenant_id,
                actor_id: actor_id.to_owned(),
                now_unix: now,
                state: MissionOperationStateV1::Failed,
                accepted: false,
                job_uid: None,
                job_resource_version: None,
                pod_name: None,
                pod_uid: None,
                pod_replacement_detected: false,
                identity: None,
                terminal: true,
                terminal_reason: Some(reason.to_owned()),
                resources_absent: true,
                cleanup_confirmed: true,
                revocation_reason: Some(reason.to_owned()),
                revoked_at: Some(now),
                quota_held: false,
                audit_kind: Some("mission.create.failed".into()),
                audit_payload: json!({
                    "operation_id": row.operation_id,
                    "mission_id": row.mission_id,
                    "attempt_id": row.request.mission.attempt_id,
                    "reason": reason,
                }),
            })?;
        Ok(())
    }

    pub async fn get_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
    ) -> std::result::Result<MissionObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "GET",
                "mission-operations",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let row = self
            .store
            .get_operation(self.installation_id, effective_tenant, operation_id)?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        self.reconcile_operation_row(row, &identity.credential_id, true)
            .await
    }

    pub async fn observe_mission_admission(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        mission_id: Uuid,
    ) -> std::result::Result<MissionAdmissionViewV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "GET",
                "missions/admission",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if mission_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let row = self
            .store
            .get_operation_by_mission(self.installation_id, effective_tenant, mission_id)?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        let mut obs = self
            .reconcile_operation_row(row, &identity.credential_id, true)
            .await?;
        // Re-check expiry after async K8s observation so an expired mission is
        // never returned as accepted.
        let now = self.clock.now_unix();
        if now >= obs.mission.expires_at {
            obs.accepted = false;
            if obs.revocation_reason.is_none() {
                obs.revocation_reason = Some("mission_expired".into());
                obs.revoked_at = Some(now);
            }
        }
        Ok(MissionAdmissionViewV1::from(self.redact_observation(obs)))
    }

    pub async fn cancel_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.mutate_mission_operation(
            identity,
            path_installation_id,
            operation_id,
            "cancel",
            MISSION_CANCEL_REQUEST_V1,
            req,
        )
        .await
    }

    pub async fn remove_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.mutate_mission_operation(
            identity,
            path_installation_id,
            operation_id,
            "remove",
            MISSION_REMOVE_REQUEST_V1,
            req,
        )
        .await
    }

    async fn mutate_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        action: &str,
        expected_schema: &str,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                action,
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        req.validate(expected_schema, operation_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        if let Some(existing) =
            self.store
                .get_operation(self.installation_id, effective_tenant, operation_id)?
        {
            self.verify_data_workspace_scope(existing.data_workspace_id, req.data_workspace_id)?;
        }
        let request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        let now = self.clock.now_unix();
        let (replayed, mut row) = match self.store.record_mission_mutation(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            operation_id,
            action,
            &req,
            &request_sha256,
            now,
        )? {
            RecordMutationOutcome::Recorded(row) => (false, row),
            RecordMutationOutcome::Replayed(row) => (true, row),
        };

        self.invalidate_k8s_read_cache(&row.job_name);

        // 11-005: If job_uid is still unrecorded (lost CREATE response), look it up
        // and NEVER swallow get_job errors! Propagate failures as 503 retryable.
        if row.job_uid.is_none() {
            match self
                .backend
                .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                .await
            {
                Ok(Some(job)) => {
                    row = self.store.record_job_created(
                        row.operation_id,
                        self.installation_id,
                        effective_tenant,
                        &identity.credential_id,
                        &job.job_uid,
                        &job.resource_version,
                        self.clock.now_unix(),
                    )?;
                }
                Ok(None) => {
                    // Explicit K8s 404 NotFound confirms no Job exists.
                }
                Err(_) => {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable));
                }
            }
        }

        if let Some(job_uid) = row.job_uid.clone() {
            match self
                .backend
                .delete_job_with_uid(&row.job_name, &job_uid)
                .await
            {
                Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) => {
                    self.store.mark_delete_accepted(
                        operation_id,
                        self.installation_id,
                        effective_tenant,
                        &identity.credential_id,
                        self.clock.now_unix(),
                    )?;
                }
                Ok(DeleteJobOutcome::PreconditionConflict) => {
                    // 11-013: Re-read Job and Pods for the original job_uid. If a
                    // foreign Job with a different UID now holds the name AND zero
                    // Pods belong to the original job_uid, confirm cleanup & release
                    // quota without deleting the foreign recreated Job.
                    let current_job = self
                        .backend
                        .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_pods = self
                        .backend
                        .observe_job_pods_for(
                            MissionRequestPurpose::Mutation,
                            &row.job_name,
                            &job_uid,
                        )
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_job_gone = current_job
                        .as_ref()
                        .is_none_or(|observed| observed.job_uid != job_uid);
                    if orig_job_gone && orig_pods.is_empty() {
                        let confirm_now = self.clock.now_unix();
                        self.store.mark_delete_accepted(
                            operation_id,
                            self.installation_id,
                            effective_tenant,
                            &identity.credential_id,
                            confirm_now,
                        )?;
                        if row.remove_requested {
                            row = self.store.apply_reconciled_observation(
                                ReconciledMissionUpdate {
                                    operation_id: row.operation_id,
                                    installation_id: self.installation_id,
                                    tenant_id: effective_tenant,
                                    actor_id: identity.credential_id.clone(),
                                    now_unix: confirm_now,
                                    state: MissionOperationStateV1::Removed,
                                    accepted: false,
                                    job_uid: Some(job_uid.clone()),
                                    job_resource_version: row.job_resource_version.clone(),
                                    pod_name: row.pod_name.clone(),
                                    pod_uid: row.pod_uid.clone(),
                                    pod_replacement_detected: row.pod_replacement_detected,
                                    identity: row.identity.clone(),
                                    terminal: true,
                                    terminal_reason: row
                                        .terminal_reason
                                        .clone()
                                        .or_else(|| Some("removed_after_uid_recreation".into())),
                                    resources_absent: true,
                                    cleanup_confirmed: true,
                                    revocation_reason: row
                                        .revocation_reason
                                        .clone()
                                        .or_else(|| Some("removed_by_operator".into())),
                                    revoked_at: row.revoked_at.or(Some(confirm_now)),
                                    quota_held: false,
                                    audit_kind: Some("mission.removed".into()),
                                    audit_payload: json!({
                                        "operation_id": row.operation_id,
                                        "mission_id": row.mission_id,
                                        "job_uid": job_uid,
                                        "observed_foreign_job_uid": current_job.map(|j| j.job_uid),
                                        "resources_absent": true,
                                        "cleanup_confirmed": true,
                                    }),
                                },
                            )?;
                        }
                    } else {
                        let _ = self.store.record_refusal(
                            self.installation_id,
                            effective_tenant,
                            &identity.credential_id,
                            "mission.delete.uid_conflict",
                            &json!({
                                "operation_id": operation_id,
                                "job_name": row.job_name,
                                "expected_job_uid": job_uid,
                                "lingering_owned_pods": orig_pods.len(),
                            }),
                            self.clock.now_unix(),
                        );
                        return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
                    }
                }
                Err(_) => {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable));
                }
            }
        } else {
            // Explicit K8s 404 NotFound confirmed no Job exists at all.
            self.store.mark_delete_accepted(
                operation_id,
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                self.clock.now_unix(),
            )?;
        }

        // Return accepted mutation acknowledgement; caller reads GET
        // /mission-operations/{operation_id} to observe confirmed terminal and
        // resource absence (consistent with GuardClient._operation_result).
        let mut obs = self.redact_observation(row.to_observation(self.clock.now_unix()));
        obs.state = MissionOperationStateV1::Accepted;
        obs.accepted = false;
        let status = if replayed {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        };
        Ok((status, obs))
    }

    /// Transition an active mission attempt into `SUSPENDED_FOR_APPROVAL` (`HREQ-28`),
    /// immediately stop and confirm destruction of Pod 1 / Job 1, release the tenant's
    /// active mission quota slot, and persist the durable checkpoint reference.
    pub async fn suspend_mission_for_approval(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        req: MissionSuspendForApprovalRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "suspend_for_approval",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        req.validate(operation_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        if let Some(existing) =
            self.store
                .get_operation(self.installation_id, effective_tenant, operation_id)?
        {
            self.verify_data_workspace_scope(existing.data_workspace_id, req.data_workspace_id)?;
        }
        let request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        let now = self.clock.now_unix();
        let (replayed, mut row) = match self.store.record_suspend_for_approval_request(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            operation_id,
            &req,
            &request_sha256,
            now,
        )? {
            RecordMutationOutcome::Recorded(row) => (false, row),
            RecordMutationOutcome::Replayed(row) => (true, row),
        };

        if row.state == MissionOperationStateV1::SuspendedForApproval
            && row.cleanup_confirmed
            && row.resources_absent
            && !row.quota_held
        {
            return Ok((
                StatusCode::OK,
                self.redact_observation(row.to_observation(self.clock.now_unix())),
            ));
        }

        self.invalidate_k8s_read_cache(&row.job_name);

        if row.job_uid.is_none() {
            match self
                .backend
                .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                .await
            {
                Ok(Some(job)) => {
                    row = self.store.record_job_created(
                        row.operation_id,
                        self.installation_id,
                        effective_tenant,
                        &identity.credential_id,
                        &job.job_uid,
                        &job.resource_version,
                        self.clock.now_unix(),
                    )?;
                }
                Ok(None) => {}
                Err(_) => {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable));
                }
            }
        }

        // Capture Pod 1 UID before deleting Job 1 if it has not been observed yet,
        // ensuring HREQ-28 `pod2_uid != pod1_uid` cannot be bypassed on early suspend.
        if row.pod_uid.is_none()
            && let Some(job_uid) = row.job_uid.clone()
            && let Ok(pods) = self
                .backend
                .observe_job_pods_for(MissionRequestPurpose::Mutation, &row.job_name, &job_uid)
                .await
            && let Some(pod) = pods.first()
            && let Ok(updated) = self.store.record_observed_pod_uid_if_missing(
                row.operation_id,
                self.installation_id,
                effective_tenant,
                &pod.pod_name,
                &pod.pod_uid,
            )
        {
            row = updated;
        }

        let absence_confirmed = if let Some(job_uid) = row.job_uid.clone() {
            match self
                .backend
                .delete_job_with_uid(&row.job_name, &job_uid)
                .await
            {
                Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) => {
                    self.store.mark_delete_accepted(
                        operation_id,
                        self.installation_id,
                        effective_tenant,
                        &identity.credential_id,
                        self.clock.now_unix(),
                    )?;
                    let current_job = self
                        .backend
                        .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_pods = self
                        .backend
                        .observe_job_pods_for(
                            MissionRequestPurpose::Mutation,
                            &row.job_name,
                            &job_uid,
                        )
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_job_gone = current_job
                        .as_ref()
                        .is_none_or(|observed| observed.job_uid != job_uid);
                    orig_job_gone && orig_pods.is_empty()
                }
                Ok(DeleteJobOutcome::PreconditionConflict) => {
                    let current_job = self
                        .backend
                        .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_pods = self
                        .backend
                        .observe_job_pods_for(
                            MissionRequestPurpose::Mutation,
                            &row.job_name,
                            &job_uid,
                        )
                        .await
                        .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
                    let orig_job_gone = current_job
                        .as_ref()
                        .is_none_or(|observed| observed.job_uid != job_uid);
                    if orig_job_gone && orig_pods.is_empty() {
                        true
                    } else {
                        return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
                    }
                }
                Err(_) => {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable));
                }
            }
        } else {
            // CDX-GUARD-010: When `job_uid` is still unknown (submission may still be in-flight
            // or lost-CREATE unresolved), a transient K8s 404 MUST NOT be treated as confirmed
            // Pod 1 destruction and MUST NOT release tenant quota prematurely. Keep `quota_held=1`
            // and return 202 ACCEPTED until reconciliation confirms a UID or terminal state.
            false
        };

        if absence_confirmed {
            let confirmed = self.store.confirm_suspended_for_approval(
                operation_id,
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                self.clock.now_unix(),
            )?;
            return Ok((
                StatusCode::OK,
                self.redact_observation(confirmed.to_observation(self.clock.now_unix())),
            ));
        }

        let mut obs = self.redact_observation(row.to_observation(self.clock.now_unix()));
        obs.state = MissionOperationStateV1::Accepted;
        obs.accepted = false;
        let status = if replayed {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        };
        Ok((status, obs))
    }

    /// Resume a `SUSPENDED_FOR_APPROVAL` mission on a brand-new ephemeral Pod 2
    /// (`unleash worker resume`), verifying non-revocation, non-expiration, exact
    /// approval digest & checkpoint equality, acquiring a fresh quota slot, and
    /// enforcing at-most-once resume idempotency and `pod2_uid != pod1_uid`.
    pub async fn resume_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        suspended_operation_id: Uuid,
        req: MissionResumeRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            self.record_auth_refusal(
                "auth.refused.forbidden",
                &identity.credential_id,
                "POST",
                "resume",
                "role_forbidden",
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if suspended_operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        req.validate(suspended_operation_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let resume_request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        // Fast idempotent replay check on `resume_operation_id`.
        if let Some(existing_op2) = self.store.get_operation(
            self.installation_id,
            effective_tenant,
            req.resume_operation_id,
        )? {
            if existing_op2.resumed_from_operation_id != Some(suspended_operation_id)
                || existing_op2.request_sha256 != resume_request_sha256
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
            }
            return self
                .handle_existing_mission_replay(existing_op2, identity)
                .await;
        }

        let op1 = self
            .store
            .get_operation(
                self.installation_id,
                effective_tenant,
                suspended_operation_id,
            )?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        self.verify_data_workspace_scope(op1.data_workspace_id, req.data_workspace_id)?;
        if let Some(dws_id) = op1.data_workspace_id
            && self
                .store
                .is_data_workspace_revoked(effective_tenant, dws_id)?
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }

        let now = self.clock.now_unix();
        if self.store.is_mission_revoked(op1.mission_id)?
            || op1.revoked_at.is_some()
            || op1.cancel_requested
            || op1.remove_requested
            || op1.terminal
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        if op1.state != MissionOperationStateV1::SuspendedForApproval
            || !op1.cleanup_confirmed
            || !op1.resources_absent
            || op1.quota_held
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        if now >= req.expires_at {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let Some(profile) = MissionResourceProfileV1::from_profile_name(&op1.request.profile)
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        };
        let Some(image_ref) = self
            .allowed_images
            .get(&op1.request.mission.image_digest)
            .cloned()
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        };

        let policy_obs = self.evaluate_policy_state(now, false)?;
        if policy_obs.replica_divergent
            || !policy_obs.fresh
            || self.policy_handle.load_checked().is_err()
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::PolicyDivergent));
        }
        if policy_obs.policy_generation != req.expected_policy_generation
            || policy_obs.content_sha256 != req.policy_digest
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }

        let verified_rc = self
            .verify_sandbox_for_mission(
                effective_tenant,
                profile,
                req.resume_operation_id,
                &op1.request.profile,
                identity,
            )
            .await?;

        let now_after_rc = self.clock.now_unix();
        if now_after_rc >= req.expires_at {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let next_generation = op1
            .generation
            .checked_add(1)
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let job_name =
            deterministic_job_name(op1.mission_id, req.resume_attempt_id, next_generation);

        let dws_limit = self.max_active_missions_for_data_workspace(op1.data_workspace_id);
        let at_tenant_cap = self
            .store
            .active_quota_count(self.installation_id, effective_tenant)?
            >= self.max_active_missions;
        let at_dws_cap = match (op1.data_workspace_id, dws_limit) {
            (Some(dws_id), Some(limit)) => {
                self.store.active_quota_count_for_data_workspace(
                    self.installation_id,
                    effective_tenant,
                    dws_id,
                )? >= limit.min(self.max_active_missions)
            }
            _ => false,
        };
        if at_tenant_cap || at_dws_cap {
            let _ = self
                .reconcile_quota_held_missions_for_tenant(effective_tenant, &identity.credential_id)
                .await;
        }
        let reserved_op2 = match self.store.reserve_mission_resume(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            suspended_operation_id,
            &req,
            &resume_request_sha256,
            policy_obs.policy_generation,
            self.backend.cluster_id(),
            self.backend.namespace(),
            &job_name,
            self.max_active_missions,
            dws_limit,
            now_after_rc,
        )? {
            ReserveMissionOutcome::Existing(existing) => {
                return self
                    .handle_existing_mission_replay(existing, identity)
                    .await;
            }
            ReserveMissionOutcome::Reserved(row) => row,
        };

        self.dispatch_job_creation(reserved_op2, profile, image_ref, verified_rc, identity)
            .await
    }

    /// Hydrate durable AIFM revocations, mission bindings, and suspended/cancelled
    /// Pod 1 egress revocations into `KillSwitchCoordinator` on cold gateway startup.
    pub fn hydrate_kill_switch(
        &self,
        kill_switch: &crate::guard_v1::kill_switch::KillSwitchCoordinator,
    ) -> std::result::Result<(), AifmServiceError> {
        self.store
            .hydrate_kill_switch(kill_switch)
            .map_err(AifmServiceError::from)
    }

    /// Look up `(mission_id, pod_uid, cancel_or_suspend_recorded)` for an operation
    /// so HTTP handlers can activate the live kill-switch even if Kubernetes deletion
    /// transiently returns `503 ServiceUnavailable`.
    pub fn lookup_operation_kill_switch_target(
        &self,
        operation_id: Uuid,
    ) -> Option<(Uuid, Option<String>, bool)> {
        self.lookup_operation_kill_switch_target_for_tenant(operation_id, self.tenant_id)
    }

    pub fn lookup_operation_kill_switch_target_for_tenant(
        &self,
        operation_id: Uuid,
        tenant_id: Uuid,
    ) -> Option<(Uuid, Option<String>, bool)> {
        if !self.is_allowed_tenant(tenant_id) {
            return None;
        }
        let row = self
            .store
            .get_operation(self.installation_id, tenant_id, operation_id)
            .ok()??;
        let pod_uid = row
            .approval_checkpoint
            .as_ref()
            .and_then(|c| c.pod1_uid.clone())
            .or(row.pod_uid);
        let mutated = row.cancel_requested
            || row.remove_requested
            || row.approval_checkpoint.is_some()
            || row.revoked_at.is_some();
        Some((row.mission_id, pod_uid, mutated))
    }

    /// Live callback invoked synchronously by `KillSwitchCoordinator::register_callback`
    /// whenever a revocation fires, ensuring bound warm-pool pods are marked for
    /// immediate destruction even for revocations triggered outside HTTP MissionOperator.
    pub fn on_kill_switch_record(&self, record: &KillSwitchRecord) {
        let now_unix = self.clock.now_unix();
        let target_tenant = |raw: &str| {
            Uuid::parse_str(raw)
                .ok()
                .filter(|id| self.is_allowed_tenant(*id))
        };
        if let KillSwitchScope::Tenant { tenant_id } = &record.scope
            && let Some(tenant) = target_tenant(tenant_id)
        {
            let _ = self
                .store
                .revoke_all_tenant_workspace_ui_sessions(tenant, now_unix);
            // Broadcast strictly per workspace owned by `tenant` (never `Uuid::nil()` wildcard,
            // which would terminate sibling tenants' live UI proxy streams).
            if let Ok(workspaces) =
                self.store
                    .list_persistent_workspaces(self.installation_id, tenant, None, None)
            {
                for ws in workspaces {
                    let _ = self
                        .workspace_ui_revocations
                        .send((ws.workspace_id, u64::MAX));
                }
            }
        } else if let KillSwitchScope::DataWorkspace {
            tenant_id,
            data_workspace_id,
        } = &record.scope
            && let Some(tenant) = target_tenant(tenant_id)
        {
            let _ = self.store.revoke_data_workspace_ui_sessions_only(
                tenant,
                *data_workspace_id,
                now_unix,
            );
            if let Ok(workspaces) = self.store.list_persistent_workspaces(
                self.installation_id,
                tenant,
                None,
                Some(*data_workspace_id),
            ) {
                for ws in workspaces {
                    let _ = self
                        .workspace_ui_revocations
                        .send((ws.workspace_id, u64::MAX));
                }
            }
        }
        let Some(wp) = self.warm_pool.get() else {
            return;
        };
        let now_ms = now_unix.saturating_mul(1_000).max(1);
        let (tenant, res) = match &record.scope {
            KillSwitchScope::Tenant { tenant_id } => match target_tenant(tenant_id) {
                Some(t) => (t, wp.terminate_pods_for_tenant(t, now_ms)),
                None => return,
            },
            KillSwitchScope::Mission {
                tenant_id,
                mission_id,
            } => match target_tenant(tenant_id) {
                Some(t) => (t, wp.terminate_pods_for_mission(t, *mission_id, now_ms)),
                None => return,
            },
            KillSwitchScope::WorkerEgress {
                tenant_id,
                worker_id,
                ..
            } if !worker_id.is_empty() => match target_tenant(tenant_id) {
                Some(t) => (
                    t,
                    wp.terminate_pod_by_uid(t, worker_id, now_ms)
                        .map(|_| Vec::new()),
                ),
                None => return,
            },
            _ => return,
        };
        if let Err(err) = res {
            let tenant_str = tenant.to_string();
            crate::observability::gateway_warn_with(
                &format!(
                    "warm-pool pod termination failed on live kill-switch callback for tenant={} revocation_id={}",
                    tenant, record.revocation_id
                ),
                Some(&tenant_str),
                record.scope.data_workspace_id(),
            );
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant,
                &record.actor_id,
                "warm_pool.termination_failed",
                &json!({
                    "revocation_id": record.revocation_id,
                    "error": err.to_string(),
                }),
                now_unix,
            );
        }
    }

    /// Real kill-switch handler: durably revokes `mission_id`, actively stops and
    /// deletes any live Kubernetes Job/Pod for that mission, and confirms absence.
    pub async fn kill_switch_revoke_mission(
        &self,
        mission_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        self.kill_switch_revoke_mission_for_tenant(
            self.tenant_id,
            mission_id,
            revocation_id,
            actor_id,
            reason,
        )
        .await
    }

    pub async fn kill_switch_revoke_mission_for_tenant(
        &self,
        tenant_id: Uuid,
        mission_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now = self.clock.now_unix();
        let mut warm_pool_term_failed = false;
        if let Some(wp) = self.warm_pool.get()
            && let Err(err) = wp.terminate_pods_for_mission(
                tenant_id,
                mission_id,
                now.saturating_mul(1_000).max(1),
            )
        {
            warm_pool_term_failed = true;
            let tenant_str = tenant_id.to_string();
            crate::observability::gateway_warn_with(
                &format!(
                    "warm-pool pod termination failed during mission kill-switch for tenant={} mission_id={} revocation_id={}",
                    tenant_id, mission_id, revocation_id
                ),
                Some(&tenant_str),
                None,
            );
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                actor_id,
                "warm_pool.termination_failed",
                &json!({
                    "mission_id": mission_id,
                    "revocation_id": revocation_id,
                    "error": err.to_string(),
                }),
                now,
            );
        }
        let affected = self.store.record_kill_switch_revocation_for_mission(
            self.installation_id,
            tenant_id,
            mission_id,
            revocation_id,
            actor_id,
            reason,
            now,
        )?;
        let mut report = self
            .kill_switch_delete_operations(vec![mission_id], affected, actor_id)
            .await?;
        if warm_pool_term_failed {
            report.cleanup_confirmed = false;
        }
        Ok(report)
    }

    /// Real kill-switch handler for a tenant-scoped revocation: durably revokes
    /// every active/suspended mission in this installation and actively stops &
    /// deletes every live Kubernetes Job/Pod.
    pub async fn kill_switch_revoke_all_active(
        &self,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        self.kill_switch_revoke_all_active_for_tenant(
            self.tenant_id,
            revocation_id,
            actor_id,
            reason,
        )
        .await
    }

    pub async fn kill_switch_revoke_all_active_for_tenant(
        &self,
        tenant_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now = self.clock.now_unix();
        let mut warm_pool_term_failed = false;
        if let Some(wp) = self.warm_pool.get()
            && let Err(err) =
                wp.terminate_pods_for_tenant(tenant_id, now.saturating_mul(1_000).max(1))
        {
            warm_pool_term_failed = true;
            let tenant_str = tenant_id.to_string();
            crate::observability::gateway_warn_with(
                &format!(
                    "warm-pool pod termination failed during tenant kill-switch for tenant={} revocation_id={}",
                    tenant_id, revocation_id
                ),
                Some(&tenant_str),
                None,
            );
            let _ = self.store.record_refusal(
                self.installation_id,
                tenant_id,
                actor_id,
                "warm_pool.termination_failed",
                &json!({
                    "revocation_id": revocation_id,
                    "error": err.to_string(),
                }),
                now,
            );
        }
        let affected = self.store.record_kill_switch_revocation_all_active(
            self.installation_id,
            tenant_id,
            revocation_id,
            actor_id,
            reason,
            now,
        )?;
        let mut mission_ids: Vec<Uuid> = affected.iter().map(|r| r.mission_id).collect();
        mission_ids.sort();
        mission_ids.dedup();
        let mut report = self
            .kill_switch_delete_operations(mission_ids, affected, actor_id)
            .await?;
        if warm_pool_term_failed {
            report.cleanup_confirmed = false;
        }
        Ok(report)
    }

    /// Scoped kill-switch for one `(tenant_id, data_workspace_id)` (`ovpt.workspaces.v1`):
    /// - Activates `KillSwitchScope::DataWorkspace` immediately (cutting WebSockets/SSE for B only).
    /// - Durably revokes `(tenant_id, data_workspace_id)`, its UI tickets/sessions, and its active runs.
    /// - Kills all persistent workspaces bound to B and deletes all ephemeral Jobs/Pods bound to B.
    /// - Leaves sibling data workspaces (e.g. D in the same tenant) 100% untouched.
    #[allow(clippy::too_many_arguments)]
    pub async fn kill_switch_revoke_data_workspace(
        &self,
        data_workspace_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
        remove_volumes: bool,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<DataWorkspaceKillSwitchResponseV1, AifmServiceError> {
        self.kill_switch_revoke_data_workspace_for_tenant(
            self.tenant_id,
            data_workspace_id,
            revocation_id,
            actor_id,
            reason,
            remove_volumes,
            kill_switch,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn kill_switch_revoke_data_workspace_for_tenant(
        &self,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
        remove_volumes: bool,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<DataWorkspaceKillSwitchResponseV1, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if data_workspace_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let now = self.clock.now_unix();
        // 1. Audit-before-effect: durably persist revocation + revoke B's ephemeral runs &
        //    UI tickets/sessions BEFORE firing live kill-switch listeners so the durable audit
        //    trail is committed first and `revoked_ui_pre` counts every revoked UI session.
        let (affected_ops, affected_pws, revoked_ui_pre) = self
            .store
            .record_kill_switch_revocation_for_data_workspace(
                self.installation_id,
                tenant_id,
                data_workspace_id,
                revocation_id,
                actor_id,
                reason,
                now,
            )?;

        // 2. Fire live KillSwitchCoordinator so every active WS/SSE for `data_workspace_id`
        //    drops immediately (sibling data workspaces stay unaffected).
        let _ = kill_switch.activate(KillSwitchRecord {
            revocation_id: revocation_id.to_owned(),
            scope: KillSwitchScope::DataWorkspace {
                tenant_id: tenant_id.to_string(),
                data_workspace_id,
            },
            reason: reason.to_owned(),
            actor_id: actor_id.to_owned(),
            revoked_at_ms: now.saturating_mul(1_000).max(1),
        });

        // 3. Notify UI proxy channel for every persistent workspace belonging to B.
        for pw in &affected_pws {
            let _ = self
                .workspace_ui_revocations
                .send((pw.workspace_id, u64::MAX));
        }

        // 4. Delete all ephemeral mission Jobs/Pods bound to B.
        let mut mission_ids: Vec<Uuid> = affected_ops.iter().map(|r| r.mission_id).collect();
        mission_ids.sort();
        mission_ids.dedup();
        if let Some(wp) = self.warm_pool.get() {
            let now_ms = now.saturating_mul(1_000).max(1);
            let _ = wp.terminate_pods_for_data_workspace(tenant_id, data_workspace_id, now_ms);
            for mid in &mission_ids {
                let _ = wp.terminate_pods_for_mission(tenant_id, *mid, now_ms);
            }
        }
        let mission_report = self
            .kill_switch_delete_operations(mission_ids, affected_ops, actor_id)
            .await?;

        // 5. Destroy all non-killed persistent workspaces bound to B.
        let mut killed_pw_ids = Vec::with_capacity(affected_pws.len());
        let mut total_ui_revoked = revoked_ui_pre;
        let mut cleanup_confirmed = mission_report.cleanup_confirmed;
        for pw in affected_pws {
            match self.kill_persistent_workspace_internal(
                tenant_id,
                pw.workspace_id,
                actor_id,
                reason,
                remove_volumes,
                kill_switch,
            ) {
                Ok(resp) => {
                    killed_pw_ids.push(resp.workspace_id);
                    total_ui_revoked = total_ui_revoked.saturating_add(resp.ui_sessions_revoked);
                }
                Err(_) => {
                    cleanup_confirmed = false;
                }
            }
        }

        Ok(DataWorkspaceKillSwitchResponseV1 {
            schema_version: DATA_WORKSPACE_KILL_SWITCH_V1.to_owned(),
            tenant_id,
            data_workspace_id,
            revocation_id: revocation_id.to_owned(),
            revoked_mission_ids: mission_report.revoked_mission_ids,
            affected_operation_ids: mission_report.affected_operation_ids,
            killed_persistent_workspace_ids: killed_pw_ids,
            ui_sessions_revoked: total_ui_revoked,
            cleanup_confirmed,
        })
    }

    /// Resolve a `mission_id`, `operation_id`, `pod_uid`, or `job_name` identifier
    /// from a GuardPort subject revocation and apply the live kill-switch.
    pub async fn kill_switch_revoke_by_identifier(
        &self,
        identifier: &str,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        self.kill_switch_revoke_by_identifier_for_tenant(
            self.tenant_id,
            identifier,
            revocation_id,
            actor_id,
            reason,
        )
        .await
    }

    pub async fn kill_switch_revoke_by_identifier_for_tenant(
        &self,
        tenant_id: Uuid,
        identifier: &str,
        revocation_id: &str,
        actor_id: &str,
        reason: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let mission_ids = self.store.find_mission_ids_for_identifier(
            self.installation_id,
            tenant_id,
            identifier,
        )?;
        let mut report = KillSwitchMissionReport {
            cleanup_confirmed: true,
            ..Default::default()
        };
        for mid in mission_ids {
            let sub = self
                .kill_switch_revoke_mission_for_tenant(
                    tenant_id,
                    mid,
                    revocation_id,
                    actor_id,
                    reason,
                )
                .await?;
            report.revoked_mission_ids.extend(sub.revoked_mission_ids);
            report
                .affected_operation_ids
                .extend(sub.affected_operation_ids);
            report.deleted_job_names.extend(sub.deleted_job_names);
            report.pod_uids.extend(sub.pod_uids);
            report.cleanup_confirmed &= sub.cleanup_confirmed;
        }
        Ok(report)
    }

    /// PNC-G5: Reconcile and retry Kubernetes Job deletion for every durably revoked/cancelled
    /// mission operation whose cleanup was previously unconfirmed (e.g. during a transient K8s
    /// API outage when the kill-switch fired).
    pub async fn reconcile_pending_kill_switch_deletions(
        &self,
        actor_id: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        let _ = self.store.sweep_expired_ui_access(self.clock.now_unix());
        let mut pending = Vec::new();
        for tenant in self.served_tenants() {
            pending.extend(
                self.store
                    .list_pending_kill_switch_operations(self.installation_id, tenant)?,
            );
        }
        if pending.is_empty() {
            return Ok(KillSwitchMissionReport {
                cleanup_confirmed: true,
                ..Default::default()
            });
        }
        let mut mission_ids: Vec<Uuid> = pending.iter().map(|r| r.mission_id).collect();
        mission_ids.sort();
        mission_ids.dedup();
        self.kill_switch_delete_operations(mission_ids, pending, actor_id)
            .await
    }

    /// M183: Reconcile all `quota_held = 1` mission operations across every served tenant
    /// (startup recovery + periodic maintenance tick). Releases quota slots ONLY once
    /// Kubernetes confirms that terminal (`Failed`/`Succeeded`), expired, cancelled, or
    /// vanished (`404 NotFound`) Jobs and all their owned Pods are absent.
    pub async fn reconcile_terminal_and_orphaned_missions(&self, actor_id: &str) -> usize {
        let mut released = 0usize;
        for tenant in self.served_tenants() {
            released += self
                .reconcile_quota_held_missions_for_tenant(tenant, actor_id)
                .await;
        }
        released
    }

    /// M183: Reconcile `quota_held = 1` mission operations for a single tenant (invoked by
    /// periodic/startup maintenance AND on-demand before rejecting `429 QuotaExceeded`).
    /// Strictly fail-closed: unreachable K8s API, in-flight uncertain CREATE (`ASTRA-008`),
    /// or genuinely active/pending Jobs retain `quota_held = 1`.
    pub async fn reconcile_quota_held_missions_for_tenant(
        &self,
        tenant_id: Uuid,
        actor_id: &str,
    ) -> usize {
        let Ok(rows) = self
            .store
            .list_quota_held_operations(self.installation_id, tenant_id)
        else {
            return 0;
        };
        let mut released = 0usize;
        for mut row in rows {
            self.invalidate_k8s_read_cache(&row.job_name);
            if row.job_uid.is_none() {
                match self
                    .backend
                    .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                    .await
                {
                    Ok(Some(job)) => {
                        let Ok(updated) = self.store.record_job_created(
                            row.operation_id,
                            self.installation_id,
                            row.tenant_id,
                            actor_id,
                            &job.job_uid,
                            &job.resource_version,
                            self.clock.now_unix(),
                        ) else {
                            continue;
                        };
                        row = updated;
                    }
                    Ok(None) => {
                        // ASTRA-008: Never release quota while CREATE is still InFlight.
                        if row.create_phase == MissionCreatePhaseV1::InFlight {
                            continue;
                        }
                        let now = self.clock.now_unix();
                        if row.remove_requested
                            || row.cancel_requested
                            || row.terminal
                            || now >= row.expires_at
                        {
                            let final_state = if row.remove_requested {
                                MissionOperationStateV1::Removed
                            } else if row.cancel_requested {
                                MissionOperationStateV1::Cancelled
                            } else {
                                MissionOperationStateV1::Failed
                            };
                            let reason = row.terminal_reason.clone().unwrap_or_else(|| {
                                if row.remove_requested {
                                    "removed_before_create".into()
                                } else if row.cancel_requested {
                                    "cancelled_before_start".into()
                                } else if now >= row.expires_at {
                                    "mission_expired".into()
                                } else {
                                    "job_not_found".into()
                                }
                            });
                            if let Ok(updated) =
                                self.store
                                    .apply_reconciled_observation(ReconciledMissionUpdate {
                                        operation_id: row.operation_id,
                                        installation_id: self.installation_id,
                                        tenant_id: row.tenant_id,
                                        actor_id: actor_id.to_owned(),
                                        now_unix: now,
                                        state: final_state,
                                        accepted: false,
                                        job_uid: None,
                                        job_resource_version: None,
                                        pod_name: None,
                                        pod_uid: None,
                                        pod_replacement_detected: row.pod_replacement_detected,
                                        identity: None,
                                        terminal: true,
                                        terminal_reason: Some(reason.clone()),
                                        resources_absent: true,
                                        cleanup_confirmed: true,
                                        revocation_reason: row.revocation_reason.clone(),
                                        revoked_at: row.revoked_at,
                                        quota_held: false,
                                        audit_kind: Some("mission.quota.released".into()),
                                        audit_payload: json!({
                                            "operation_id": row.operation_id,
                                            "mission_id": row.mission_id,
                                            "reason": reason,
                                            "resources_absent": true,
                                            "cleanup_confirmed": true,
                                        }),
                                    })
                                && !updated.quota_held
                            {
                                released += 1;
                            }
                        }
                        continue;
                    }
                    Err(_) => continue,
                }
            }

            let Some(job_uid) = row.job_uid.clone() else {
                continue;
            };
            let Ok(observed_job) = self
                .backend
                .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                .await
            else {
                continue;
            };
            let Ok(pods) = self
                .backend
                .observe_job_pods_for(MissionRequestPurpose::Mutation, &row.job_name, &job_uid)
                .await
            else {
                continue;
            };

            let exact_job = observed_job.filter(|j| j.job_uid == job_uid);
            let job_uid_absent = exact_job.is_none();
            let now = self.clock.now_unix();

            // Case 1: Job UID and all owned Pods are already confirmed absent from K8s.
            if job_uid_absent && pods.is_empty() {
                if row.approval_checkpoint.is_some()
                    && !row.cancel_requested
                    && !row.remove_requested
                {
                    if let Ok(confirmed) = self.store.confirm_suspended_for_approval(
                        row.operation_id,
                        self.installation_id,
                        row.tenant_id,
                        actor_id,
                        now,
                    ) && !confirmed.quota_held
                    {
                        released += 1;
                    }
                    continue;
                }
                if row.remove_requested {
                    let _ = self.store.mark_delete_accepted(
                        row.operation_id,
                        self.installation_id,
                        row.tenant_id,
                        actor_id,
                        now,
                    );
                    row.delete_accepted = true;
                    if self
                        .reconcile(row, actor_id, MissionRequestPurpose::Mutation, false)
                        .await
                        .is_ok_and(|obs| obs.cleanup_confirmed && obs.resources_absent)
                    {
                        released += 1;
                    }
                    continue;
                }
                if row.cancel_requested {
                    if let Ok(updated) =
                        self.store
                            .apply_reconciled_observation(ReconciledMissionUpdate {
                                operation_id: row.operation_id,
                                installation_id: self.installation_id,
                                tenant_id: row.tenant_id,
                                actor_id: actor_id.to_owned(),
                                now_unix: now,
                                state: MissionOperationStateV1::Cancelled,
                                accepted: false,
                                job_uid: Some(job_uid.clone()),
                                job_resource_version: row.job_resource_version.clone(),
                                pod_name: row.pod_name.clone(),
                                pod_uid: row.pod_uid.clone(),
                                pod_replacement_detected: row.pod_replacement_detected,
                                identity: row.identity.clone(),
                                terminal: true,
                                terminal_reason: row
                                    .terminal_reason
                                    .clone()
                                    .or_else(|| Some("cancelled".into())),
                                resources_absent: true,
                                cleanup_confirmed: true,
                                revocation_reason: row
                                    .revocation_reason
                                    .clone()
                                    .or_else(|| Some("cancelled_by_operator".into())),
                                revoked_at: row.revoked_at.or(Some(now)),
                                quota_held: false,
                                audit_kind: Some("mission.cancelled.cleanup_confirmed".into()),
                                audit_payload: json!({
                                    "operation_id": row.operation_id,
                                    "mission_id": row.mission_id,
                                    "job_uid": job_uid,
                                    "resources_absent": true,
                                    "cleanup_confirmed": true,
                                }),
                            })
                        && !updated.quota_held
                    {
                        released += 1;
                    }
                    continue;
                }
                // Non-cancelled, non-removed operation whose Job disappeared (404 NotFound).
                if self
                    .reconcile(row, actor_id, MissionRequestPurpose::Mutation, false)
                    .await
                    .is_ok_and(|obs| obs.cleanup_confirmed && obs.resources_absent)
                {
                    released += 1;
                }
                continue;
            }

            // Case 2: Job or Pods still exist in K8s. Only reap when terminal, expired, or
            // revoked/cancelled; leave genuinely Active/Pending unexpired Jobs untouched!
            let job_is_terminal = exact_job.as_ref().is_some_and(|j| {
                j.active == 0 && (j.succeeded > 0 || j.failed > 0 || j.terminal_reason.is_some())
            });
            let all_pods_terminal = !pods.is_empty()
                && pods.iter().all(|p| {
                    p.phase == "Failed" || p.phase == "Succeeded" || p.oom_killed || p.evicted
                });
            let has_live_pod = pods.iter().any(|p| {
                p.phase != "Failed" && p.phase != "Succeeded" && !p.oom_killed && !p.evicted
            });
            let is_expired = now >= row.expires_at;
            let is_revoked_or_cancelled =
                row.cancel_requested || row.remove_requested || row.revoked_at.is_some();

            let reapable = ((job_is_terminal || all_pods_terminal) && !has_live_pod)
                || is_expired
                || is_revoked_or_cancelled
                || (row.terminal && !has_live_pod);
            if !reapable {
                continue;
            }

            // Capture truthful terminal classification (`Failed` / `PodObserved:succeeded` /
            // `oom_killed` / `deadline_exceeded`, etc.) BEFORE deleting the Job from K8s.
            if !row.terminal {
                let _ = self
                    .reconcile(
                        row.clone(),
                        actor_id,
                        MissionRequestPurpose::Mutation,
                        false,
                    )
                    .await;
                if let Ok(Some(refreshed)) =
                    self.store
                        .get_operation(self.installation_id, row.tenant_id, row.operation_id)
                {
                    row = refreshed;
                }
            }

            // Delete the finished/expired/revoked Job strictly by UID precondition.
            self.invalidate_k8s_read_cache(&row.job_name);
            let delete_ok = match self
                .backend
                .delete_job_with_uid(&row.job_name, &job_uid)
                .await
            {
                Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) => true,
                Ok(DeleteJobOutcome::PreconditionConflict) => {
                    // Only proceed if the original UID and its owned Pods are actually gone.
                    matches!(
                        (
                            self.backend
                                .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                                .await,
                            self.backend
                                .observe_job_pods_for(
                                    MissionRequestPurpose::Mutation,
                                    &row.job_name,
                                    &job_uid,
                                )
                                .await,
                        ),
                        (Ok(cur_job), Ok(cur_pods))
                            if cur_job.as_ref().is_none_or(|j| j.job_uid != job_uid)
                                && cur_pods.is_empty()
                    )
                }
                Err(_) => false,
            };
            if !delete_ok {
                continue;
            }

            // Confirm absence in K8s before sealing cleanup_confirmed & releasing quota.
            let confirmed_absent = matches!(
                (
                    self.backend
                        .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                        .await,
                    self.backend
                        .observe_job_pods_for(
                            MissionRequestPurpose::Mutation,
                            &row.job_name,
                            &job_uid,
                        )
                        .await,
                ),
                (Ok(cur_job), Ok(cur_pods))
                    if cur_job.as_ref().is_none_or(|j| j.job_uid != job_uid)
                        && cur_pods.is_empty()
            );
            if !confirmed_absent {
                continue;
            }

            let confirm_now = self.clock.now_unix();
            let (final_state, final_reason) = if row.remove_requested {
                (
                    MissionOperationStateV1::Removed,
                    row.terminal_reason
                        .clone()
                        .or_else(|| Some("removed".into())),
                )
            } else if row.cancel_requested {
                (
                    MissionOperationStateV1::Cancelled,
                    row.terminal_reason
                        .clone()
                        .or_else(|| Some("cancelled".into())),
                )
            } else if row.terminal {
                (
                    row.state,
                    row.terminal_reason
                        .clone()
                        .or_else(|| Some("reconciled_terminal".into())),
                )
            } else if is_expired {
                (
                    MissionOperationStateV1::Failed,
                    Some("mission_expired".into()),
                )
            } else {
                (
                    MissionOperationStateV1::Failed,
                    Some("reconciled_terminal".into()),
                )
            };
            let final_rev_reason = if is_expired && row.revocation_reason.is_none() {
                Some("mission_expired".into())
            } else {
                row.revocation_reason.clone()
            };
            let final_rev_at = if is_expired {
                row.revoked_at.or(Some(confirm_now))
            } else {
                row.revoked_at
            };
            if let Ok(updated) = self
                .store
                .apply_reconciled_observation(ReconciledMissionUpdate {
                    operation_id: row.operation_id,
                    installation_id: self.installation_id,
                    tenant_id: row.tenant_id,
                    actor_id: actor_id.to_owned(),
                    now_unix: confirm_now,
                    state: final_state,
                    accepted: false,
                    job_uid: Some(job_uid.clone()),
                    job_resource_version: row.job_resource_version.clone(),
                    pod_name: row.pod_name.clone(),
                    pod_uid: row.pod_uid.clone(),
                    pod_replacement_detected: row.pod_replacement_detected,
                    identity: row.identity.clone(),
                    terminal: true,
                    terminal_reason: final_reason.clone(),
                    resources_absent: true,
                    cleanup_confirmed: true,
                    revocation_reason: final_rev_reason,
                    revoked_at: final_rev_at,
                    quota_held: false,
                    audit_kind: Some("mission.quota.released".into()),
                    audit_payload: json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "job_uid": job_uid,
                        "state": final_state.as_str(),
                        "terminal_reason": final_reason,
                        "resources_absent": true,
                        "cleanup_confirmed": true,
                    }),
                })
                && !updated.quota_held
            {
                released += 1;
            }
        }
        released
    }

    async fn kill_switch_delete_operations(
        &self,
        mission_ids: Vec<Uuid>,
        affected: Vec<MissionOperationRow>,
        actor_id: &str,
    ) -> std::result::Result<KillSwitchMissionReport, AifmServiceError> {
        let mut report = KillSwitchMissionReport {
            revoked_mission_ids: mission_ids,
            cleanup_confirmed: true,
            ..Default::default()
        };
        for mut row in affected {
            report.affected_operation_ids.push(row.operation_id);
            if let Some(pod_uid) = &row.pod_uid {
                report.pod_uids.push(pod_uid.clone());
            }
            self.invalidate_k8s_read_cache(&row.job_name);
            if row.job_uid.is_none() {
                // ASTRA-008: If CREATE has never been dispatched yet (`NotSent`), atomically
                // abort before send and release quota with zero Kubernetes calls.
                if self
                    .store
                    .try_abort_unsent_operation_on_kill_switch(
                        row.operation_id,
                        self.installation_id,
                        row.tenant_id,
                        actor_id,
                        self.clock.now_unix(),
                    )?
                    .is_some()
                {
                    continue;
                }
                match self
                    .backend
                    .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                    .await
                {
                    Ok(Some(job)) => {
                        row = self.store.record_job_created(
                            row.operation_id,
                            self.installation_id,
                            row.tenant_id,
                            actor_id,
                            &job.job_uid,
                            &job.resource_version,
                            self.clock.now_unix(),
                        )?;
                    }
                    Ok(None) => {
                        // Explicit K8s 404 NotFound: only confirms absence if CREATE is NOT
                        // currently in flight (`mark_delete_accepted` enforces this atomically).
                    }
                    Err(_) => {
                        // Never mark delete_accepted when K8s is unreachable!
                        report.cleanup_confirmed = false;
                        continue;
                    }
                }
            }
            if let Some(job_uid) = row.job_uid.clone() {
                match self
                    .backend
                    .delete_job_with_uid(&row.job_name, &job_uid)
                    .await
                {
                    Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) => {
                        report.deleted_job_names.push(row.job_name.clone());
                        let accepted = self.store.mark_delete_accepted(
                            row.operation_id,
                            self.installation_id,
                            row.tenant_id,
                            actor_id,
                            self.clock.now_unix(),
                        )?;
                        row.delete_accepted = accepted;
                    }
                    Ok(DeleteJobOutcome::PreconditionConflict) => {
                        // Verify the original Job UID and all its owned Pods are actually gone
                        // before confirming delete_accepted.
                        let orig_gone = match (
                            self.backend
                                .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                                .await,
                            self.backend
                                .observe_job_pods_for(
                                    MissionRequestPurpose::Mutation,
                                    &row.job_name,
                                    &job_uid,
                                )
                                .await,
                        ) {
                            (Ok(current_job), Ok(orig_pods)) => {
                                current_job
                                    .as_ref()
                                    .is_none_or(|observed| observed.job_uid != job_uid)
                                    && orig_pods.is_empty()
                            }
                            _ => false,
                        };
                        if orig_gone {
                            let accepted = self.store.mark_delete_accepted(
                                row.operation_id,
                                self.installation_id,
                                row.tenant_id,
                                actor_id,
                                self.clock.now_unix(),
                            )?;
                            row.delete_accepted = accepted;
                        } else {
                            report.cleanup_confirmed = false;
                            continue;
                        }
                    }
                    Err(_) => {
                        report.cleanup_confirmed = false;
                        continue;
                    }
                }
            } else {
                let accepted = self.store.mark_delete_accepted(
                    row.operation_id,
                    self.installation_id,
                    row.tenant_id,
                    actor_id,
                    self.clock.now_unix(),
                )?;
                if !accepted {
                    // ASTRA-008: CREATE is still in flight / uncertain — keep quota held,
                    // leave cleanup unconfirmed, and defer until CREATE resolves.
                    report.cleanup_confirmed = false;
                    continue;
                }
                row.delete_accepted = true;
            }
            match self
                .reconcile(row, actor_id, MissionRequestPurpose::Mutation, false)
                .await
            {
                Ok(obs) => {
                    if !obs.cleanup_confirmed || !obs.resources_absent {
                        report.cleanup_confirmed = false;
                    }
                }
                Err(_) => {
                    report.cleanup_confirmed = false;
                }
            }
        }
        Ok(report)
    }

    /// Lot 3 Mode 2 runtime: live warm-pool observability snapshot (`Read` or `MissionOperator`).
    pub fn warm_pool_status(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
    ) -> std::result::Result<WarmPoolStatusSnapshotV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let wp = self
            .warm_pool
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        wp.status_snapshot(effective_tenant)
            .map_err(map_warm_pool_error)
    }

    /// Lot 3 Mode 2 runtime: admit a pre-warmed virgin Pod candidate (`MissionOperator` role).
    pub fn warm_pool_admit_virgin(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        candidate: VirginPodCandidateV1,
    ) -> std::result::Result<PodUidV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        self.require_primary_tenant(identity)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let wp = self
            .warm_pool
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        let now_unix = self.clock.now_unix();
        let now_ms = now_unix.saturating_mul(1_000).max(1);
        let pod_uid = wp
            .admit_virgin_pod(candidate, now_ms)
            .map_err(map_warm_pool_error)?;
        // AUD-GUARD-005: record durable admission audit explicitly tagged as caller-declared.
        self.store.record_warm_pool_virgin_admission_audit(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            pod_uid.as_str(),
            now_unix,
        )?;
        Ok(pod_uid)
    }

    /// Lot 3 Mode 2 runtime: atomically claim & bind one virgin Pod to an attempt
    /// (`MissionOperator` role, tenant pinned to authenticated installation, fail-closed on kill-switch).
    pub fn warm_pool_claim(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        binding: AttemptBindingV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<PodClaimReceiptV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let effective_tenant = self.resolve_effective_tenant(identity, Some(binding.tenant_id))?;
        if self.require_data_workspace() && binding.data_workspace_id.is_none() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let tenant_str = effective_tenant.to_string();
        if self.store.is_tenant_revoked(effective_tenant)?
            || self.store.is_mission_revoked(binding.mission_id)?
            || binding.data_workspace_id.is_some_and(|dws_id| {
                self.store
                    .is_data_workspace_revoked(effective_tenant, dws_id)
                    .unwrap_or(true)
                    || kill_switch
                        .is_data_workspace_revoked(&tenant_str, dws_id)
                        .is_some()
            })
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch
                .is_mission_revoked(&tenant_str, binding.mission_id)
                .is_some()
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let wp = self
            .warm_pool
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        let now_ms = self.clock.now_unix().saturating_mul(1_000).max(1);
        wp.claim_virgin_pod(binding, now_ms, now_ms)
            .map_err(map_warm_pool_error)
    }

    /// Lot 3 Mode 2 runtime: irreversibly terminate (and optionally confirm destruction of)
    /// a warm-pool Pod (`MissionOperator` role).
    pub fn warm_pool_terminate_pod(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        pod_uid_raw: &str,
        req: WarmPoolTerminateRequestV1,
    ) -> std::result::Result<(), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let wp = self
            .warm_pool
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let pod_uid = PodUidV1::parse(pod_uid_raw).map_err(map_warm_pool_error)?;
        // Enforce tenant ownership before terminating a bound/terminated pod (and keep unbound
        // virgin pool pods restricted to the primary tenant).
        if let Some(state) = wp.pod_state(&pod_uid).map_err(map_warm_pool_error)? {
            let foreign_tenant = match &state {
                crate::aifm::warm_pool::WarmPodStateV1::Bound { binding, .. } => {
                    binding.tenant_id != effective_tenant
                }
                crate::aifm::warm_pool::WarmPodStateV1::Terminated {
                    binding: Some(binding),
                    ..
                } => binding.tenant_id != effective_tenant,
                _ => effective_tenant != self.tenant_id,
            };
            if foreign_tenant {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
        }
        let now_ms = self.clock.now_unix().saturating_mul(1_000).max(1);
        wp.begin_pod_termination(&pod_uid, req.reason, now_ms)
            .map_err(map_warm_pool_error)?;
        if req.confirm_destroyed {
            wp.confirm_pod_destroyed(&pod_uid, now_ms)
                .map_err(map_warm_pool_error)?;
        }
        Ok(())
    }

    /// Durably register an authorized browser egress `connect-permit` in the
    /// Mode 2 companion SQLite store so `evaluate_browser_egress` verifies permits
    /// server-side rather than blindly trusting request-body permits.
    pub fn record_browser_egress_permit(
        &self,
        actor_id: &str,
        permit: &DurableConnectPermitV1,
    ) -> std::result::Result<DurableConnectPermitV1, AifmServiceError> {
        if !self.is_allowed_tenant(permit.tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now_unix = self.clock.now_unix();
        self.store
            .record_browser_egress_permit(
                self.installation_id,
                permit.tenant_id,
                actor_id,
                permit,
                now_unix,
            )
            .map_err(AifmServiceError::from)
    }

    /// Durably revoke an issued browser egress `connect-permit` in SQLite.
    pub fn revoke_browser_egress_permit(
        &self,
        actor_id: &str,
        permit_id: &str,
    ) -> std::result::Result<bool, AifmServiceError> {
        self.revoke_browser_egress_permit_for_tenant(self.tenant_id, actor_id, permit_id)
    }

    pub fn revoke_browser_egress_permit_for_tenant(
        &self,
        tenant_id: Uuid,
        actor_id: &str,
        permit_id: &str,
    ) -> std::result::Result<bool, AifmServiceError> {
        if !self.is_allowed_tenant(tenant_id) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now_unix = self.clock.now_unix();
        self.store
            .revoke_browser_egress_permit(
                self.installation_id,
                tenant_id,
                actor_id,
                permit_id,
                now_unix,
            )
            .map_err(AifmServiceError::from)
    }

    /// AUD-GUARD-003: Authenticated Mode 2 HTTP route to durably issue a browser egress
    /// `connect-permit` after enforcing role, installation/tenant scope, anti-SSRF hostname
    /// validation, port/TTL ceilings, active `mission_operations`, and kill-switch state.
    pub fn issue_browser_egress_permit_http(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: IssueBrowserEgressPermitRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<(StatusCode, DurableConnectPermitV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if req.mission_id.is_nil() || req.attempt_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        // AUD-GUARD-003: Browser egress permits are strictly limited to `web_research` missions.
        if !req.mission_kind.allows_external_web_research() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let host = req.host.trim().to_ascii_lowercase();
        if crate::egress::browser_profile::validate_external_hostname_anti_ssrf(&host).is_err() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        // AUD-GUARD-005 (A18): Server-owned egress policy is mandatory (fail-closed if unconfigured).
        let policy = self
            .egress_policy
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let allow_http_port_80 = policy.allow_http_port_80;
        if req.port != 443 && !(req.port == 80 && allow_http_port_80) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now_unix = self.clock.now_unix();
        let now_ms = now_unix.saturating_mul(1_000).max(1);
        let max_ttl_ms = i64::try_from(policy.max_browser_permit_ttl_seconds.saturating_mul(1_000))
            .unwrap_or(86_400_000);
        let not_before_ms = req.not_before_ms.unwrap_or(now_ms);
        let expires_at_ms = match (req.expires_at_ms, req.ttl_seconds) {
            (Some(exp), None) => exp,
            (None, Some(ttl)) => {
                if ttl == 0 {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
                }
                let ttl_ms = i64::try_from(ttl.saturating_mul(1_000))
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
                not_before_ms.saturating_add(ttl_ms)
            }
            (None, None) => not_before_ms.saturating_add(300_000),
            (Some(_), Some(_)) => {
                return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
            }
        };
        if not_before_ms <= 0
            || expires_at_ms <= not_before_ms
            || expires_at_ms <= now_ms
            || expires_at_ms.saturating_sub(not_before_ms) > max_ttl_ms
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let permit_id = match req.permit_id {
            Some(raw) => crate::egress::ids::IdV1::parse(&raw)
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?,
            None => crate::egress::ids::IdV1::random(),
        };
        let resolution_digest = match req.resolution_digest {
            Some(raw) => Some(
                crate::egress::browser_profile::parse_aifm_sha256_digest(&raw)
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?,
            ),
            None => None,
        };
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let tenant_str = effective_tenant.to_string();
        let attempt_str = req.attempt_id.to_string();
        let Some(binding) = self.store.active_mission_operation_binding_with_profile(
            self.installation_id,
            effective_tenant,
            req.mission_id,
            req.attempt_id,
            now_unix,
        )?
        else {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        };
        // OPUS-031 (G4): Browser egress permits are strictly bound to active `worker-v2-web` operations.
        if binding.resource_profile != "worker-v2-web" {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let auth_op_str = binding.operation_id.to_string();
        let auth_pod_str = binding.pod_uid.as_deref().unwrap_or("");
        if self.store.is_tenant_revoked(effective_tenant)?
            || self.store.is_mission_revoked(req.mission_id)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch
                .is_mission_revoked(&tenant_str, req.mission_id)
                .is_some()
            || kill_switch.is_egress_revoked(
                &tenant_str,
                &auth_op_str,
                auth_pod_str,
                Some(&attempt_str),
            )
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }
        let permit = DurableConnectPermitV1 {
            permit_id,
            tenant_id: effective_tenant,
            mission_id: req.mission_id,
            attempt_id: req.attempt_id,
            mission_kind: req.mission_kind,
            host,
            port: req.port,
            not_before_ms,
            expires_at_ms,
            revoked: false,
            revoked_at_ms: None,
            audit_seq: 0,
            audit_hash: String::new(),
            resolution_digest,
        };
        let (stored, replayed) = self
            .store
            .record_browser_egress_permit_checked(
                self.installation_id,
                effective_tenant,
                &identity.credential_id,
                &permit,
                now_unix,
            )
            .map_err(AifmServiceError::from)?;
        let status = if replayed {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        };
        Ok((status, stored))
    }

    /// CDX-GUARD-024: Fetch a single durable browser egress `connect-permit` by ID
    /// (`Read` or `MissionOperator`; `PolicyAdmin` is refused with `403`).
    pub fn get_browser_egress_permit_http(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        permit_id: &str,
    ) -> std::result::Result<DurableConnectPermitV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let parsed = crate::egress::ids::IdV1::parse(permit_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        self.store
            .get_browser_egress_permit(self.installation_id, effective_tenant, parsed.as_str())?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))
    }

    /// AUD-GUARD-003 / CDX-GUARD-024: List durable browser egress `connect-permits`
    /// for this installation with cursor pagination (`Read` or `MissionOperator`).
    pub fn list_browser_egress_permits_http(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        mission_id: Option<Uuid>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> std::result::Result<BrowserEgressPermitListResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let before_audit_seq = match cursor {
            Some(raw) => {
                let seq = raw
                    .parse::<i64>()
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
                if seq <= 0 {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
                }
                Some(seq)
            }
            None => None,
        };
        let page_limit = match limit {
            Some(0) | Some(501..) => {
                return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
            }
            Some(n) => n,
            None => 500,
        };
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let (items, next_cursor) = self.store.list_browser_egress_permits_paginated(
            self.installation_id,
            effective_tenant,
            mission_id,
            before_audit_seq,
            page_limit,
        )?;
        Ok(BrowserEgressPermitListResponseV1 { items, next_cursor })
    }

    /// Scoped browser egress permit list supporting optional `data_workspace_id` filtering
    /// via the immutable `(tenant_id, mission_id -> data_workspace_id)` binding in `mission_operations`.
    pub fn list_browser_egress_permits_scoped_http(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        mission_id: Option<Uuid>,
        data_workspace_id: Option<Uuid>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> std::result::Result<BrowserEgressPermitListResponseV1, AifmServiceError> {
        let mut resp = self.list_browser_egress_permits_http(
            identity,
            path_installation_id,
            mission_id,
            cursor,
            limit,
        )?;
        if let Some(dws_id) = data_workspace_id {
            let effective_tenant = self.resolve_effective_tenant(identity, None)?;
            let allowed_missions: std::collections::HashSet<Uuid> = self
                .store
                .list_mission_operations_for_tenant(
                    self.installation_id,
                    effective_tenant,
                    Some(dws_id),
                    500,
                )?
                .into_iter()
                .map(|row| row.mission_id)
                .collect();
            resp.items
                .retain(|item| allowed_missions.contains(&item.mission_id));
        }
        Ok(resp)
    }

    /// AUD-GUARD-003: Revoke a durable browser egress `connect-permit` via HTTP.
    pub fn revoke_browser_egress_permit_http(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        permit_id: &str,
    ) -> std::result::Result<BrowserEgressPermitRevokeResponseV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let parsed = crate::egress::ids::IdV1::parse(permit_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let effective_tenant = self.resolve_effective_tenant(identity, None)?;
        let newly_revoked = self.revoke_browser_egress_permit_for_tenant(
            effective_tenant,
            &identity.credential_id,
            parsed.as_str(),
        )?;
        Ok(BrowserEgressPermitRevokeResponseV1 {
            permit_id: parsed.as_str().to_owned(),
            revoked: true,
            already_revoked: !newly_revoked,
        })
    }

    /// Lot 3 Mode 2 runtime: evaluate an `unleash-browser` external web/redirect egress
    /// request against `BrowserEgressProfileV1`, server-side `AifmServerEgressPolicyV1`,
    /// live `KillSwitchCoordinator`, server-side verified SQLite `connect-permits`, and
    /// strict dual-layer anti-SSRF, persisting a durable audit event in `aifm_audit_events`
    /// BEFORE returning the decision.
    pub fn evaluate_browser_egress(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: BrowserEgressEvaluateRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<BrowserEgressDecisionV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_evaluate_egress() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let effective_tenant =
            self.resolve_effective_tenant(identity, Some(req.profile.tenant_id))?;
        // AUD-GUARD-005 (A18): Server-owned egress policy & C12 endpoint are mandatory (fail-closed).
        let policy = self
            .egress_policy
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let server_c12 = policy
            .c12_control_endpoint
            .as_ref()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        if !policy.allow_http_port_80 && req.profile.allow_http_port_80 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if let Some(max_hops) = policy.max_redirect_hops
            && req
                .max_redirect_hops
                .is_some_and(|req_max| req_max > max_hops)
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if &req.profile.c12_control_endpoint != server_c12 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now_unix = self.clock.now_unix();
        let now_ms = now_unix.saturating_mul(1_000).max(1);
        let tenant_str = effective_tenant.to_string();
        let attempt_str = req.profile.attempt_id.to_string();
        let active_binding = self.store.active_mission_operation_binding_with_profile(
            self.installation_id,
            effective_tenant,
            req.profile.mission_id,
            req.profile.attempt_id,
            now_unix,
        )?;
        // OPUS-031 (G4): browser egress evaluation requires an active `worker-v2-web` operation.
        if let Some(binding) = &active_binding {
            if binding.resource_profile != "worker-v2-web" {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
            if let Some(caller_op) = req.operation_id
                && caller_op != binding.operation_id
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
            if let (Some(caller_pod), Some(server_pod)) =
                (req.pod_uid.as_deref(), binding.pod_uid.as_deref())
                && caller_pod != server_pod
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
        }
        // OPUS-031 (G5a): `egress_mediator` MUST present a `pod_uid` matching the server binding.
        if identity.role == AifmMachineRole::EgressMediator {
            let caller_pod = req
                .pod_uid
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::Forbidden))?;
            let server_pod = active_binding
                .as_ref()
                .and_then(|b| b.pod_uid.as_deref())
                .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::Forbidden))?;
            if caller_pod != server_pod {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
        }
        let (auth_session_str, auth_worker_str) = match &active_binding {
            Some(b) => (
                b.operation_id.to_string(),
                b.pod_uid.as_deref().unwrap_or(""),
            ),
            None => (String::new(), ""),
        };
        let caller_session_str = req
            .operation_id
            .map(|id| id.to_string())
            .unwrap_or_default();
        let caller_worker_str = req.pod_uid.as_deref().unwrap_or("");
        // Fail closed immediately if tenant, mission, attempt, operation, or worker egress is revoked or inactive.
        let decision = if active_binding.is_none()
            || self.store.is_tenant_revoked(effective_tenant)?
            || self.store.is_mission_revoked(req.profile.mission_id)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch
                .is_mission_revoked(&tenant_str, req.profile.mission_id)
                .is_some()
            || kill_switch.is_egress_revoked(
                &tenant_str,
                &auth_session_str,
                auth_worker_str,
                Some(&attempt_str),
            )
            || kill_switch.is_egress_revoked(
                &tenant_str,
                &caller_session_str,
                caller_worker_str,
                Some(&attempt_str),
            ) {
            BrowserEgressDecisionV1 {
                allowed: false,
                route: None,
                deny_reason: Some(BrowserEgressDenyReasonV1::PermitRevoked),
                pinned_resolved_ips: Vec::new(),
                audit_record: crate::egress::browser_profile::BrowserEgressAuditRecordV1 {
                    tenant_id: effective_tenant,
                    mission_id: req.profile.mission_id,
                    attempt_id: req.profile.attempt_id,
                    mission_kind: req.profile.mission_kind,
                    target_host_redacted: "[revoked_kill_switch]".to_owned(),
                    target_port: None,
                    outcome: crate::egress::browser_profile::BrowserEgressOutcomeV1::Denied,
                    reason_code: "kill_switch_revoked".to_owned(),
                    permit_id: None,
                    resolved_ip_count: req.resolved_ips.len(),
                },
            }
        } else {
            // Verify caller-supplied permits strictly against the durable SQLite store
            // (including `mission_kind == web_research`) so forged, altered, or server-revoked
            // permits in the HTTP body can never authorize egress.
            let verified_permits = self.store.verify_browser_egress_permits(
                self.installation_id,
                effective_tenant,
                req.profile.mission_id,
                req.profile.attempt_id,
                req.profile.mission_kind,
                &req.permits,
            )?;
            match (
                req.redirect_from_url.as_deref(),
                req.redirect_hop_index,
                req.max_redirect_hops,
            ) {
                (Some(from_url), Some(hop_idx), Some(max_hops)) => req
                    .profile
                    .evaluate_redirect_hop(
                        from_url,
                        &req.target_url,
                        hop_idx,
                        max_hops,
                        &req.resolved_ips,
                        &verified_permits,
                        now_ms,
                    )
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?,
                (None, None, None) => req
                    .profile
                    .evaluate_web_request(
                        &req.target_url,
                        &req.resolved_ips,
                        &verified_permits,
                        now_ms,
                    )
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?,
                _ => return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest)),
            }
        };
        // Audit-before-effect invariant: durable audit commit MUST succeed before returning.
        self.store.record_egress_evaluation(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            "egress.browser.evaluated",
            &decision,
            now_unix,
        )?;
        Ok(decision)
    }
}

/// OPUS-031 (G5b): Request sent by the off-pod `ai-guard-web-egress` mediator.
/// Mission, attempt, profile, and durable permits are derived exclusively server-side
/// from `pod_uid` (never supplied by the mediator).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediatedConnectRequestV1 {
    pub pod_uid: String,
    pub target_url: String,
    pub resolved_ips: Vec<std::net::IpAddr>,
}

/// OPUS-031 (G5b): Decision returned to the off-pod `ai-guard-web-egress` mediator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediatedConnectDecisionV1 {
    pub allowed: bool,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_resolved_ips: Vec<std::net::IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_expires_at_ms: Option<i64>,
    /// Server-derived tenant of the pod (CLD-048: per-tenant tunnel cap in the mediator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

impl AifmService {
    /// OPUS-031 (G5b): Evaluate a mediated web CONNECT request deriving `(operation_id,
    /// mission_id, attempt_id, profile, durable permits)` strictly server-side from `pod_uid`.
    /// Persists durable audit before returning and returns `pinned_resolved_ips` to prevent DNS rebinding.
    pub fn evaluate_mediated_connect(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: MediatedConnectRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<MediatedConnectDecisionV1, AifmServiceError> {
        self.evaluate_mediated_connect_scoped(
            identity,
            path_installation_id,
            None,
            req,
            kill_switch,
        )
    }

    pub fn evaluate_mediated_connect_scoped(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        requested_tenant: Option<Uuid>,
        req: MediatedConnectRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<MediatedConnectDecisionV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_evaluate_egress() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let pod_uid = req.pod_uid.trim();
        if pod_uid.is_empty() || pod_uid.len() > 128 || pod_uid.chars().any(char::is_control) {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        // CLD-068 R2: Fair per-pod in-flight sub-cap so one noisy Pod cannot exhaust the shared
        // `egress_mediator` credential pool and starve sibling pods/tenants.
        let _pod_inflight = MediatedConnectInflightGuard::acquire(
            &self.mediated_connect_pod_inflight,
            pod_uid.to_owned(),
            MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD,
        )?;
        let policy = self
            .egress_policy
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let server_c12 = policy
            .c12_control_endpoint
            .as_ref()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let now_unix = self.clock.now_unix();
        let now_ms = now_unix.saturating_mul(1_000).max(1);
        let (effective_tenant, binding) = if requested_tenant.is_some()
            || identity.tenant_id != self.tenant_id
        {
            let tenant = self.resolve_effective_tenant(identity, requested_tenant)?;
            let binding = self
                .store
                .active_worker_v2_web_by_pod_uid(self.installation_id, tenant, pod_uid, now_unix)?
                .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::Forbidden))?;
            (tenant, binding)
        } else {
            let mut found = None;
            for tenant in self.served_tenants() {
                if let Some(binding) = self.store.active_worker_v2_web_by_pod_uid(
                    self.installation_id,
                    tenant,
                    pod_uid,
                    now_unix,
                )? {
                    found = Some((tenant, binding));
                    break;
                }
            }
            found.ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::Forbidden))?
        };
        let _tenant_inflight = MediatedConnectInflightGuard::acquire(
            &self.mediated_connect_tenant_inflight,
            effective_tenant,
            MAX_INFLIGHT_MEDIATED_CONNECT_PER_TENANT,
        )?;
        let tenant_str = effective_tenant.to_string();
        let op_str = binding.operation_id.to_string();
        let attempt_str = binding.attempt_id.to_string();

        let (decision, permit_expires_at_ms) = if self.store.is_tenant_revoked(effective_tenant)?
            || self.store.is_mission_revoked(binding.mission_id)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch
                .is_mission_revoked(&tenant_str, binding.mission_id)
                .is_some()
            || kill_switch.is_egress_revoked(&tenant_str, &op_str, pod_uid, Some(&attempt_str))
        {
            (
                BrowserEgressDecisionV1 {
                    allowed: false,
                    route: None,
                    deny_reason: Some(BrowserEgressDenyReasonV1::PermitRevoked),
                    pinned_resolved_ips: Vec::new(),
                    audit_record: crate::egress::browser_profile::BrowserEgressAuditRecordV1 {
                        tenant_id: effective_tenant,
                        mission_id: binding.mission_id,
                        attempt_id: binding.attempt_id,
                        mission_kind: crate::egress::EgressMissionKindV1::WebResearch,
                        target_host_redacted: "[revoked_kill_switch]".to_owned(),
                        target_port: None,
                        outcome: crate::egress::browser_profile::BrowserEgressOutcomeV1::Denied,
                        reason_code: "kill_switch_revoked".to_owned(),
                        permit_id: None,
                        resolved_ip_count: req.resolved_ips.len(),
                    },
                },
                None,
            )
        } else {
            let permits = self.store.list_active_browser_egress_permits_for_attempt(
                self.installation_id,
                effective_tenant,
                binding.mission_id,
                binding.attempt_id,
                now_ms,
            )?;
            let profile = crate::egress::BrowserEgressProfileV1 {
                schema_version: crate::egress::BROWSER_EGRESS_PROFILE_SCHEMA_V1.to_owned(),
                tenant_id: effective_tenant,
                mission_id: binding.mission_id,
                attempt_id: binding.attempt_id,
                mission_kind: crate::egress::EgressMissionKindV1::WebResearch,
                c12_control_endpoint: server_c12.clone(),
                allow_http_port_80: policy.allow_http_port_80,
                max_resolution_ips: 8,
                denied_extra_cidrs: Vec::new(),
            };
            let eval = profile
                .evaluate_web_request(&req.target_url, &req.resolved_ips, &permits, now_ms)
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
            let exp_ms = eval.audit_record.permit_id.as_ref().and_then(|pid| {
                permits
                    .iter()
                    .find(|p| p.permit_id.as_str() == pid.as_str())
                    .map(|p| p.expires_at_ms)
            });
            (eval, exp_ms)
        };

        self.store.record_egress_evaluation(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            "egress.browser.evaluated",
            &decision,
            now_unix,
        )?;

        Ok(MediatedConnectDecisionV1 {
            allowed: decision.allowed,
            reason_code: decision.audit_record.reason_code,
            pinned_resolved_ips: decision.pinned_resolved_ips,
            permit_id: decision
                .audit_record
                .permit_id
                .map(|id| id.as_str().to_owned()),
            permit_expires_at_ms,
            tenant_id: Some(effective_tenant.to_string()),
        })
    }
}

impl AifmService {
    /// Lot 3 Mode 2 runtime: evaluate a pinned mTLS `AIFM C12/C14` relay request
    /// (server-owned C12 endpoint truth, channel path prefix, CA pin, anti-SSRF, Worker
    /// Zero-Secret, and live kill-switch), persisting a durable audit event in
    /// `aifm_audit_events` BEFORE returning.
    pub fn evaluate_c12_egress(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: C12EgressEvaluateRequestV1,
        kill_switch: &KillSwitchCoordinator,
    ) -> std::result::Result<BrowserEgressDecisionV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let effective_tenant =
            self.resolve_effective_tenant(identity, Some(req.profile.tenant_id))?;
        // AUD-GUARD-005 (A18): Server-side C12 endpoint truth is mandatory (fail-closed if unconfigured);
        // caller-supplied profile endpoint/CA pin/private CIDRs MUST match server truth verbatim.
        let policy = self
            .egress_policy
            .get()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let server_c12 = policy
            .c12_control_endpoint
            .as_ref()
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        if &req.profile.c12_control_endpoint != server_c12 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let now_unix = self.clock.now_unix();
        let tenant_str = effective_tenant.to_string();
        let attempt_str = req.profile.attempt_id.to_string();
        let active_binding = self.store.active_mission_operation_binding(
            self.installation_id,
            effective_tenant,
            req.profile.mission_id,
            req.profile.attempt_id,
            now_unix,
        )?;
        if let Some((auth_op_id, auth_pod_uid)) = &active_binding {
            if let Some(caller_op) = req.operation_id
                && caller_op != *auth_op_id
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
            if let (Some(caller_pod), Some(server_pod)) =
                (req.pod_uid.as_deref(), auth_pod_uid.as_deref())
                && caller_pod != server_pod
            {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
            }
        }
        let (auth_session_str, auth_worker_str) = match &active_binding {
            Some((op_id, pod_uid)) => (op_id.to_string(), pod_uid.as_deref().unwrap_or("")),
            None => (String::new(), ""),
        };
        let caller_session_str = req
            .operation_id
            .map(|id| id.to_string())
            .unwrap_or_default();
        let caller_worker_str = req.pod_uid.as_deref().unwrap_or("");
        let decision = if active_binding.is_none()
            || self.store.is_tenant_revoked(effective_tenant)?
            || self.store.is_mission_revoked(req.profile.mission_id)?
            || kill_switch.is_tenant_revoked(&tenant_str).is_some()
            || kill_switch
                .is_mission_revoked(&tenant_str, req.profile.mission_id)
                .is_some()
            || kill_switch.is_egress_revoked(
                &tenant_str,
                &auth_session_str,
                auth_worker_str,
                Some(&attempt_str),
            )
            || kill_switch.is_egress_revoked(
                &tenant_str,
                &caller_session_str,
                caller_worker_str,
                Some(&attempt_str),
            ) {
            BrowserEgressDecisionV1 {
                allowed: false,
                route: None,
                deny_reason: Some(BrowserEgressDenyReasonV1::PermitRevoked),
                pinned_resolved_ips: Vec::new(),
                audit_record: crate::egress::browser_profile::BrowserEgressAuditRecordV1 {
                    tenant_id: effective_tenant,
                    mission_id: req.profile.mission_id,
                    attempt_id: req.profile.attempt_id,
                    mission_kind: req.profile.mission_kind,
                    target_host_redacted: "[revoked_kill_switch]".to_owned(),
                    target_port: Some(req.request.port),
                    outcome: crate::egress::browser_profile::BrowserEgressOutcomeV1::Denied,
                    reason_code: "kill_switch_revoked".to_owned(),
                    permit_id: None,
                    resolved_ip_count: req.resolved_ips.len(),
                },
            }
        } else {
            let env_refs: Vec<&str> = req.worker_env_keys.iter().map(String::as_str).collect();
            req.profile
                .evaluate_c12_request_with_path(
                    &req.request,
                    &req.request_path,
                    &req.resolved_ips,
                    &env_refs,
                )
                .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?
        };
        // Audit-before-effect invariant: durable audit commit MUST succeed before returning.
        self.store.record_egress_evaluation(
            self.installation_id,
            effective_tenant,
            &identity.credential_id,
            "egress.c12.evaluated",
            &decision,
            now_unix,
        )?;
        Ok(decision)
    }

    pub async fn reconcile_operation_row(
        &self,
        row: MissionOperationRow,
        actor_id: &str,
        use_read_cache: bool,
    ) -> std::result::Result<MissionObservationV1, AifmServiceError> {
        self.reconcile(
            row,
            actor_id,
            MissionRequestPurpose::Observation,
            use_read_cache,
        )
        .await
    }

    async fn reconcile(
        &self,
        mut row: MissionOperationRow,
        actor_id: &str,
        purpose: MissionRequestPurpose,
        use_read_cache: bool,
    ) -> std::result::Result<MissionObservationV1, AifmServiceError> {
        if row.terminal
            && row.cleanup_confirmed
            && row.resources_absent
            && !row.quota_held
            && !(row.remove_requested && row.state != MissionOperationStateV1::Removed)
        {
            return Ok(self.redact_observation(row.to_observation(self.clock.now_unix())));
        }
        if row.state == MissionOperationStateV1::SuspendedForApproval
            && row.cleanup_confirmed
            && row.resources_absent
            && !row.quota_held
            && !row.cancel_requested
            && !row.remove_requested
        {
            return Ok(self.redact_observation(row.to_observation(self.clock.now_unix())));
        }

        let now_before = self.clock.now_unix();
        let cached_entry = if use_read_cache {
            self.k8s_read_cache.lock().ok().and_then(|cache| {
                cache.get(&row.job_name).and_then(|entry| {
                    if entry.cached_at_unix <= now_before
                        && now_before.saturating_sub(entry.cached_at_unix)
                            < K8S_READ_CACHE_TTL_SECONDS
                    {
                        Some((entry.job.clone(), entry.pods_for_job_uid.clone()))
                    } else {
                        None
                    }
                })
            })
        } else {
            None
        };

        // Step 1: Reconcile missing job_uid after lost CREATE response (using 2s read cache on GET).
        let (observed_job, job_cache_hit) = match &cached_entry {
            Some((cached_job, _)) => (cached_job.clone(), true),
            None => (
                self.backend
                    .get_job_for(purpose, &row.job_name)
                    .await
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?,
                false,
            ),
        };

        if row.job_uid.is_none()
            && let Some(job) = &observed_job
        {
            row = self.store.record_job_created(
                row.operation_id,
                self.installation_id,
                row.tenant_id,
                actor_id,
                &job.job_uid,
                &job.resource_version,
                self.clock.now_unix(),
            )?;
        }

        let now = self.clock.now_unix();
        let Some(job_uid) = row.job_uid.clone() else {
            if use_read_cache && !job_cache_hit {
                self.store_k8s_read_cache(&row.job_name, now, observed_job.clone(), None);
            }
            // ASTRA-008: While CREATE is still in flight / uncertain with no observed UID,
            // never finalize `Removed` or `Cancelled (resources_absent = true)` or release quota.
            if row.create_phase == MissionCreatePhaseV1::InFlight {
                return Ok(self.redact_observation(row.to_observation(now)));
            }
            // No Job exists in K8s.
            if row.remove_requested && row.delete_accepted {
                let updated = self
                    .store
                    .apply_reconciled_observation(ReconciledMissionUpdate {
                        operation_id: row.operation_id,
                        installation_id: self.installation_id,
                        tenant_id: row.tenant_id,
                        actor_id: actor_id.to_owned(),
                        now_unix: now,
                        state: MissionOperationStateV1::Removed,
                        accepted: false,
                        job_uid: None,
                        job_resource_version: None,
                        pod_name: None,
                        pod_uid: None,
                        pod_replacement_detected: row.pod_replacement_detected,
                        identity: None,
                        terminal: true,
                        terminal_reason: row
                            .terminal_reason
                            .clone()
                            .or_else(|| Some("removed_before_create".into())),
                        resources_absent: true,
                        cleanup_confirmed: true,
                        revocation_reason: row
                            .revocation_reason
                            .clone()
                            .or_else(|| Some("removed_by_operator".into())),
                        revoked_at: row.revoked_at.or(Some(now)),
                        quota_held: false,
                        audit_kind: Some("mission.removed".into()),
                        audit_payload: json!({
                            "operation_id": row.operation_id,
                            "mission_id": row.mission_id,
                            "resources_absent": true,
                        }),
                    })?;
                return Ok(self.redact_observation(updated.to_observation(now)));
            }
            if row.cancel_requested {
                let updated = self
                    .store
                    .apply_reconciled_observation(ReconciledMissionUpdate {
                        operation_id: row.operation_id,
                        installation_id: self.installation_id,
                        tenant_id: row.tenant_id,
                        actor_id: actor_id.to_owned(),
                        now_unix: now,
                        state: MissionOperationStateV1::Cancelled,
                        accepted: false,
                        job_uid: None,
                        job_resource_version: None,
                        pod_name: None,
                        pod_uid: None,
                        pod_replacement_detected: row.pod_replacement_detected,
                        identity: None,
                        terminal: true,
                        terminal_reason: Some("cancelled_before_start".into()),
                        resources_absent: true,
                        cleanup_confirmed: false,
                        revocation_reason: row
                            .revocation_reason
                            .clone()
                            .or_else(|| Some("cancelled_by_operator".into())),
                        revoked_at: row.revoked_at.or(Some(now)),
                        quota_held: true,
                        audit_kind: Some("mission.cancelled".into()),
                        audit_payload: json!({
                            "operation_id": row.operation_id,
                            "mission_id": row.mission_id,
                        }),
                    })?;
                return Ok(self.redact_observation(updated.to_observation(now)));
            }
            return Ok(self.redact_observation(row.to_observation(now)));
        };

        // Step 2: Observe Pods strictly filtered by controller ownerReferences matching job_uid.
        let (pods, pods_cache_hit) = match &cached_entry {
            Some((_, Some((cached_uid, cached_pods)))) if cached_uid == &job_uid => {
                (cached_pods.clone(), true)
            }
            _ => (
                self.backend
                    .observe_job_pods_for(purpose, &row.job_name, &job_uid)
                    .await
                    .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?,
                false,
            ),
        };

        let now = self.clock.now_unix();
        if use_read_cache && (!job_cache_hit || !pods_cache_hit) {
            self.store_k8s_read_cache(
                &row.job_name,
                now,
                observed_job.clone(),
                Some((job_uid.clone(), pods.clone())),
            );
        }

        let exact_job = observed_job.filter(|j| j.job_uid == job_uid);
        let job_uid_absent = exact_job.is_none();
        let job_rv = exact_job
            .as_ref()
            .map(|j| j.resource_version.clone())
            .or_else(|| row.job_resource_version.clone());

        // Confirmed absence after pending suspend_for_approval -> finalize SuspendedForApproval
        // and release quota immediately.
        if row.approval_checkpoint.is_some()
            && !row.cancel_requested
            && !row.remove_requested
            && job_uid_absent
            && pods.is_empty()
        {
            let confirmed = self.store.confirm_suspended_for_approval(
                row.operation_id,
                self.installation_id,
                row.tenant_id,
                actor_id,
                now,
            )?;
            return Ok(self.redact_observation(confirmed.to_observation(now)));
        }

        // Confirmed absence after accepted UID-preconditioned remove -> release quota ONLY now!
        if row.remove_requested && row.delete_accepted && job_uid_absent && pods.is_empty() {
            let updated = self
                .store
                .apply_reconciled_observation(ReconciledMissionUpdate {
                    operation_id: row.operation_id,
                    installation_id: self.installation_id,
                    tenant_id: row.tenant_id,
                    actor_id: actor_id.to_owned(),
                    now_unix: now,
                    state: MissionOperationStateV1::Removed,
                    accepted: false,
                    job_uid: Some(job_uid.clone()),
                    job_resource_version: job_rv,
                    pod_name: row.pod_name.clone(),
                    pod_uid: row.pod_uid.clone(),
                    pod_replacement_detected: row.pod_replacement_detected,
                    identity: row.identity.clone(),
                    terminal: true,
                    terminal_reason: row
                        .terminal_reason
                        .clone()
                        .or_else(|| Some("removed".into())),
                    resources_absent: true,
                    cleanup_confirmed: true,
                    revocation_reason: row
                        .revocation_reason
                        .clone()
                        .or_else(|| Some("removed_by_operator".into())),
                    revoked_at: row.revoked_at.or(Some(now)),
                    quota_held: false,
                    audit_kind: Some("mission.removed".into()),
                    audit_payload: json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "job_uid": job_uid,
                        "resources_absent": true,
                        "cleanup_confirmed": true,
                    }),
                })?;
            return Ok(self.redact_observation(updated.to_observation(now)));
        }

        // Evaluate Pod state, Pod replacement, and terminal classifications.
        let mut next_state = row.state;
        let mut next_accepted = row.accepted;
        let mut next_pod_name = row.pod_name.clone();
        let mut next_pod_uid = row.pod_uid.clone();
        let mut next_identity = row.identity.clone();
        let mut pod_replacement_detected = row.pod_replacement_detected;
        let mut pod_reuse_detected = false;
        let mut terminal = row.terminal;
        let mut terminal_reason = row.terminal_reason.clone();
        let mut revocation_reason = row.revocation_reason.clone();
        let mut revoked_at = row.revoked_at;
        let mut audit_kind: Option<String> = None;
        let mut audit_payload = Value::Null;

        let expected_image = self
            .allowed_images
            .get(&row.request.mission.image_digest)
            .map(String::as_str);

        if pods.len() > 1
            || (pods.len() == 1
                && row
                    .pod_uid
                    .as_deref()
                    .is_some_and(|prev_uid| prev_uid != pods[0].pod_uid))
        {
            // Pod replacement detected: immediately revoke old admission, zero double-holder.
            let newly_detected = !pod_replacement_detected;
            pod_replacement_detected = true;
            next_accepted = false;
            if revocation_reason.is_none() {
                revocation_reason = Some("pod_replacement_detected".into());
                revoked_at = Some(now);
            }
            if newly_detected {
                audit_kind = Some("mission.pod.replacement_detected".into());
                audit_payload = json!({
                    "operation_id": row.operation_id,
                    "mission_id": row.mission_id,
                    "previous_pod_uid": row.pod_uid,
                    "observed_pod_uids": pods.iter().map(|p| &p.pod_uid).collect::<Vec<_>>(),
                });
            }
        } else if let Some(pod) = pods.first() {
            let first_bind = row.pod_uid.is_none();
            next_pod_name = Some(pod.pod_name.clone());
            next_pod_uid = Some(pod.pod_uid.clone());

            let sa_matches = pod.service_account == self.worker_service_account;
            let image_matches = expected_image.is_some_and(|img| pod.image == img);

            let workload_identity = WorkloadIdentityV1 {
                issuer: self.workload_issuer.clone(),
                subject: format!(
                    "system:serviceaccount:{}:{}",
                    self.backend.namespace(),
                    pod.service_account
                ),
                tenant_id: row.tenant_id,
                installation_id: self.installation_id,
                instance_id: pod.pod_uid.clone(),
            };
            next_identity = Some(workload_identity);

            if row
                .previous_pod_uid
                .as_deref()
                .is_some_and(|prev| prev == pod.pod_uid)
            {
                // HREQ-28 invariant: resumed Pod 2 MUST have a brand-new distinct Pod UID (`pod2_uid != pod1_uid`).
                pod_reuse_detected = true;
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("pod_uid_reused_across_resume".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("pod_uid_reused_across_resume".into());
                    revoked_at = Some(now);
                }
                if !row.terminal {
                    audit_kind = Some("mission.pod.resume_uid_reuse_refused".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "resumed_from_operation_id": row.resumed_from_operation_id,
                        "reused_pod_uid": pod.pod_uid,
                    });
                }
            } else if !sa_matches || !image_matches {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("pod_spec_mismatch".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("pod_spec_mismatch".into());
                    revoked_at = Some(now);
                }
            } else if pod.oom_killed {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("oom_killed".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("oom_killed".into());
                    revoked_at = Some(now);
                }
                if !row.terminal {
                    audit_kind = Some("mission.pod.oom_killed".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "pod_uid": pod.pod_uid,
                        "exit_code": pod.exit_code,
                    });
                }
            } else if pod.evicted {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("evicted".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("evicted".into());
                    revoked_at = Some(now);
                }
                if !row.terminal {
                    audit_kind = Some("mission.pod.evicted".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "pod_uid": pod.pod_uid,
                    });
                }
            } else if exact_job
                .as_ref()
                .and_then(|j| j.terminal_reason.as_deref())
                == Some("deadline_exceeded")
            {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("deadline_exceeded".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("deadline_exceeded".into());
                    revoked_at = Some(now);
                }
            } else if pod.phase == "Failed" {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some(format!("pod_failed:exit_{}", pod.exit_code.unwrap_or(-1)));
            } else if pod.phase == "Succeeded" {
                next_accepted = false;
                next_state = MissionOperationStateV1::PodObserved;
                terminal = true;
                terminal_reason = Some("succeeded".into());
            } else if exact_job
                .as_ref()
                .is_some_and(|j| j.active == 0 && (j.failed > 0 || j.terminal_reason.is_some()))
            {
                let job_ref = exact_job.as_ref();
                let is_complete = job_ref.is_some_and(|j| {
                    j.succeeded > 0 || j.terminal_reason.as_deref() == Some("complete")
                });
                next_accepted = false;
                terminal = true;
                if is_complete {
                    next_state = MissionOperationStateV1::PodObserved;
                    if terminal_reason.is_none() {
                        terminal_reason = Some("succeeded".into());
                    }
                } else {
                    next_state = MissionOperationStateV1::Failed;
                    if terminal_reason.is_none() {
                        terminal_reason = job_ref
                            .and_then(|j| j.terminal_reason.clone())
                            .or_else(|| Some("job_failed".into()));
                    }
                }
            } else if row.cancel_requested || row.remove_requested {
                next_accepted = false;
            } else if now >= row.expires_at {
                next_accepted = false;
                if revocation_reason.is_none() {
                    revocation_reason = Some("mission_expired".into());
                    revoked_at = Some(now);
                }
            } else if !pod_replacement_detected && revoked_at.is_none() {
                next_state = MissionOperationStateV1::PodObserved;
                next_accepted = true;
                if first_bind {
                    audit_kind = Some("mission.pod.observed".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "job_uid": job_uid,
                        "pod_name": pod.pod_name,
                        "pod_uid": pod.pod_uid,
                    });
                }
            }
        } else {
            // Zero Pods observed for this Job UID.
            if let Some(job) = &exact_job
                && job.active == 0
            {
                if job.succeeded > 0 || job.terminal_reason.as_deref() == Some("complete") {
                    next_accepted = false;
                    next_state = MissionOperationStateV1::PodObserved;
                    terminal = true;
                    if terminal_reason.is_none() {
                        terminal_reason = Some("succeeded".into());
                    }
                } else if job.failed > 0 || job.terminal_reason.is_some() {
                    let reason = job
                        .terminal_reason
                        .clone()
                        .unwrap_or_else(|| "job_failed".into());
                    next_accepted = false;
                    next_state = MissionOperationStateV1::Failed;
                    terminal = true;
                    if terminal_reason.is_none() {
                        terminal_reason = Some(reason.clone());
                    }
                    if reason == "deadline_exceeded" && revocation_reason.is_none() {
                        revocation_reason = Some("deadline_exceeded".into());
                        revoked_at = Some(now);
                    }
                }
            }
            if row.cancel_requested && (job_uid_absent || terminal) {
                next_state = MissionOperationStateV1::Cancelled;
                next_accepted = false;
                terminal = true;
                if terminal_reason.is_none() {
                    terminal_reason = Some("cancelled".into());
                }
            }
        }

        if row.cancel_requested
            && !row.remove_requested
            && ((job_uid_absent && pods.is_empty()) || terminal)
        {
            next_state = MissionOperationStateV1::Cancelled;
            next_accepted = false;
            terminal = true;
            if terminal_reason.is_none() {
                terminal_reason = Some("cancelled".into());
            }
        }

        if row.remove_requested {
            next_accepted = false;
        }

        let mut effective_resources_absent = job_uid_absent && pods.is_empty();
        let mut effective_cleanup_confirmed = row.cleanup_confirmed && effective_resources_absent;
        let mut effective_quota_held = row.quota_held;

        // M183: If a previously created Job (`job_uid.is_some()`) and all its owned Pods are
        // confirmed absent (`404 NotFound`) without a pending cancel/remove/approval flow,
        // classify it as terminal and release its stale quota slot fail-safely.
        if job_uid_absent
            && pods.is_empty()
            && !row.cancel_requested
            && !row.remove_requested
            && row.approval_checkpoint.is_none()
        {
            next_accepted = false;
            if !terminal {
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                if terminal_reason.is_none() {
                    terminal_reason = Some("job_not_found".into());
                }
            }
            if audit_kind.is_none() {
                audit_kind = Some("mission.job.absent_reconciled".into());
                audit_payload = json!({
                    "operation_id": row.operation_id,
                    "mission_id": row.mission_id,
                    "job_uid": job_uid,
                    "terminal_reason": terminal_reason,
                    "resources_absent": true,
                    "cleanup_confirmed": true,
                });
            }
            effective_resources_absent = true;
            effective_cleanup_confirmed = true;
            effective_quota_held = false;
        }

        // Actively destroy the hostile Job 2 when Pod UID reuse across resume is detected,
        // releasing quota only once Kubernetes confirms deletion/absence.
        if pod_reuse_detected {
            self.invalidate_k8s_read_cache(&row.job_name);
            if let Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) = self
                .backend
                .delete_job_with_uid(&row.job_name, &job_uid)
                .await
            {
                let _ = self.store.mark_delete_accepted(
                    row.operation_id,
                    self.installation_id,
                    row.tenant_id,
                    actor_id,
                    now,
                );
                let gone = matches!(
                    (
                        self.backend
                            .get_job_for(MissionRequestPurpose::Mutation, &row.job_name)
                            .await,
                        self.backend
                            .observe_job_pods_for(
                                MissionRequestPurpose::Mutation,
                                &row.job_name,
                                &job_uid,
                            )
                            .await,
                    ),
                    (Ok(current_job), Ok(orig_pods))
                        if current_job.as_ref().is_none_or(|j| j.job_uid != job_uid)
                            && orig_pods.is_empty()
                );
                if gone {
                    effective_resources_absent = true;
                    effective_cleanup_confirmed = true;
                    effective_quota_held = false;
                }
            }
        }

        let updated = self
            .store
            .apply_reconciled_observation(ReconciledMissionUpdate {
                operation_id: row.operation_id,
                installation_id: self.installation_id,
                tenant_id: row.tenant_id,
                actor_id: actor_id.to_owned(),
                now_unix: now,
                state: next_state,
                accepted: next_accepted,
                job_uid: Some(job_uid),
                job_resource_version: job_rv,
                pod_name: next_pod_name,
                pod_uid: next_pod_uid,
                pod_replacement_detected,
                identity: next_identity,
                terminal,
                terminal_reason,
                resources_absent: effective_resources_absent,
                cleanup_confirmed: effective_cleanup_confirmed,
                revocation_reason,
                revoked_at,
                quota_held: effective_quota_held,
                audit_kind,
                audit_payload,
            })?;
        Ok(self.redact_observation(updated.to_observation(now)))
    }

    fn store_k8s_read_cache(
        &self,
        job_name: &str,
        now_unix: i64,
        job: Option<ObservedJob>,
        pods_for_job_uid: Option<(String, Vec<ObservedJobPod>)>,
    ) {
        if let Ok(mut cache) = self.k8s_read_cache.lock() {
            if cache.len() >= K8S_READ_CACHE_MAX_ENTRIES {
                cache.retain(|_, entry| {
                    entry.cached_at_unix <= now_unix
                        && now_unix.saturating_sub(entry.cached_at_unix)
                            < K8S_READ_CACHE_TTL_SECONDS
                });
                if cache.len() >= K8S_READ_CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(
                job_name.to_owned(),
                CachedK8sObservation {
                    cached_at_unix: now_unix,
                    job,
                    pods_for_job_uid,
                },
            );
        }
    }
}

fn load_kubernetes_credentials(
    config: &AifmKubernetesConfigV1,
) -> Result<(KubernetesCredentials, Vec<String>)> {
    let ca_abs =
        control_fs::absolute_path(&config.ca_file).context("invalid Kubernetes ca_file")?;
    let ca = control_fs::PrivateFile::open(&ca_abs, 65_536)
        .context("Kubernetes ca_file must be a private regular file")?;
    match (
        &config.bearer_token_file,
        &config.client_cert_file,
        &config.client_key_file,
    ) {
        (Some(token_path), None, None) => {
            let abs = control_fs::absolute_path(token_path)
                .context("invalid Kubernetes bearer_token_file")?;
            let token = control_fs::PrivateFile::open(&abs, 8192)
                .context("Kubernetes bearer_token_file must be a private regular file")?;
            let mut secrets = Vec::new();
            if let Ok(raw) = std::str::from_utf8(token.bytes()) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    secrets.push(trimmed.to_owned());
                }
            }
            Ok((KubernetesCredentials::bearer(ca, token), secrets))
        }
        (None, Some(cert_path), Some(key_path)) => {
            let cert_abs = control_fs::absolute_path(cert_path)
                .context("invalid Kubernetes client_cert_file")?;
            let key_abs = control_fs::absolute_path(key_path)
                .context("invalid Kubernetes client_key_file")?;
            let cert = control_fs::PrivateFile::open(&cert_abs, 65_536)
                .context("Kubernetes client_cert_file must be a private regular file")?;
            let key = control_fs::PrivateFile::open(&key_abs, 16_384)
                .context("Kubernetes client_key_file must be a private regular file")?;
            Ok((KubernetesCredentials::mutual_tls(ca, cert, key), Vec::new()))
        }
        _ => anyhow::bail!(
            "AIFM Kubernetes config must specify either bearer_token_file OR both client_cert_file and client_key_file"
        ),
    }
}

fn read_bounded_policy_file(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new().read(true).open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_AIFM_POLICY_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(
        !buf.is_empty() && buf.len() <= MAX_AIFM_POLICY_BYTES,
        "policy file exceeds size bound"
    );
    Ok(buf)
}

fn canonical_json_sha256<T: Serialize>(value: &T) -> Result<String> {
    let val = serde_json::to_value(value)?;
    let mut out = Vec::new();
    write_canonical_json(&val, &mut out)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(&out))))
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Object(map) => {
            output.push(b'{');
            let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
            for (index, (k, v)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                serde_json::to_writer(&mut *output, k)?;
                output.push(b':');
                write_canonical_json(v, output)?;
            }
            output.push(b'}');
        }
        Value::Array(items) => {
            output.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical_json(item, output)?;
            }
            output.push(b']');
        }
        scalar => serde_json::to_writer(&mut *output, scalar)?,
    }
    Ok(())
}

/// GuardPort revocations end a workspace UI session under the persistent-session rules.
pub(crate) fn kill_switch_revokes_workspace_ui(
    record: &KillSwitchRecord,
    tenant: &str,
    owner: &str,
    ws: Uuid,
) -> bool {
    kill_switch_record_matches_target(record, tenant, owner, Some(ws), Some(ws), None)
}

fn workspace_ui_revoked(ks: &KillSwitchCoordinator, tenant: &str, owner: &str, ws: Uuid) -> bool {
    ks.active_records(Some(tenant))
        .iter()
        .any(|record| kill_switch_revokes_workspace_ui(record, tenant, owner, ws))
}

/// OPUS-036: Minimum free space required on the gateway state volume before starting a
/// checkpoint capture (64 MiB max archive + 64 MiB safety margin for SQLite WAL).
const MIN_CHECKPOINT_DISK_FREE_BYTES: u64 = 128 * 1024 * 1024;

/// CLD-094: Default checkpoint budget, half of the 512Mi `emptyDir` that DEV/QA mount on `/data`.
const DEFAULT_CHECKPOINT_BUDGET: u64 = 256 * 1024 * 1024;

/// CLD-094: Gives back the 64 MiB of a capture once it is recorded, refused or unwound.
struct CheckpointReservation<'a>(&'a Mutex<u64>);

impl Drop for CheckpointReservation<'_> {
    fn drop(&mut self) {
        let mut reserved = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *reserved = reserved.saturating_sub(MAX_WORKSPACE_SNAPSHOT_BYTES);
    }
}

/// CLD-068 R2: RAII per-key in-flight counter enforcing fair sub-budgets inside the shared
/// `egress_mediator` credential pool with automatic removal of idle entries on Drop.
struct MediatedConnectInflightGuard<'a, K: Eq + std::hash::Hash> {
    map: &'a Mutex<HashMap<K, usize>>,
    key: Option<K>,
}

impl<'a, K: Eq + std::hash::Hash + Clone> MediatedConnectInflightGuard<'a, K> {
    fn acquire(
        map: &'a Mutex<HashMap<K, usize>>,
        key: K,
        limit: usize,
    ) -> std::result::Result<Self, AifmServiceError> {
        let mut guard = map
            .lock()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        let count = guard.get(&key).copied().unwrap_or(0);
        if count >= limit {
            return Err(AifmServiceError::new(AifmErrorCodeV1::TooManyRequests));
        }
        guard.insert(key.clone(), count + 1);
        Ok(Self {
            map,
            key: Some(key),
        })
    }
}

impl<K: Eq + std::hash::Hash> Drop for MediatedConnectInflightGuard<'_, K> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = guard.get_mut(&key) {
                if *count <= 1 {
                    guard.remove(&key);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

#[cfg(unix)]
fn available_disk_bytes(path: &Path) -> std::io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
    })?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let avail = u128::from(stat.f_bavail).saturating_mul(u128::from(stat.f_frsize));
    Ok(u64::try_from(avail).unwrap_or(u64::MAX))
}

#[cfg(not(unix))]
fn available_disk_bytes(_path: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

fn ensure_checkpoint_disk_headroom(path: &Path, required_bytes: u64) -> std::io::Result<()> {
    let available = available_disk_bytes(path)?;
    if available < required_bytes {
        return Err(std::io::Error::other(
            "insufficient free disk headroom for workspace checkpoint",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod warm_pool_error_mapping_tests {
    use super::*;

    #[test]
    fn no_virgin_pod_available_maps_to_not_found_while_attempt_bound_stays_conflict() {
        let empty = map_warm_pool_error(WarmPoolError::NoVirginPodAvailable);
        assert_eq!(empty.code, AifmErrorCodeV1::NotFound);
        assert_eq!(empty.status_code(), StatusCode::NOT_FOUND);

        let bound = map_warm_pool_error(WarmPoolError::AttemptAlreadyBound);
        assert_eq!(bound.code, AifmErrorCodeV1::Conflict);
        assert_eq!(bound.status_code(), StatusCode::CONFLICT);
    }

    #[test]
    fn opus_036_checkpoint_disk_headroom_fails_closed_when_required_exceeds_free() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_checkpoint_disk_headroom(dir.path(), 1).is_ok());
        assert!(
            ensure_checkpoint_disk_headroom(dir.path(), u64::MAX).is_err(),
            "OPUS-036: checkpoint preflight must fail closed when disk headroom is insufficient"
        );
    }

    #[test]
    fn cld_068_r2_egress_mediator_pool_exceeds_single_pod_burst_limit() {
        use crate::runtime::kubernetes::MissionResourceProfileV1;
        use crate::runtime::kubernetes::job::{
            BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesJobError,
            MissionRuntimeBackend, ObservedJob, ObservedJobPod,
        };
        use crate::runtime::kubernetes::runtime_class::RuntimeClassObservation;
        use std::os::unix::fs::PermissionsExt;

        struct NoopMissionBackend;
        impl MissionRuntimeBackend for NoopMissionBackend {
            fn cluster_id(&self) -> &str {
                "cld068-r2"
            }
            fn namespace(&self) -> &str {
                "ai-guard"
            }
            fn check_sandbox_qualified<'a>(
                &'a self,
                _: MissionResourceProfileV1,
                _: Option<&'a str>,
                _: Option<&'a str>,
            ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
                Box::pin(async { Ok(None) })
            }
            fn create_job<'a>(&'a self, _: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
                Box::pin(async { Err(KubernetesJobError::AlreadyExists) })
            }
            fn get_job<'a>(&'a self, _: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
                Box::pin(async { Ok(None) })
            }
            fn observe_job_pods<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
            ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn delete_job_with_uid<'a>(
                &'a self,
                _: &'a str,
                _: &'a str,
            ) -> BackendFuture<'a, DeleteJobOutcome> {
                Box::pin(async { Ok(DeleteJobOutcome::AlreadyAbsent) })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tok_path = root.join("mediator.tok");
        std::fs::write(&tok_path, "cld068-r2-mediator-token-0000000000000001").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inst_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let policy_bytes = br#"{"allowed_argv":[["/usr/local/bin/unleash-worker"]],"denied_executables":["sh","bash","curl","wget","rm","dd","mkfs","mount","umount","sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"]}"#;
        let policy: Policy = serde_json::from_slice(policy_bytes).unwrap();
        let opts = AifmServiceRuntimeOptions {
            tenant_id,
            installation_id: inst_id,
            max_active_missions: 10,
            policy_freshness_window_seconds: 30,
            watched_policy_file: None,
            worker_service_account: "unleash-worker".into(),
            workload_issuer: "https://kubernetes.default.svc".into(),
            projected_token_audience: "ai-guard".into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: None,
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
                image_ref: "registry.k8s.home.arpa/dev/unleash:sha-r2@sha256:0000000000000000000000000000000000000000000000000000000000000001".into(),
            }],
        };
        let cred = AifmMachineCredentialConfig {
            credential_id: "web-egress-mediator".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id: inst_id,
            role: AifmMachineRole::EgressMediator,
            token_file: tok_path,
            mtls_allowed_identities: vec![],
        };
        let (svc, _, _) = AifmService::new_with_allowed_tenants(
            &state_dir,
            opts,
            &[],
            &[cred],
            policy,
            policy_bytes,
            Arc::new(NoopMissionBackend),
            Arc::new(SystemClock),
            &Redactor::new(vec![]),
        )
        .unwrap();
        let mut permits = Vec::new();
        for i in 0..32 {
            let permit = svc.try_acquire_credential_slot("web-egress-mediator");
            assert!(
                permit.is_some(),
                "CLD-068 R2: shared EgressMediator credential must allow >16 concurrent slots across 2 QA replicas (starved at slot {i})"
            );
            permits.push(permit.unwrap());
        }
        // Fair per-pod sub-budget: 1 noisy pod saturates at MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD
        // (4) with 429, while a victim pod acquires slots cleanly and Drop releases zeroed entries.
        let mut noisy_guards = Vec::new();
        for _ in 0..MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD {
            noisy_guards.push(
                MediatedConnectInflightGuard::acquire(
                    &svc.mediated_connect_pod_inflight,
                    "pod-noisy".to_owned(),
                    MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD,
                )
                .unwrap(),
            );
        }
        let noisy_overflow = MediatedConnectInflightGuard::acquire(
            &svc.mediated_connect_pod_inflight,
            "pod-noisy".to_owned(),
            MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD,
        );
        assert_eq!(
            noisy_overflow.err().map(|e| e.code),
            Some(AifmErrorCodeV1::TooManyRequests),
            "CLD-068 R2: 5th concurrent eval from noisy pod must fail with 429"
        );
        let victim = MediatedConnectInflightGuard::acquire(
            &svc.mediated_connect_pod_inflight,
            "pod-victim".to_owned(),
            MAX_INFLIGHT_MEDIATED_CONNECT_PER_POD,
        );
        assert!(
            victim.is_ok(),
            "CLD-068 R2: victim pod must NOT be starved by noisy pod burst"
        );
        drop(noisy_guards);
        drop(victim);
        assert!(
            svc.mediated_connect_pod_inflight.lock().unwrap().is_empty(),
            "CLD-068 R2: released per-pod map entries must be evicted cleanly"
        );
    }
}
