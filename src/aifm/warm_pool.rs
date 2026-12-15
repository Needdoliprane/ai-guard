//! Cloud multi-tenant isolation (`1 Pod = 1 tentative d'un seul tenant`),
//! qualified kernel-isolation `RuntimeClass` verification (`gVisor` / `Kata`),
//! per-tenant quota & audit isolation, and opt-in **Virgin Warm-Pool** manager
//! (`AIFM-032`, `worker-execution-v2.md §4`).
//!
//! # Security Invariants
//! - **1 Pod = 1 attempt of 1 tenant**: once a `PodUidV1` is bound to
//!   `(tenant_id, mission_id, attempt_id, generation)`, it can NEVER be
//!   reused for another tenant (`CrossTenantReuseRefused`) or another attempt
//!   (`PodAlreadyBound`), nor recycled back to `Virgin`.
//! - **Kernel isolation mandatory in Cloud / `code_diagnostic_j05`**: only
//!   explicitly qualified `gVisor` (`runsc` / `gvisor`) or `Kata Containers`
//!   (`kata` / `kata-*`) handlers are admitted; default/unconfined `runc`,
//!   empty, deleting, or unknown handlers fail closed.
//! - **Virginity invariant**: pre-warmed Pods must carry zero tenant data,
//!   zero volumes, zero env vars, zero secrets, zero identity labels or
//!   annotations, read-only rootfs, no privilege escalation, non-root user,
//!   and `network: none` before specialization.
//! - **Opt-in by default**: `WarmPoolConfigV1::default()` has `enabled = false`,
//!   leaving Mode 1 Standalone and on-premise deployments completely untouched.
//! - **Quota released only after confirmed destruction**: tenant worker/CPU/RAM
//!   accounting remains reserved until `confirm_pod_destroyed` confirms Pod
//!   absence.

use crate::runtime::kubernetes::RuntimeClassObservation;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt,
    path::Path,
    sync::Mutex,
};
use uuid::Uuid;

pub const WARM_POOL_CONFIG_SCHEMA_V1: &str = "ai-guard.warm-pool-config.v1";
pub const MAX_TENANT_WORKERS_G10: u32 = 100;
pub const MAX_WARM_POOL_SIZE: usize = 256;
pub const MIN_VIRGIN_POD_TTL_MS: u64 = 1_000;
pub const MAX_VIRGIN_POD_TTL_MS: u64 = 3_600_000;
pub const DEFAULT_VIRGIN_POD_TTL_MS: u64 = 300_000;
pub const DEFAULT_TARGET_ADMISSION_LATENCY_MS: u64 = 3_000;

const FORBIDDEN_SYSTEM_NAMESPACES: [&str; 4] =
    ["default", "kube-system", "kube-public", "kube-node-lease"];

const FORBIDDEN_VIRGIN_IDENTITY_TOKENS: [&str; 29] = [
    "tenant",
    "mission",
    "attempt",
    "run_id",
    "run-id",
    "project",
    "installation",
    "user",
    "account",
    "owner",
    "secret",
    "token",
    "credential",
    "api-key",
    "api_key",
    "password",
    "passwd",
    "oauth",
    "jwt",
    "bearer",
    "org",
    "customer",
    "client",
    "session",
    "workspace",
    "repo",
    "email",
    "aifm",
    "auth",
];

/// Mission kinds defined by `worker-missions.v2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudMissionKindV1 {
    WorkflowRun,
    AutomationReplay,
    CodeDiagnosticJ05,
    WebResearch,
    CommitReview,
}

impl CloudMissionKindV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WorkflowRun => "workflow_run",
            Self::AutomationReplay => "automation_replay",
            Self::CodeDiagnosticJ05 => "code_diagnostic_j05",
            Self::WebResearch => "web_research",
            Self::CommitReview => "commit_review",
        }
    }
}

/// Execution isolation profile determining whether kernel isolation is mandatory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationProfileV1 {
    #[default]
    CloudMultiTenant,
    CodeDiagnosticJ05,
    LocalPro,
}

impl IsolationProfileV1 {
    pub fn requires_kernel_isolation(self) -> bool {
        matches!(self, Self::CloudMultiTenant | Self::CodeDiagnosticJ05)
    }
}

/// Qualified kernel-isolation runtime family (`gVisor` or `Kata Containers`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelIsolationKindV1 {
    GVisor,
    KataContainers,
}

/// Attested kernel-isolation `RuntimeClass`, constructible ONLY through
/// [`verify_kernel_isolation_runtime_class`] or [`verify_runtime_class_for_profile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "QualifiedRuntimeClassWire")]
pub struct QualifiedRuntimeClassV1 {
    name: String,
    handler: String,
    kind: KernelIsolationKindV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QualifiedRuntimeClassWire {
    name: String,
    handler: String,
    kind: KernelIsolationKindV1,
}

impl TryFrom<QualifiedRuntimeClassWire> for QualifiedRuntimeClassV1 {
    type Error = WarmPoolError;

    fn try_from(wire: QualifiedRuntimeClassWire) -> Result<Self, Self::Error> {
        let verified = verify_kernel_isolation_runtime_class(&wire.name, &wire.handler, false)?;
        if verified.kind != wire.kind {
            return Err(WarmPoolError::RuntimeClassNotQualified(
                "deserialized RuntimeClass kind does not match verified handler",
            ));
        }
        Ok(verified)
    }
}

impl QualifiedRuntimeClassV1 {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn handler(&self) -> &str {
        &self.handler
    }

    pub fn kind(&self) -> KernelIsolationKindV1 {
        self.kind
    }
}

/// Canonical non-nil hyphenated lowercase Kubernetes Pod UID.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PodUidV1(String);

impl PodUidV1 {
    pub fn new(id: Uuid) -> Result<Self, WarmPoolError> {
        Self::parse(&id.to_string())
    }

    pub fn random() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn parse(raw: &str) -> Result<Self, WarmPoolError> {
        let parsed = Uuid::parse_str(raw)
            .map_err(|_| WarmPoolError::VirginityViolation(VirginityViolationV1::InvalidPodUid))?;
        if parsed.is_nil() || parsed.to_string() != raw {
            return Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::InvalidPodUid,
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PodUidV1 {
    type Error = WarmPoolError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<PodUidV1> for String {
    fn from(value: PodUidV1) -> Self {
        value.0
    }
}

/// Exact single-tenant attempt identity bound to one ephemeral Pod.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptBindingV1 {
    pub tenant_id: Uuid,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    pub generation: u64,
    pub mission_kind: CloudMissionKindV1,
    /// Optional business workspace UUID (`ovpt.workspaces.v1`, ASTRA-006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
}

impl AttemptBindingV1 {
    pub fn validate(&self) -> Result<(), WarmPoolError> {
        if self.tenant_id.is_nil() {
            return Err(WarmPoolError::InvalidBinding("tenant_id must be non-nil"));
        }
        if self.mission_id.is_nil() {
            return Err(WarmPoolError::InvalidBinding("mission_id must be non-nil"));
        }
        if self.attempt_id.is_nil() {
            return Err(WarmPoolError::InvalidBinding("attempt_id must be non-nil"));
        }
        if self.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err(WarmPoolError::InvalidBinding(
                "data_workspace_id must be non-nil",
            ));
        }
        if self.generation == 0 || self.generation > i64::MAX as u64 {
            return Err(WarmPoolError::InvalidBinding(
                "generation must be within 1..=i64::MAX",
            ));
        }
        Ok(())
    }

    fn key(&self) -> AttemptKey {
        AttemptKey {
            tenant_id: self.tenant_id,
            mission_id: self.mission_id,
            attempt_id: self.attempt_id,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct AttemptKey {
    tenant_id: Uuid,
    mission_id: Uuid,
    attempt_id: Uuid,
    generation: u64,
}

/// Bounded CPU/RAM allocation reserved for one worker Pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodResourceAllocationV1 {
    pub cpu_millicores: u64,
    pub memory_mib: u64,
}

impl PodResourceAllocationV1 {
    pub fn validate(&self) -> Result<(), WarmPoolError> {
        if self.cpu_millicores == 0 || self.cpu_millicores > 64_000 {
            return Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::InvalidResourceAllocation,
            ));
        }
        if self.memory_mib == 0 || self.memory_mib > 262_144 {
            return Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::InvalidResourceAllocation,
            ));
        }
        Ok(())
    }
}

/// Per-tenant resource ceiling enforced independently for each authenticated tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantQuotaConfigV1 {
    pub max_active_workers: u32,
    pub max_cpu_millicores: u64,
    pub max_memory_mib: u64,
}

impl Default for TenantQuotaConfigV1 {
    fn default() -> Self {
        Self {
            max_active_workers: 10,
            max_cpu_millicores: 16_000,
            max_memory_mib: 32_768,
        }
    }
}

impl TenantQuotaConfigV1 {
    pub fn validate(&self) -> Result<(), WarmPoolError> {
        if self.max_active_workers == 0 || self.max_active_workers > MAX_TENANT_WORKERS_G10 {
            return Err(WarmPoolError::InvalidConfig(
                "tenant max_active_workers must be between 1 and 100",
            ));
        }
        if self.max_cpu_millicores == 0 || self.max_cpu_millicores > 1_000_000 {
            return Err(WarmPoolError::InvalidConfig(
                "tenant max_cpu_millicores must be between 1 and 1_000_000",
            ));
        }
        if self.max_memory_mib == 0 || self.max_memory_mib > 4_194_304 {
            return Err(WarmPoolError::InvalidConfig(
                "tenant max_memory_mib must be between 1 and 4_194_304",
            ));
        }
        Ok(())
    }
}

/// Observed per-tenant active quota consumption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantQuotaUsageV1 {
    pub active_workers: u32,
    pub allocated_cpu_millicores: u64,
    pub allocated_memory_mib: u64,
}

/// Pre-admission network posture of a candidate virgin Pod.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirginNetworkModeV1 {
    None,
    RestrictedProxy,
    DefaultBridge,
    Host,
}

/// Candidate blank Pod submitted for admission into the virgin warm-pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirginPodCandidateV1 {
    pub pod_uid: PodUidV1,
    pub pod_name: String,
    pub namespace: String,
    pub image_ref: String,
    pub runtime_class_name: String,
    pub runtime_class_handler: String,
    #[serde(default)]
    pub runtime_class_deleting: bool,
    pub read_only_root_filesystem: bool,
    pub allow_privilege_escalation: bool,
    pub run_as_non_root: bool,
    pub network_mode: VirginNetworkModeV1,
    #[serde(default)]
    pub mounted_volumes: Vec<String>,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_refs: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub resources: PodResourceAllocationV1,
}

/// Specific virginity or hardening violation preventing warm-pool admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirginityViolationV1 {
    InvalidPodUid,
    InvalidPodName,
    ForbiddenNamespace,
    MutableOrInvalidImage,
    RuntimeClassNotQualified,
    RootFilesystemWritable,
    PrivilegeEscalationAllowed,
    RootUserAllowed,
    NetworkNotIsolated,
    VolumesMounted,
    EnvVarsPresent,
    SecretsAttached,
    IdentityLabelPresent,
    IdentityAnnotationPresent,
    InvalidResourceAllocation,
}

impl VirginityViolationV1 {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidPodUid => "invalid_pod_uid",
            Self::InvalidPodName => "invalid_pod_name",
            Self::ForbiddenNamespace => "forbidden_namespace",
            Self::MutableOrInvalidImage => "mutable_or_invalid_image",
            Self::RuntimeClassNotQualified => "runtime_class_not_qualified",
            Self::RootFilesystemWritable => "root_filesystem_writable",
            Self::PrivilegeEscalationAllowed => "privilege_escalation_allowed",
            Self::RootUserAllowed => "root_user_allowed",
            Self::NetworkNotIsolated => "network_not_isolated",
            Self::VolumesMounted => "volumes_mounted",
            Self::EnvVarsPresent => "env_vars_present",
            Self::SecretsAttached => "secrets_attached",
            Self::IdentityLabelPresent => "identity_label_present",
            Self::IdentityAnnotationPresent => "identity_annotation_present",
            Self::InvalidResourceAllocation => "invalid_resource_allocation",
        }
    }
}

/// Closed reason why a Pod entered the terminal `Terminated` state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReasonV1 {
    AttemptCompleted,
    AttemptFailed,
    AttemptCancelled,
    SuspendedForApproval,
    RevokedKillSwitch,
    TtlExpired,
    SpecializationFailed,
    PoolDrained,
}

impl TerminationReasonV1 {
    pub fn code(self) -> &'static str {
        match self {
            Self::AttemptCompleted => "attempt_completed",
            Self::AttemptFailed => "attempt_failed",
            Self::AttemptCancelled => "attempt_cancelled",
            Self::SuspendedForApproval => "suspended_for_approval",
            Self::RevokedKillSwitch => "revoked_kill_switch",
            Self::TtlExpired => "ttl_expired",
            Self::SpecializationFailed => "specialization_failed",
            Self::PoolDrained => "pool_drained",
        }
    }
}

/// Irreversible lifecycle state machine for every tracked Cloud Pod:
/// `Virgin -> Bound -> Terminated` or `Virgin -> Terminated` (NEVER backwards).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum WarmPodStateV1 {
    Virgin {
        created_at_ms: i64,
        expires_at_ms: i64,
    },
    Bound {
        binding: AttemptBindingV1,
        bound_at_ms: i64,
        admission_latency_ms: u64,
    },
    Terminated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binding: Option<AttemptBindingV1>,
        terminated_at_ms: i64,
        reason: TerminationReasonV1,
        destroyed_confirmed: bool,
    },
}

/// Opt-in configuration for the Cloud virgin warm-pool.
///
/// `Default::default()` sets `enabled = false`, keeping Mode 1 Standalone and
/// on-premise installations untouched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolConfigV1 {
    pub schema_version: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub max_virgin_pods: usize,
    #[serde(default = "default_virgin_pod_ttl_ms")]
    pub virgin_pod_ttl_ms: u64,
    #[serde(default = "default_target_admission_latency_ms")]
    pub target_admission_latency_ms: u64,
    #[serde(default)]
    pub isolation_profile: IsolationProfileV1,
    #[serde(default)]
    pub default_tenant_quota: TenantQuotaConfigV1,
}

fn default_virgin_pod_ttl_ms() -> u64 {
    DEFAULT_VIRGIN_POD_TTL_MS
}

fn default_target_admission_latency_ms() -> u64 {
    DEFAULT_TARGET_ADMISSION_LATENCY_MS
}

impl Default for WarmPoolConfigV1 {
    fn default() -> Self {
        Self {
            schema_version: WARM_POOL_CONFIG_SCHEMA_V1.to_owned(),
            enabled: false,
            max_virgin_pods: 0,
            virgin_pod_ttl_ms: DEFAULT_VIRGIN_POD_TTL_MS,
            target_admission_latency_ms: DEFAULT_TARGET_ADMISSION_LATENCY_MS,
            isolation_profile: IsolationProfileV1::CloudMultiTenant,
            default_tenant_quota: TenantQuotaConfigV1::default(),
        }
    }
}

impl WarmPoolConfigV1 {
    pub fn validate(&self) -> Result<(), WarmPoolError> {
        if self.schema_version != WARM_POOL_CONFIG_SCHEMA_V1 {
            return Err(WarmPoolError::InvalidConfig(
                "unsupported warm_pool schema_version",
            ));
        }
        if self.enabled {
            if !self.isolation_profile.requires_kernel_isolation() {
                return Err(WarmPoolError::InvalidConfig(
                    "virgin warm-pool requires a kernel-isolated Cloud or J05 profile",
                ));
            }
            if self.max_virgin_pods == 0 || self.max_virgin_pods > MAX_WARM_POOL_SIZE {
                return Err(WarmPoolError::InvalidConfig(
                    "enabled warm-pool max_virgin_pods must be between 1 and 256",
                ));
            }
        } else if self.max_virgin_pods > MAX_WARM_POOL_SIZE {
            return Err(WarmPoolError::InvalidConfig(
                "max_virgin_pods exceeds ceiling 256",
            ));
        }
        if !(MIN_VIRGIN_POD_TTL_MS..=MAX_VIRGIN_POD_TTL_MS).contains(&self.virgin_pod_ttl_ms) {
            return Err(WarmPoolError::InvalidConfig(
                "virgin_pod_ttl_ms must be between 1_000 and 3_600_000 ms",
            ));
        }
        if self.target_admission_latency_ms == 0 || self.target_admission_latency_ms > 60_000 {
            return Err(WarmPoolError::InvalidConfig(
                "target_admission_latency_ms must be between 1 and 60_000 ms",
            ));
        }
        self.default_tenant_quota.validate()?;
        Ok(())
    }
}

/// Receipt returned after an atomic single-use Pod specialization or cold binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodClaimReceiptV1 {
    pub pod_uid: PodUidV1,
    pub pod_name: String,
    pub namespace: String,
    pub runtime_class: QualifiedRuntimeClassV1,
    pub binding: AttemptBindingV1,
    pub resources: PodResourceAllocationV1,
    pub claimed_at_ms: i64,
    pub admission_latency_ms: u64,
    pub within_slo: bool,
    pub from_warm_pool: bool,
}

/// Closed audit event kind for warm-pool & multi-tenant Pod lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarmPoolAuditKindV1 {
    VirginPodAdmitted,
    VirginPodRejected,
    VirginPodExpired,
    PodSpecializedFromWarmPool,
    ColdPodBound,
    CrossTenantReuseRefused,
    PodReuseRefused,
    TenantQuotaExceeded,
    RuntimeClassRefused,
    SpecializationFailedDestroyed,
    PodTerminationStarted,
    PodDestructionConfirmed,
}

/// Structured, secret-free audit record attributed to a tenant (or `None` for
/// pre-admission virgin-pool lifecycle events).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolAuditEventV1 {
    pub event_id: Uuid,
    pub timestamp_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<Uuid>,
    pub pod_uid: PodUidV1,
    pub kind: WarmPoolAuditKindV1,
    pub detail_code: String,
    /// Honest provenance label distinguishing caller-declared admission assertions
    /// from independently observed kubelet/runtime facts (AUD-GUARD-005).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_source: Option<String>,
}

/// Closed, secret-free errors for Cloud multi-tenant Pod isolation and warm-pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarmPoolError {
    InvalidConfig(&'static str),
    InvalidBinding(&'static str),
    InvalidTimestamp,
    WarmPoolDisabled,
    PoolCapacityReached,
    NoVirginPodAvailable,
    RuntimeClassNotQualified(&'static str),
    VirginityViolation(VirginityViolationV1),
    CrossTenantReuseRefused { pod_uid: PodUidV1 },
    PodAlreadyBound { pod_uid: PodUidV1 },
    PodAlreadyTerminated { pod_uid: PodUidV1 },
    AttemptAlreadyBound,
    PodNotFound { pod_uid: PodUidV1 },
    TenantQuotaExceeded(&'static str),
    SpecializationFailed { pod_uid: PodUidV1 },
    DurableStoreFailure(&'static str),
    LockPoisoned,
}

impl fmt::Display for WarmPoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid warm-pool configuration: {msg}"),
            Self::InvalidBinding(msg) => write!(f, "invalid attempt binding: {msg}"),
            Self::InvalidTimestamp => f.write_str("timestamp must be positive Unix milliseconds"),
            Self::WarmPoolDisabled => f.write_str("virgin warm-pool is disabled by configuration"),
            Self::PoolCapacityReached => f.write_str("virgin warm-pool capacity limit reached"),
            Self::NoVirginPodAvailable => f.write_str("no fresh virgin Pod available in warm-pool"),
            Self::RuntimeClassNotQualified(msg) => {
                write!(f, "kernel-isolation RuntimeClass not qualified: {msg}")
            }
            Self::VirginityViolation(kind) => {
                write!(
                    f,
                    "candidate Pod failed virginity invariant: {}",
                    kind.code()
                )
            }
            Self::CrossTenantReuseRefused { pod_uid } => write!(
                f,
                "cross-tenant Pod reuse refused fail-closed for pod_uid={}",
                pod_uid.as_str()
            ),
            Self::PodAlreadyBound { pod_uid } => write!(
                f,
                "Pod UID {} is already bound to another attempt and cannot be reused",
                pod_uid.as_str()
            ),
            Self::PodAlreadyTerminated { pod_uid } => write!(
                f,
                "Pod UID {} is terminated and can never be reused or returned to Virgin",
                pod_uid.as_str()
            ),
            Self::AttemptAlreadyBound => {
                f.write_str("attempt is already bound to an ephemeral Pod")
            }
            Self::PodNotFound { pod_uid } => {
                write!(f, "Pod UID {} is not registered", pod_uid.as_str())
            }
            Self::TenantQuotaExceeded(msg) => write!(f, "tenant resource quota exceeded: {msg}"),
            Self::SpecializationFailed { pod_uid } => write!(
                f,
                "Pod {} specialization failed; Pod transitioned to Terminated for destruction",
                pod_uid.as_str()
            ),
            Self::DurableStoreFailure(msg) => write!(f, "durable Pod registry error: {msg}"),
            Self::LockPoisoned => f.write_str("warm-pool internal mutex poisoned"),
        }
    }
}

impl std::error::Error for WarmPoolError {}

/// Verify that a `RuntimeClass` name and handler explicitly provide qualified
/// kernel isolation (`gVisor` / `runsc` or `Kata Containers` / `kata-*`),
/// failing closed on `runc`, empty, unknown, or deleting classes.
pub fn verify_kernel_isolation_runtime_class(
    name: &str,
    handler: &str,
    deleting: bool,
) -> Result<QualifiedRuntimeClassV1, WarmPoolError> {
    if deleting {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "RuntimeClass has a pending deletion timestamp",
        ));
    }
    if !valid_k8s_dns_label(name) {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "RuntimeClass name is not a valid Kubernetes DNS label",
        ));
    }
    if handler.is_empty() || handler.len() > 128 || handler.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "RuntimeClass handler is empty or contains invalid characters",
        ));
    }

    let kind = classify_qualified_kernel_handler(handler)?;
    Ok(QualifiedRuntimeClassV1 {
        name: name.to_owned(),
        handler: handler.to_owned(),
        kind,
    })
}

/// Verify an observed Kubernetes `RuntimeClassObservation` for kernel isolation.
pub fn verify_runtime_class_observation(
    observation: &RuntimeClassObservation,
) -> Result<QualifiedRuntimeClassV1, WarmPoolError> {
    verify_kernel_isolation_runtime_class(&observation.name, &observation.handler, false)
}

/// Verify that a profile requiring kernel isolation (`CloudMultiTenant` or
/// `CodeDiagnosticJ05`) has an explicitly qualified `gVisor` or `Kata` class.
pub fn verify_runtime_class_for_profile(
    profile: IsolationProfileV1,
    observation: Option<&RuntimeClassObservation>,
) -> Result<QualifiedRuntimeClassV1, WarmPoolError> {
    if !profile.requires_kernel_isolation() {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "profile does not use Cloud/J05 Kubernetes RuntimeClass verification",
        ));
    }
    let Some(obs) = observation else {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "missing RuntimeClass for Cloud/J05 kernel-isolated profile",
        ));
    };
    verify_runtime_class_observation(obs)
}

fn classify_qualified_kernel_handler(
    handler: &str,
) -> Result<KernelIsolationKindV1, WarmPoolError> {
    match handler {
        "runsc" | "gvisor" => Ok(KernelIsolationKindV1::GVisor),
        "kata" | "kata-qemu" | "kata-clh" | "kata-fc" | "kata-dragonball" | "kata-stratovirt"
        | "kata-remote" => Ok(KernelIsolationKindV1::KataContainers),
        _ => Err(WarmPoolError::RuntimeClassNotQualified(
            "handler must be an explicitly allowlisted gVisor (runsc/gvisor) or Kata VMM shim",
        )),
    }
}

/// Verify every virginity and sandbox hardening invariant of a candidate blank Pod.
pub fn verify_virgin_pod(
    candidate: &VirginPodCandidateV1,
) -> Result<QualifiedRuntimeClassV1, WarmPoolError> {
    // Re-validate Pod UID canonical form.
    PodUidV1::parse(candidate.pod_uid.as_str())?;
    if !valid_k8s_dns_label(&candidate.pod_name) {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::InvalidPodName,
        ));
    }
    if !valid_k8s_dns_label(&candidate.namespace)
        || FORBIDDEN_SYSTEM_NAMESPACES.contains(&candidate.namespace.as_str())
    {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::ForbiddenNamespace,
        ));
    }
    if !valid_immutable_image_ref(&candidate.image_ref) {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::MutableOrInvalidImage,
        ));
    }
    let qualified_rc = verify_kernel_isolation_runtime_class(
        &candidate.runtime_class_name,
        &candidate.runtime_class_handler,
        candidate.runtime_class_deleting,
    )
    .map_err(|_| {
        WarmPoolError::VirginityViolation(VirginityViolationV1::RuntimeClassNotQualified)
    })?;
    if !candidate.read_only_root_filesystem {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::RootFilesystemWritable,
        ));
    }
    if candidate.allow_privilege_escalation {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::PrivilegeEscalationAllowed,
        ));
    }
    if !candidate.run_as_non_root {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::RootUserAllowed,
        ));
    }
    if candidate.network_mode != VirginNetworkModeV1::None {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::NetworkNotIsolated,
        ));
    }
    if !candidate.mounted_volumes.is_empty() {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::VolumesMounted,
        ));
    }
    if !candidate.env_vars.is_empty() {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::EnvVarsPresent,
        ));
    }
    if !candidate.secret_refs.is_empty() {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::SecretsAttached,
        ));
    }
    if has_forbidden_identity_metadata(&candidate.labels) {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::IdentityLabelPresent,
        ));
    }
    if has_forbidden_identity_metadata(&candidate.annotations) {
        return Err(WarmPoolError::VirginityViolation(
            VirginityViolationV1::IdentityAnnotationPresent,
        ));
    }
    candidate.resources.validate()?;
    Ok(qualified_rc)
}

fn has_forbidden_identity_metadata(entries: &BTreeMap<String, String>) -> bool {
    entries.iter().any(|(key, value)| {
        let lower_key = key.to_ascii_lowercase();
        let lower_val = value.to_ascii_lowercase();
        FORBIDDEN_VIRGIN_IDENTITY_TOKENS
            .iter()
            .any(|token| lower_key.contains(token) || lower_val.contains(token))
    })
}

fn valid_k8s_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && (value.as_bytes()[0].is_ascii_lowercase() || value.as_bytes()[0].is_ascii_digit())
        && value
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(super) fn valid_immutable_image_ref(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && image.len() <= 256
            && (name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit())
            && !name.contains("..")
            && !name.contains("//")
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/._-:".contains(&byte)
            })
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[derive(Clone, Debug)]
struct TrackedPodRecord {
    pod_uid: PodUidV1,
    pod_name: String,
    namespace: String,
    runtime_class: QualifiedRuntimeClassV1,
    resources: PodResourceAllocationV1,
    state: WarmPodStateV1,
    /// Permanent owner tenant once bound; NEVER cleared, even after termination,
    /// so any subsequent cross-tenant attempt is refused as `CrossTenantReuseRefused`.
    ever_bound_tenant: Option<Uuid>,
    quota_held: bool,
}

struct WarmPoolInner {
    pods: HashMap<PodUidV1, TrackedPodRecord>,
    virgin_queue: VecDeque<PodUidV1>,
    bound_attempts: HashMap<AttemptKey, PodUidV1>,
    tenant_quotas: HashMap<Uuid, TenantQuotaConfigV1>,
    tenant_usage: HashMap<Uuid, TenantQuotaUsageV1>,
    audit_events: Vec<WarmPoolAuditEventV1>,
    seen_pods_durable: HashSet<PodUidV1>,
    db: Option<Connection>,
}

/// Atomic single-tenant Cloud Pod registry & optional **Virgin Warm-Pool** manager.
pub struct WarmPoolManager {
    config: WarmPoolConfigV1,
    inner: Mutex<WarmPoolInner>,
}

impl fmt::Debug for WarmPoolManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarmPoolManager")
            .field("enabled", &self.config.enabled)
            .field("max_virgin_pods", &self.config.max_virgin_pods)
            .field("isolation_profile", &self.config.isolation_profile)
            .finish_non_exhaustive()
    }
}

/// Live observability snapshot of the warm-pool manager for Mode 2 HTTP endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolStatusSnapshotV1 {
    pub enabled: bool,
    pub isolation_profile: IsolationProfileV1,
    pub max_virgin_pods: usize,
    pub virgin_pods: usize,
    pub bound_pods: usize,
    pub pending_destruction_pods: usize,
    pub tenant_quota_usage: TenantQuotaUsageV1,
}

impl WarmPoolManager {
    /// Create an in-memory `WarmPoolManager` enforcing all isolation invariants.
    pub fn new(config: WarmPoolConfigV1) -> Result<Self, WarmPoolError> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Mutex::new(WarmPoolInner {
                pods: HashMap::new(),
                virgin_queue: VecDeque::new(),
                bound_attempts: HashMap::new(),
                tenant_quotas: HashMap::new(),
                tenant_usage: HashMap::new(),
                audit_events: Vec::new(),
                seen_pods_durable: HashSet::new(),
                db: None,
            }),
        })
    }

    /// Open a SQLite-backed `WarmPoolManager` whose Pod UID bindings survive
    /// process restarts so a previously bound Pod UID can never be reused
    /// across attempts or tenants.
    pub fn open_durable(db_path: &Path, config: WarmPoolConfigV1) -> Result<Self, WarmPoolError> {
        config.validate()?;
        let inspect_private = |p: &Path| -> Result<bool, WarmPoolError> {
            match std::fs::symlink_metadata(p) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(_) => Err(WarmPoolError::DurableStoreFailure(
                    "failed to inspect sqlite registry path",
                )),
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(WarmPoolError::DurableStoreFailure(
                            "sqlite registry path must be a regular file (not a symlink)",
                        ));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if meta.nlink() != 1 {
                            return Err(WarmPoolError::DurableStoreFailure(
                                "sqlite registry path must not be hardlinked",
                            ));
                        }
                        if (meta.permissions().mode() & 0o077) != 0 {
                            return Err(WarmPoolError::DurableStoreFailure(
                                "sqlite registry path must not be group/world accessible",
                            ));
                        }
                    }
                    Ok(true)
                }
            }
        };

        let _ = inspect_private(db_path)?;
        let (canonical_parent, open_path) = match (db_path.parent(), db_path.file_name()) {
            (Some(parent), Some(file_name)) if !parent.as_os_str().is_empty() => {
                let canonical_parent = std::fs::canonicalize(parent).map_err(|_| {
                    WarmPoolError::DurableStoreFailure("sqlite registry parent directory invalid")
                })?;
                let joined = canonical_parent.join(file_name);
                (Some(canonical_parent), joined)
            }
            _ => (None, db_path.to_path_buf()),
        };
        let existed = inspect_private(&open_path)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = open_path.as_os_str().to_owned();
            sidecar.push(suffix);
            let _ = inspect_private(&std::path::PathBuf::from(sidecar))?;
        }

        let schema_sql = "PRAGMA trusted_schema = OFF;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS cloud_pod_bindings_v1 (
                 pod_uid TEXT PRIMARY KEY NOT NULL,
                 pod_name TEXT NOT NULL,
                 namespace TEXT NOT NULL,
                 runtime_class_name TEXT NOT NULL,
                 runtime_class_handler TEXT NOT NULL,
                 cpu_millicores INTEGER NOT NULL,
                 memory_mib INTEGER NOT NULL,
                 tenant_id TEXT NOT NULL,
                 mission_id TEXT NOT NULL,
                 attempt_id TEXT NOT NULL,
                 generation INTEGER NOT NULL,
                 mission_kind TEXT NOT NULL,
                 data_workspace_id TEXT,
                 bound_at_ms INTEGER NOT NULL,
                 admission_latency_ms INTEGER NOT NULL,
                 terminated_at_ms INTEGER,
                 termination_reason TEXT,
                 destroyed_confirmed INTEGER NOT NULL DEFAULT 0,
                 UNIQUE(tenant_id, mission_id, attempt_id, generation)
             );";
        let rw_nofollow =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;

        if !existed {
            // BUG-SIGKILL-04: Stage new durable warm-pool DB at 0600 in a hidden file,
            // fold WAL into a single self-contained file, fsync, and rename atomically.
            let parent_dir = canonical_parent
                .as_deref()
                .unwrap_or_else(|| Path::new("."));
            let tmp_path = parent_dir.join(format!(
                ".tmp-init-warmpool-{}-{}.sqlite",
                std::process::id(),
                Uuid::new_v4()
            ));
            let stage_res: Result<(), WarmPoolError> = (|| {
                let mut opts = std::fs::OpenOptions::new();
                opts.create_new(true).read(true).write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                drop(opts.open(&tmp_path).map_err(|_| {
                    WarmPoolError::DurableStoreFailure("failed to stage private sqlite registry")
                })?);
                {
                    let stage_conn =
                        Connection::open_with_flags(&tmp_path, rw_nofollow).map_err(|_| {
                            WarmPoolError::DurableStoreFailure("failed to open staged sqlite")
                        })?;
                    stage_conn
                        .busy_timeout(std::time::Duration::from_secs(5))
                        .map_err(|_| {
                            WarmPoolError::DurableStoreFailure("failed to set busy_timeout")
                        })?;
                    stage_conn.execute_batch(schema_sql).map_err(|_| {
                        WarmPoolError::DurableStoreFailure("failed to initialize sqlite schema")
                    })?;
                    stage_conn
                        .execute_batch(
                            "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                        )
                        .map_err(|_| {
                            WarmPoolError::DurableStoreFailure("failed to checkpoint staged sqlite")
                        })?;
                }
                std::fs::File::open(&tmp_path)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| {
                        WarmPoolError::DurableStoreFailure("failed to fsync staged sqlite")
                    })?;
                std::fs::rename(&tmp_path, &open_path).map_err(|_| {
                    WarmPoolError::DurableStoreFailure("failed to publish sqlite registry")
                })?;
                if let Ok(dir_file) = std::fs::File::open(parent_dir) {
                    let _ = dir_file.sync_all();
                }
                Ok(())
            })();
            if let Err(err) = stage_res {
                let _ = std::fs::remove_file(&tmp_path);
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut sidecar = tmp_path.as_os_str().to_owned();
                    sidecar.push(suffix);
                    let _ = std::fs::remove_file(std::path::PathBuf::from(sidecar));
                }
                return Err(err);
            }
        }

        let conn = Connection::open_with_flags(&open_path, rw_nofollow)
            .map_err(|_| WarmPoolError::DurableStoreFailure("failed to open sqlite registry"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| WarmPoolError::DurableStoreFailure("failed to set busy_timeout"))?;
        conn.execute_batch(schema_sql).map_err(|_| {
            WarmPoolError::DurableStoreFailure("failed to initialize sqlite schema")
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = open_path.as_os_str().to_owned();
                sidecar.push(suffix);
                let sidecar_path = std::path::PathBuf::from(sidecar);
                if let Ok(meta) = std::fs::symlink_metadata(&sidecar_path)
                    && !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                {
                    let _ = std::fs::set_permissions(
                        &sidecar_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
        }

        let mut inner = WarmPoolInner {
            pods: HashMap::new(),
            virgin_queue: VecDeque::new(),
            bound_attempts: HashMap::new(),
            tenant_quotas: HashMap::new(),
            tenant_usage: HashMap::new(),
            audit_events: Vec::new(),
            seen_pods_durable: HashSet::new(),
            db: None,
        };

        {
            let mut stmt = conn
                .prepare(
                    "SELECT pod_uid, pod_name, namespace, runtime_class_name,
                            runtime_class_handler, cpu_millicores, memory_mib,
                            tenant_id, mission_id, attempt_id, generation,
                            mission_kind, data_workspace_id, bound_at_ms, admission_latency_ms,
                            terminated_at_ms, termination_reason, destroyed_confirmed
                     FROM cloud_pod_bindings_v1",
                )
                .map_err(|_| {
                    WarmPoolError::DurableStoreFailure("failed to prepare reload query")
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        (
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, String>(8)?,
                        ),
                        (
                            row.get::<_, String>(9)?,
                            row.get::<_, i64>(10)?,
                            row.get::<_, String>(11)?,
                            row.get::<_, Option<String>>(12)?,
                            row.get::<_, i64>(13)?,
                            row.get::<_, i64>(14)?,
                            row.get::<_, Option<i64>>(15)?,
                            row.get::<_, Option<String>>(16)?,
                            row.get::<_, i64>(17)?,
                        ),
                    ))
                })
                .map_err(|_| WarmPoolError::DurableStoreFailure("failed to query durable rows"))?;

            for row_res in rows {
                let (
                    (
                        pod_uid_raw,
                        pod_name,
                        namespace,
                        rc_name,
                        rc_handler,
                        cpu_raw,
                        mem_raw,
                        tenant_raw,
                        mission_raw,
                    ),
                    (
                        attempt_raw,
                        gen_raw,
                        kind_raw,
                        dws_raw,
                        bound_at_ms,
                        latency_raw,
                        terminated_at_ms,
                        term_reason_raw,
                        destroyed_raw,
                    ),
                ) = row_res
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt durable row"))?;

                let pod_uid = PodUidV1::parse(&pod_uid_raw)
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt pod_uid"))?;
                let runtime_class =
                    verify_kernel_isolation_runtime_class(&rc_name, &rc_handler, false)
                        .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt runtime_class"))?;
                let resources = PodResourceAllocationV1 {
                    cpu_millicores: u64::try_from(cpu_raw)
                        .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt cpu"))?,
                    memory_mib: u64::try_from(mem_raw)
                        .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt memory"))?,
                };
                resources
                    .validate()
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt resource bounds"))?;
                let tenant_id = Uuid::parse_str(&tenant_raw)
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt tenant_id"))?;
                let mission_id = Uuid::parse_str(&mission_raw)
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt mission_id"))?;
                let attempt_id = Uuid::parse_str(&attempt_raw)
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt attempt_id"))?;
                let generation = u64::try_from(gen_raw)
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt generation"))?;
                let mission_kind: CloudMissionKindV1 =
                    serde_json::from_str(&format!("\"{kind_raw}\""))
                        .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt mission_kind"))?;
                let data_workspace_id = dws_raw
                    .as_deref()
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt data_workspace_id"))?;
                let binding = AttemptBindingV1 {
                    tenant_id,
                    mission_id,
                    attempt_id,
                    generation,
                    mission_kind,
                    data_workspace_id,
                };
                binding
                    .validate()
                    .map_err(|_| WarmPoolError::DurableStoreFailure("corrupt attempt binding"))?;
                let destroyed_confirmed = destroyed_raw != 0;
                let state = match terminated_at_ms {
                    Some(ts) => {
                        let reason_str = term_reason_raw.as_deref().ok_or(
                            WarmPoolError::DurableStoreFailure("missing termination_reason"),
                        )?;
                        let reason: TerminationReasonV1 =
                            serde_json::from_str(&format!("\"{reason_str}\"")).map_err(|_| {
                                WarmPoolError::DurableStoreFailure("corrupt termination_reason")
                            })?;
                        WarmPodStateV1::Terminated {
                            binding: Some(binding.clone()),
                            terminated_at_ms: ts,
                            reason,
                            destroyed_confirmed,
                        }
                    }
                    None => {
                        if destroyed_confirmed {
                            return Err(WarmPoolError::DurableStoreFailure(
                                "corrupt row: bound pod marked destroyed_confirmed",
                            ));
                        }
                        let admission_latency_ms = u64::try_from(latency_raw).map_err(|_| {
                            WarmPoolError::DurableStoreFailure("corrupt admission_latency_ms")
                        })?;
                        WarmPodStateV1::Bound {
                            binding: binding.clone(),
                            bound_at_ms,
                            admission_latency_ms,
                        }
                    }
                };
                let quota_held = !destroyed_confirmed;
                if quota_held {
                    add_tenant_usage(&mut inner.tenant_usage, tenant_id, resources);
                }
                inner.bound_attempts.insert(binding.key(), pod_uid.clone());
                inner.seen_pods_durable.insert(pod_uid.clone());
                inner.pods.insert(
                    pod_uid.clone(),
                    TrackedPodRecord {
                        pod_uid,
                        pod_name,
                        namespace,
                        runtime_class,
                        resources,
                        state,
                        ever_bound_tenant: Some(tenant_id),
                        quota_held,
                    },
                );
            }
        }

        inner.db = Some(conn);
        Ok(Self {
            config,
            inner: Mutex::new(inner),
        })
    }

    pub fn config(&self) -> &WarmPoolConfigV1 {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Configure an explicit resource quota for a single tenant.
    pub fn set_tenant_quota(
        &self,
        tenant_id: Uuid,
        quota: TenantQuotaConfigV1,
    ) -> Result<(), WarmPoolError> {
        if tenant_id.is_nil() {
            return Err(WarmPoolError::InvalidBinding("tenant_id must be non-nil"));
        }
        quota.validate()?;
        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        guard.tenant_quotas.insert(tenant_id, quota);
        Ok(())
    }

    /// Inspect current active worker/CPU/RAM usage for a single tenant.
    pub fn tenant_quota_usage(&self, tenant_id: Uuid) -> Result<TenantQuotaUsageV1, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard
            .tenant_usage
            .get(&tenant_id)
            .copied()
            .unwrap_or_default())
    }

    /// Admit a blank candidate Pod into the opt-in virgin warm-pool after
    /// verifying every virginity and kernel-isolation invariant fail-closed.
    pub fn admit_virgin_pod(
        &self,
        candidate: VirginPodCandidateV1,
        now_ms: i64,
    ) -> Result<PodUidV1, WarmPoolError> {
        if !self.config.enabled {
            return Err(WarmPoolError::WarmPoolDisabled);
        }
        if now_ms <= 0 {
            return Err(WarmPoolError::InvalidTimestamp);
        }

        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        // Recycle expired virgin pods first so stale pods never block fresh admissions.
        let _ = recycle_expired_locked(&mut guard, now_ms);

        // Never allow a previously seen/bound/terminated Pod UID back into Virgin.
        if let Some(existing) = guard.pods.get(&candidate.pod_uid) {
            return match &existing.state {
                WarmPodStateV1::Terminated { .. } => Err(WarmPoolError::PodAlreadyTerminated {
                    pod_uid: candidate.pod_uid,
                }),
                WarmPodStateV1::Bound { .. } | WarmPodStateV1::Virgin { .. } => {
                    Err(WarmPoolError::PodAlreadyBound {
                        pod_uid: candidate.pod_uid,
                    })
                }
            };
        }

        let qualified_rc = match verify_virgin_pod(&candidate) {
            Ok(rc) => rc,
            Err(err) => {
                let code = match &err {
                    WarmPoolError::VirginityViolation(v) => v.code(),
                    _ => "virginity_rejected",
                };
                push_audit(
                    &mut guard,
                    now_ms,
                    None,
                    None,
                    None,
                    candidate.pod_uid.clone(),
                    WarmPoolAuditKindV1::VirginPodRejected,
                    code,
                );
                return Err(err);
            }
        };

        if guard.virgin_queue.len() >= self.config.max_virgin_pods {
            return Err(WarmPoolError::PoolCapacityReached);
        }

        let expires_at_ms = now_ms
            .checked_add(i64::try_from(self.config.virgin_pod_ttl_ms).unwrap_or(i64::MAX))
            .ok_or(WarmPoolError::InvalidTimestamp)?;
        let pod_uid = candidate.pod_uid.clone();

        guard.pods.insert(
            pod_uid.clone(),
            TrackedPodRecord {
                pod_uid: pod_uid.clone(),
                pod_name: candidate.pod_name,
                namespace: candidate.namespace,
                runtime_class: qualified_rc,
                resources: candidate.resources,
                state: WarmPodStateV1::Virgin {
                    created_at_ms: now_ms,
                    expires_at_ms,
                },
                ever_bound_tenant: None,
                quota_held: false,
            },
        );
        guard.virgin_queue.push_back(pod_uid.clone());
        push_audit(
            &mut guard,
            now_ms,
            None,
            None,
            None,
            pod_uid.clone(),
            WarmPoolAuditKindV1::VirginPodAdmitted,
            "virgin_admitted",
        );
        Ok(pod_uid)
    }

    /// Expire all virgin Pods whose TTL has elapsed (`expires_at_ms <= now_ms`),
    /// transitioning them irreversibly `Virgin -> Terminated(TtlExpired)` and
    /// returning their UIDs so the caller deletes them from the cluster.
    pub fn recycle_expired_virgin_pods(&self, now_ms: i64) -> Result<Vec<PodUidV1>, WarmPoolError> {
        if now_ms <= 0 {
            return Err(WarmPoolError::InvalidTimestamp);
        }
        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(recycle_expired_locked(&mut guard, now_ms))
    }

    /// Atomically claim and specialize one fresh virgin Pod for an exact
    /// `(tenant_id, mission_id, attempt_id, generation)` tuple.
    pub fn claim_virgin_pod(
        &self,
        binding: AttemptBindingV1,
        requested_at_ms: i64,
        now_ms: i64,
    ) -> Result<PodClaimReceiptV1, WarmPoolError> {
        self.claim_virgin_pod_with_specializer(binding, requested_at_ms, now_ms, |_| Ok(()))
    }

    /// Atomically claim a virgin Pod and execute a specialization step.
    ///
    /// If `specialize` fails partway, the claimed Pod is **irreversibly**
    /// transitioned to `Terminated(SpecializationFailed)` (NEVER returned to
    /// `Virgin`) and placed in `pending_destruction_pods()` for cleanup.
    pub fn claim_virgin_pod_with_specializer<F>(
        &self,
        binding: AttemptBindingV1,
        requested_at_ms: i64,
        now_ms: i64,
        specialize: F,
    ) -> Result<PodClaimReceiptV1, WarmPoolError>
    where
        F: FnOnce(&PodClaimReceiptV1) -> Result<(), &'static str>,
    {
        if !self.config.enabled {
            return Err(WarmPoolError::WarmPoolDisabled);
        }
        binding.validate()?;
        if requested_at_ms <= 0 || now_ms <= 0 || now_ms < requested_at_ms {
            return Err(WarmPoolError::InvalidTimestamp);
        }

        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let _ = recycle_expired_locked(&mut guard, now_ms);

        let attempt_key = binding.key();
        if guard.bound_attempts.contains_key(&attempt_key) {
            return Err(WarmPoolError::AttemptAlreadyBound);
        }

        let Some(candidate_uid) = guard.virgin_queue.front().cloned() else {
            return Err(WarmPoolError::NoVirginPodAvailable);
        };
        let candidate_resources = guard
            .pods
            .get(&candidate_uid)
            .ok_or(WarmPoolError::NoVirginPodAvailable)?
            .resources;

        if let Err(err) = check_tenant_quota(
            &guard,
            &self.config.default_tenant_quota,
            binding.tenant_id,
            candidate_resources,
        ) {
            push_audit(
                &mut guard,
                now_ms,
                Some(binding.tenant_id),
                Some(binding.mission_id),
                Some(binding.attempt_id),
                candidate_uid,
                WarmPoolAuditKindV1::TenantQuotaExceeded,
                "tenant_quota_exceeded",
            );
            return Err(err);
        }

        // Validate virgin state BEFORE popping or touching durable storage / K8s.
        let (pod_name, namespace, runtime_class, resources) = {
            let record = guard
                .pods
                .get(&candidate_uid)
                .ok_or(WarmPoolError::NoVirginPodAvailable)?;
            if !matches!(record.state, WarmPodStateV1::Virgin { .. })
                || record.ever_bound_tenant.is_some()
            {
                return Err(WarmPoolError::PodAlreadyBound {
                    pod_uid: candidate_uid,
                });
            }
            (
                record.pod_name.clone(),
                record.namespace.clone(),
                record.runtime_class.clone(),
                record.resources,
            )
        };

        let base_latency_ms =
            u64::try_from(now_ms.saturating_sub(requested_at_ms)).unwrap_or(u64::MAX);
        let mut receipt = PodClaimReceiptV1 {
            pod_uid: candidate_uid.clone(),
            pod_name: pod_name.clone(),
            namespace: namespace.clone(),
            runtime_class: runtime_class.clone(),
            binding: binding.clone(),
            resources,
            claimed_at_ms: now_ms,
            admission_latency_ms: base_latency_ms,
            within_slo: base_latency_ms <= self.config.target_admission_latency_ms,
            from_warm_pool: true,
        };

        // Durability BEFORE side-effect (AGENTS.md "Audit avant effet"): commit the
        // exclusive Pod binding into SQLite under BEGIN IMMEDIATE BEFORE popping or
        // executing `specialize(&receipt)` so a DB error can never leave a live
        // specialized K8s Pod untracked in `Virgin` state.
        persist_pod_binding_if_durable(guard.db.as_mut(), &receipt, None)?;

        let pod_uid = guard
            .virgin_queue
            .pop_front()
            .ok_or(WarmPoolError::NoVirginPodAvailable)?;
        debug_assert_eq!(pod_uid, candidate_uid);

        // CDX-GUARD-011: Measure real monotonic specialization duration around `specialize(&receipt)`.
        let spec_started = std::time::Instant::now();
        if specialize(&receipt).is_err() {
            let _ = update_durable_termination_if_present(
                guard.db.as_mut(),
                &pod_uid,
                now_ms,
                TerminationReasonV1::SpecializationFailed,
                false,
                true,
            );
            if let Some(record) = guard.pods.get_mut(&pod_uid) {
                record.ever_bound_tenant = Some(binding.tenant_id);
                record.state = WarmPodStateV1::Terminated {
                    binding: Some(binding.clone()),
                    terminated_at_ms: now_ms,
                    reason: TerminationReasonV1::SpecializationFailed,
                    destroyed_confirmed: false,
                };
                record.quota_held = true;
            }
            // Record attempt_key consistently with SQLite UNIQUE(tenant_id, mission_id,
            // attempt_id, generation) so retries require a fresh generation instead of
            // racing into a split-brain UNIQUE failure after specializing a 2nd Pod.
            guard.bound_attempts.insert(attempt_key, pod_uid.clone());
            guard.seen_pods_durable.insert(pod_uid.clone());
            add_tenant_usage(&mut guard.tenant_usage, binding.tenant_id, resources);
            push_audit(
                &mut guard,
                now_ms,
                Some(binding.tenant_id),
                Some(binding.mission_id),
                Some(binding.attempt_id),
                pod_uid.clone(),
                WarmPoolAuditKindV1::SpecializationFailedDestroyed,
                "specialization_failed",
            );
            return Err(WarmPoolError::SpecializationFailed { pod_uid });
        }
        let spec_elapsed_ms = u64::try_from(spec_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let admission_latency_ms = base_latency_ms.saturating_add(spec_elapsed_ms);
        let within_slo = admission_latency_ms <= self.config.target_admission_latency_ms;
        receipt.admission_latency_ms = admission_latency_ms;
        receipt.within_slo = within_slo;

        if let Some(record) = guard.pods.get_mut(&pod_uid) {
            record.ever_bound_tenant = Some(binding.tenant_id);
            record.state = WarmPodStateV1::Bound {
                binding: binding.clone(),
                bound_at_ms: now_ms,
                admission_latency_ms,
            };
            record.quota_held = true;
        }
        guard.bound_attempts.insert(attempt_key, pod_uid.clone());
        guard.seen_pods_durable.insert(pod_uid.clone());
        add_tenant_usage(&mut guard.tenant_usage, binding.tenant_id, resources);
        push_audit(
            &mut guard,
            now_ms,
            Some(binding.tenant_id),
            Some(binding.mission_id),
            Some(binding.attempt_id),
            pod_uid,
            WarmPoolAuditKindV1::PodSpecializedFromWarmPool,
            if within_slo {
                "warm_pool_specialized_within_slo"
            } else {
                "warm_pool_specialized_over_slo"
            },
        );
        Ok(receipt)
    }

    /// Look up the Pod name recorded for `pod_uid`, if tracked in the warm-pool registry.
    pub fn pod_name_for_uid(&self, pod_uid: &PodUidV1) -> Result<Option<String>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard.pods.get(pod_uid).map(|r| r.pod_name.clone()))
    }

    /// Register a cold-start Cloud Pod binding directly (works even when the
    /// optional warm-pool is disabled), enforcing `1 Pod = 1 tentative`,
    /// qualified `gVisor`/`Kata` RuntimeClass, tenant quotas, and audit logs.
    #[allow(clippy::too_many_arguments)]
    pub fn register_cold_pod_binding(
        &self,
        pod_uid: PodUidV1,
        pod_name: String,
        namespace: String,
        runtime_class: Option<&RuntimeClassObservation>,
        resources: PodResourceAllocationV1,
        binding: AttemptBindingV1,
        now_ms: i64,
    ) -> Result<PodClaimReceiptV1, WarmPoolError> {
        binding.validate()?;
        resources.validate()?;
        if now_ms <= 0 {
            return Err(WarmPoolError::InvalidTimestamp);
        }
        if !valid_k8s_dns_label(&pod_name) {
            return Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::InvalidPodName,
            ));
        }
        if !valid_k8s_dns_label(&namespace)
            || FORBIDDEN_SYSTEM_NAMESPACES.contains(&namespace.as_str())
        {
            return Err(WarmPoolError::VirginityViolation(
                VirginityViolationV1::ForbiddenNamespace,
            ));
        }

        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;

        // Check RuntimeClass qualification BEFORE binding.
        let qualified_rc =
            match verify_runtime_class_for_profile(self.config.isolation_profile, runtime_class) {
                Ok(rc) => rc,
                Err(err) => {
                    push_audit(
                        &mut guard,
                        now_ms,
                        Some(binding.tenant_id),
                        Some(binding.mission_id),
                        Some(binding.attempt_id),
                        pod_uid,
                        WarmPoolAuditKindV1::RuntimeClassRefused,
                        "runtime_class_not_qualified",
                    );
                    return Err(err);
                }
            };

        // Enforce 1 Pod = 1 attempt of 1 tenant (cross-tenant check first!).
        if let Some(existing) = guard.pods.get(&pod_uid) {
            if let Some(owner_tenant) = existing.ever_bound_tenant
                && owner_tenant != binding.tenant_id
            {
                push_audit(
                    &mut guard,
                    now_ms,
                    Some(binding.tenant_id),
                    Some(binding.mission_id),
                    Some(binding.attempt_id),
                    pod_uid.clone(),
                    WarmPoolAuditKindV1::CrossTenantReuseRefused,
                    "cross_tenant_pod_reuse_refused",
                );
                return Err(WarmPoolError::CrossTenantReuseRefused { pod_uid });
            }
            push_audit(
                &mut guard,
                now_ms,
                Some(binding.tenant_id),
                Some(binding.mission_id),
                Some(binding.attempt_id),
                pod_uid.clone(),
                WarmPoolAuditKindV1::PodReuseRefused,
                "pod_already_bound_or_terminated",
            );
            return Err(WarmPoolError::PodAlreadyBound { pod_uid });
        }

        let attempt_key = binding.key();
        if guard.bound_attempts.contains_key(&attempt_key) {
            return Err(WarmPoolError::AttemptAlreadyBound);
        }

        if let Err(err) = check_tenant_quota(
            &guard,
            &self.config.default_tenant_quota,
            binding.tenant_id,
            resources,
        ) {
            push_audit(
                &mut guard,
                now_ms,
                Some(binding.tenant_id),
                Some(binding.mission_id),
                Some(binding.attempt_id),
                pod_uid,
                WarmPoolAuditKindV1::TenantQuotaExceeded,
                "tenant_quota_exceeded",
            );
            return Err(err);
        }

        let receipt = PodClaimReceiptV1 {
            pod_uid: pod_uid.clone(),
            pod_name: pod_name.clone(),
            namespace: namespace.clone(),
            runtime_class: qualified_rc.clone(),
            binding: binding.clone(),
            resources,
            claimed_at_ms: now_ms,
            admission_latency_ms: 0,
            within_slo: true,
            from_warm_pool: false,
        };
        persist_pod_binding_if_durable(guard.db.as_mut(), &receipt, None)?;

        guard.pods.insert(
            pod_uid.clone(),
            TrackedPodRecord {
                pod_uid: pod_uid.clone(),
                pod_name,
                namespace,
                runtime_class: qualified_rc,
                resources,
                state: WarmPodStateV1::Bound {
                    binding: binding.clone(),
                    bound_at_ms: now_ms,
                    admission_latency_ms: 0,
                },
                ever_bound_tenant: Some(binding.tenant_id),
                quota_held: true,
            },
        );
        guard.bound_attempts.insert(attempt_key, pod_uid.clone());
        guard.seen_pods_durable.insert(pod_uid.clone());
        add_tenant_usage(&mut guard.tenant_usage, binding.tenant_id, resources);
        push_audit(
            &mut guard,
            now_ms,
            Some(binding.tenant_id),
            Some(binding.mission_id),
            Some(binding.attempt_id),
            pod_uid,
            WarmPoolAuditKindV1::ColdPodBound,
            "cold_pod_bound",
        );
        Ok(receipt)
    }

    /// Verify that a live Pod UID belongs exclusively to `(tenant_id, mission_id, attempt_id)`.
    pub fn verify_pod_owner(
        &self,
        pod_uid: &PodUidV1,
        expected_tenant_id: Uuid,
        expected_mission_id: Uuid,
        expected_attempt_id: Uuid,
    ) -> Result<(), WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let Some(record) = guard.pods.get(pod_uid) else {
            return Err(WarmPoolError::PodNotFound {
                pod_uid: pod_uid.clone(),
            });
        };
        if let Some(owner_tenant) = record.ever_bound_tenant
            && owner_tenant != expected_tenant_id
        {
            return Err(WarmPoolError::CrossTenantReuseRefused {
                pod_uid: pod_uid.clone(),
            });
        }
        match &record.state {
            WarmPodStateV1::Bound { binding, .. } => {
                if binding.tenant_id != expected_tenant_id {
                    Err(WarmPoolError::CrossTenantReuseRefused {
                        pod_uid: pod_uid.clone(),
                    })
                } else if binding.mission_id != expected_mission_id
                    || binding.attempt_id != expected_attempt_id
                {
                    Err(WarmPoolError::PodAlreadyBound {
                        pod_uid: pod_uid.clone(),
                    })
                } else {
                    Ok(())
                }
            }
            WarmPodStateV1::Terminated { .. } => Err(WarmPoolError::PodAlreadyTerminated {
                pod_uid: pod_uid.clone(),
            }),
            WarmPodStateV1::Virgin { .. } => Err(WarmPoolError::PodNotFound {
                pod_uid: pod_uid.clone(),
            }),
        }
    }

    /// Transition a `Bound` (or `Virgin`) Pod irreversibly to `Terminated`
    /// with `destroyed_confirmed = false`. Tenant quota remains held until
    /// [`Self::confirm_pod_destroyed`] confirms actual cluster absence.
    pub fn begin_pod_termination(
        &self,
        pod_uid: &PodUidV1,
        reason: TerminationReasonV1,
        now_ms: i64,
    ) -> Result<(), WarmPoolError> {
        if now_ms <= 0 {
            return Err(WarmPoolError::InvalidTimestamp);
        }
        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let (binding, already_terminated) = {
            let record = guard
                .pods
                .get(pod_uid)
                .ok_or_else(|| WarmPoolError::PodNotFound {
                    pod_uid: pod_uid.clone(),
                })?;
            match &record.state {
                WarmPodStateV1::Bound { binding, .. } => (Some(binding.clone()), false),
                WarmPodStateV1::Virgin { .. } => (None, false),
                WarmPodStateV1::Terminated { .. } => (None, true),
            }
        };
        if already_terminated {
            return Ok(());
        }

        update_durable_termination_if_present(
            guard.db.as_mut(),
            pod_uid,
            now_ms,
            reason,
            false,
            binding.is_some(),
        )?;
        guard.virgin_queue.retain(|uid| uid != pod_uid);

        if let Some(record) = guard.pods.get_mut(pod_uid) {
            record.state = WarmPodStateV1::Terminated {
                binding: binding.clone(),
                terminated_at_ms: now_ms,
                reason,
                destroyed_confirmed: false,
            };
        }
        push_audit(
            &mut guard,
            now_ms,
            binding.as_ref().map(|b| b.tenant_id),
            binding.as_ref().map(|b| b.mission_id),
            binding.as_ref().map(|b| b.attempt_id),
            pod_uid.clone(),
            WarmPoolAuditKindV1::PodTerminationStarted,
            reason.code(),
        );
        Ok(())
    }

    /// Confirm that a terminated Pod has been destroyed in the runtime,
    /// releasing its tenant worker/CPU/RAM quota while permanently keeping its
    /// UID in the registry so it can never be reused.
    pub fn confirm_pod_destroyed(
        &self,
        pod_uid: &PodUidV1,
        now_ms: i64,
    ) -> Result<(), WarmPoolError> {
        if now_ms <= 0 {
            return Err(WarmPoolError::InvalidTimestamp);
        }
        let mut guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let (tenant_id, mission_id, attempt_id, resources, release_quota, term_ts, reason) = {
            let record = guard
                .pods
                .get(pod_uid)
                .ok_or_else(|| WarmPoolError::PodNotFound {
                    pod_uid: pod_uid.clone(),
                })?;
            match &record.state {
                WarmPodStateV1::Terminated {
                    binding,
                    terminated_at_ms,
                    reason,
                    destroyed_confirmed,
                } => {
                    if *destroyed_confirmed {
                        return Ok(());
                    }
                    (
                        binding.as_ref().map(|b| b.tenant_id),
                        binding.as_ref().map(|b| b.mission_id),
                        binding.as_ref().map(|b| b.attempt_id),
                        record.resources,
                        record.quota_held,
                        *terminated_at_ms,
                        *reason,
                    )
                }
                WarmPodStateV1::Bound { .. } => {
                    return Err(WarmPoolError::InvalidBinding(
                        "begin_pod_termination must precede confirm_pod_destroyed",
                    ));
                }
                WarmPodStateV1::Virgin { .. } => {
                    return Err(WarmPoolError::InvalidBinding(
                        "virgin Pod must be terminated before confirming destruction",
                    ));
                }
            }
        };

        update_durable_termination_if_present(
            guard.db.as_mut(),
            pod_uid,
            term_ts,
            reason,
            true,
            tenant_id.is_some(),
        )?;
        if let Some(record) = guard.pods.get_mut(pod_uid) {
            if let WarmPodStateV1::Terminated {
                destroyed_confirmed,
                ..
            } = &mut record.state
            {
                *destroyed_confirmed = true;
            }
            record.quota_held = false;
        }
        if release_quota && let Some(tid) = tenant_id {
            sub_tenant_usage(&mut guard.tenant_usage, tid, resources);
        }
        push_audit(
            &mut guard,
            now_ms,
            tenant_id,
            mission_id,
            attempt_id,
            pod_uid.clone(),
            WarmPoolAuditKindV1::PodDestructionConfirmed,
            "pod_destruction_confirmed",
        );
        Ok(())
    }

    pub fn pod_state(&self, pod_uid: &PodUidV1) -> Result<Option<WarmPodStateV1>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard.pods.get(pod_uid).map(|r| r.state.clone()))
    }

    pub fn virgin_pool_len(&self) -> Result<usize, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard.virgin_queue.len())
    }

    /// Snapshot of live warm-pool state and per-tenant quota usage for Mode 2 HTTP observability.
    /// Bound and pending-destruction counts are scoped strictly to `tenant_id` (zero cross-tenant visibility).
    pub fn status_snapshot(
        &self,
        tenant_id: Uuid,
    ) -> Result<WarmPoolStatusSnapshotV1, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let bound_pods = guard
            .pods
            .values()
            .filter(|rec| {
                matches!(
                    &rec.state,
                    WarmPodStateV1::Bound { binding, .. } if binding.tenant_id == tenant_id
                )
            })
            .count();
        let pending_destruction_pods = guard
            .pods
            .values()
            .filter(|rec| {
                matches!(
                    &rec.state,
                    WarmPodStateV1::Terminated {
                        binding: Some(binding),
                        destroyed_confirmed: false,
                        ..
                    } if binding.tenant_id == tenant_id
                )
            })
            .count();
        let tenant_quota_usage = guard
            .tenant_usage
            .get(&tenant_id)
            .cloned()
            .unwrap_or_default();
        Ok(WarmPoolStatusSnapshotV1 {
            enabled: self.config.enabled,
            isolation_profile: self.config.isolation_profile,
            max_virgin_pods: self.config.max_virgin_pods,
            virgin_pods: guard.virgin_queue.len(),
            bound_pods,
            pending_destruction_pods,
            tenant_quota_usage,
        })
    }

    /// Immediately transition every live `Bound` warm-pool pod belonging to
    /// `(tenant_id, mission_id)` to `Terminated(RevokedKillSwitch)` for destruction.
    pub fn terminate_pods_for_mission(
        &self,
        tenant_id: Uuid,
        mission_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<PodUidV1>, WarmPoolError> {
        let target_uids: Vec<PodUidV1> = {
            let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
            guard
                .pods
                .values()
                .filter(|rec| {
                    matches!(
                        &rec.state,
                        WarmPodStateV1::Bound { binding, .. }
                            if binding.tenant_id == tenant_id && binding.mission_id == mission_id
                    )
                })
                .map(|rec| rec.pod_uid.clone())
                .collect()
        };
        let mut terminated = Vec::with_capacity(target_uids.len());
        for uid in target_uids {
            if self
                .begin_pod_termination(&uid, TerminationReasonV1::RevokedKillSwitch, now_ms)
                .is_ok()
            {
                terminated.push(uid);
            }
        }
        Ok(terminated)
    }

    /// ASTRA-006: Immediately transition every live `Bound` warm-pool pod belonging to
    /// `(tenant_id, data_workspace_id)` to `Terminated(RevokedKillSwitch)` without touching
    /// sibling workspaces of the same tenant.
    pub fn terminate_pods_for_data_workspace(
        &self,
        tenant_id: Uuid,
        data_workspace_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<PodUidV1>, WarmPoolError> {
        let target_uids: Vec<PodUidV1> = {
            let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
            guard
                .pods
                .values()
                .filter(|rec| {
                    matches!(
                        &rec.state,
                        WarmPodStateV1::Bound { binding, .. }
                            if binding.tenant_id == tenant_id
                                && binding.data_workspace_id == Some(data_workspace_id)
                    )
                })
                .map(|rec| rec.pod_uid.clone())
                .collect()
        };
        let mut terminated = Vec::with_capacity(target_uids.len());
        for uid in target_uids {
            if self
                .begin_pod_termination(&uid, TerminationReasonV1::RevokedKillSwitch, now_ms)
                .is_ok()
            {
                terminated.push(uid);
            }
        }
        Ok(terminated)
    }

    /// ASTRA-125: Return all tracked Pod UIDs occupying a slot (Virgin, Bound, or
    /// Terminated awaiting destruction confirmation) so durable reconciliation deduplicates
    /// cluster inventory against SQLite allocations.
    pub fn active_or_pending_pod_uids(
        &self,
    ) -> Result<std::collections::BTreeSet<PodUidV1>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard
            .pods
            .values()
            .filter(|rec| {
                !matches!(
                    rec.state,
                    WarmPodStateV1::Terminated {
                        destroyed_confirmed: true,
                        ..
                    }
                )
            })
            .map(|rec| rec.pod_uid.clone())
            .collect())
    }

    /// Immediately transition every live `Bound` warm-pool pod belonging to
    /// `tenant_id` to `Terminated(RevokedKillSwitch)` for destruction.
    pub fn terminate_pods_for_tenant(
        &self,
        tenant_id: Uuid,
        now_ms: i64,
    ) -> Result<Vec<PodUidV1>, WarmPoolError> {
        let target_uids: Vec<PodUidV1> = {
            let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
            guard
                .pods
                .values()
                .filter(|rec| {
                    matches!(
                        &rec.state,
                        WarmPodStateV1::Bound { binding, .. } if binding.tenant_id == tenant_id
                    )
                })
                .map(|rec| rec.pod_uid.clone())
                .collect()
        };
        let mut terminated = Vec::with_capacity(target_uids.len());
        for uid in target_uids {
            if self
                .begin_pod_termination(&uid, TerminationReasonV1::RevokedKillSwitch, now_ms)
                .is_ok()
            {
                terminated.push(uid);
            }
        }
        Ok(terminated)
    }

    /// PNC-G5: Terminate one exact `Bound` warm-pool Pod belonging to `tenant_id`
    /// matching `pod_uid` (e.g. from a `KillSwitchScope::WorkerEgress` event).
    pub fn terminate_pod_by_uid(
        &self,
        tenant_id: Uuid,
        pod_uid: &str,
        now_ms: i64,
    ) -> Result<bool, WarmPoolError> {
        let matched: Option<PodUidV1> = {
            let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
            guard.pods.values().find_map(|rec| match &rec.state {
                WarmPodStateV1::Bound { binding, .. }
                    if binding.tenant_id == tenant_id && rec.pod_uid.as_str() == pod_uid =>
                {
                    Some(rec.pod_uid.clone())
                }
                _ => None,
            })
        };
        let Some(uid) = matched else {
            return Ok(false);
        };
        self.begin_pod_termination(&uid, TerminationReasonV1::RevokedKillSwitch, now_ms)?;
        Ok(true)
    }

    /// List all Pods in `Terminated { destroyed_confirmed: false }` awaiting
    /// confirmed cluster deletion.
    pub fn pending_destruction_pods(&self) -> Result<Vec<PodUidV1>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        let mut pending: Vec<PodUidV1> = guard
            .pods
            .values()
            .filter_map(|record| match record.state {
                WarmPodStateV1::Terminated {
                    destroyed_confirmed: false,
                    ..
                } => Some(record.pod_uid.clone()),
                _ => None,
            })
            .collect();
        pending.sort();
        Ok(pending)
    }

    /// Return audit events strictly belonging to `tenant_id` (zero cross-tenant visibility).
    pub fn audit_events_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<WarmPoolAuditEventV1>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard
            .audit_events
            .iter()
            .filter(|ev| ev.tenant_id == Some(tenant_id))
            .cloned()
            .collect())
    }

    /// Return pre-admission virgin-pool lifecycle events (`tenant_id == None`).
    pub fn pool_lifecycle_audit_events(&self) -> Result<Vec<WarmPoolAuditEventV1>, WarmPoolError> {
        let guard = self.inner.lock().map_err(|_| WarmPoolError::LockPoisoned)?;
        Ok(guard
            .audit_events
            .iter()
            .filter(|ev| ev.tenant_id.is_none())
            .cloned()
            .collect())
    }
}

fn recycle_expired_locked(guard: &mut WarmPoolInner, now_ms: i64) -> Vec<PodUidV1> {
    let mut expired = Vec::new();
    let mut remaining = VecDeque::with_capacity(guard.virgin_queue.len());
    while let Some(uid) = guard.virgin_queue.pop_front() {
        let is_expired = guard
            .pods
            .get(&uid)
            .is_some_and(|record| match record.state {
                WarmPodStateV1::Virgin { expires_at_ms, .. } => now_ms >= expires_at_ms,
                _ => true,
            });
        if is_expired {
            if let Some(record) = guard.pods.get_mut(&uid)
                && matches!(record.state, WarmPodStateV1::Virgin { .. })
            {
                record.state = WarmPodStateV1::Terminated {
                    binding: None,
                    terminated_at_ms: now_ms,
                    reason: TerminationReasonV1::TtlExpired,
                    destroyed_confirmed: false,
                };
                expired.push(uid.clone());
            }
        } else {
            remaining.push_back(uid);
        }
    }
    guard.virgin_queue = remaining;
    for uid in &expired {
        push_audit(
            guard,
            now_ms,
            None,
            None,
            None,
            uid.clone(),
            WarmPoolAuditKindV1::VirginPodExpired,
            "virgin_ttl_expired",
        );
    }
    expired
}

fn check_tenant_quota(
    guard: &WarmPoolInner,
    default_quota: &TenantQuotaConfigV1,
    tenant_id: Uuid,
    resources: PodResourceAllocationV1,
) -> Result<(), WarmPoolError> {
    let quota = guard
        .tenant_quotas
        .get(&tenant_id)
        .copied()
        .unwrap_or(*default_quota);
    let usage = guard
        .tenant_usage
        .get(&tenant_id)
        .copied()
        .unwrap_or_default();
    if usage.active_workers.saturating_add(1) > quota.max_active_workers {
        return Err(WarmPoolError::TenantQuotaExceeded(
            "max_active_workers reached for tenant",
        ));
    }
    if usage
        .allocated_cpu_millicores
        .saturating_add(resources.cpu_millicores)
        > quota.max_cpu_millicores
    {
        return Err(WarmPoolError::TenantQuotaExceeded(
            "max_cpu_millicores reached for tenant",
        ));
    }
    if usage
        .allocated_memory_mib
        .saturating_add(resources.memory_mib)
        > quota.max_memory_mib
    {
        return Err(WarmPoolError::TenantQuotaExceeded(
            "max_memory_mib reached for tenant",
        ));
    }
    Ok(())
}

fn add_tenant_usage(
    usage_map: &mut HashMap<Uuid, TenantQuotaUsageV1>,
    tenant_id: Uuid,
    resources: PodResourceAllocationV1,
) {
    let entry = usage_map.entry(tenant_id).or_default();
    entry.active_workers = entry.active_workers.saturating_add(1);
    entry.allocated_cpu_millicores = entry
        .allocated_cpu_millicores
        .saturating_add(resources.cpu_millicores);
    entry.allocated_memory_mib = entry
        .allocated_memory_mib
        .saturating_add(resources.memory_mib);
}

fn sub_tenant_usage(
    usage_map: &mut HashMap<Uuid, TenantQuotaUsageV1>,
    tenant_id: Uuid,
    resources: PodResourceAllocationV1,
) {
    if let Some(entry) = usage_map.get_mut(&tenant_id) {
        entry.active_workers = entry.active_workers.saturating_sub(1);
        entry.allocated_cpu_millicores = entry
            .allocated_cpu_millicores
            .saturating_sub(resources.cpu_millicores);
        entry.allocated_memory_mib = entry
            .allocated_memory_mib
            .saturating_sub(resources.memory_mib);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_audit(
    guard: &mut WarmPoolInner,
    timestamp_ms: i64,
    tenant_id: Option<Uuid>,
    mission_id: Option<Uuid>,
    attempt_id: Option<Uuid>,
    pod_uid: PodUidV1,
    kind: WarmPoolAuditKindV1,
    detail_code: &'static str,
) {
    let attestation_source = matches!(
        kind,
        WarmPoolAuditKindV1::VirginPodAdmitted | WarmPoolAuditKindV1::VirginPodRejected
    )
    .then(|| "caller_declared_unobserved".to_owned());
    guard.audit_events.push(WarmPoolAuditEventV1 {
        event_id: Uuid::new_v4(),
        timestamp_ms,
        tenant_id,
        mission_id,
        attempt_id,
        pod_uid,
        kind,
        detail_code: detail_code.to_owned(),
        attestation_source,
    });
}

fn persist_pod_binding_if_durable(
    db: Option<&mut Connection>,
    receipt: &PodClaimReceiptV1,
    termination: Option<(i64, TerminationReasonV1, bool)>,
) -> Result<(), WarmPoolError> {
    let Some(conn) = db else {
        return Ok(());
    };
    let (term_ts, term_reason, destroyed) = match termination {
        Some((ts, reason, confirmed)) => (Some(ts), Some(reason.code()), i64::from(confirmed)),
        None => (None, None, 0),
    };
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| WarmPoolError::DurableStoreFailure("failed to begin immediate binding tx"))?;
    tx.execute(
        "INSERT INTO cloud_pod_bindings_v1 (
            pod_uid, pod_name, namespace, runtime_class_name, runtime_class_handler,
            cpu_millicores, memory_mib, tenant_id, mission_id, attempt_id,
            generation, mission_kind, data_workspace_id, bound_at_ms, admission_latency_ms,
            terminated_at_ms, termination_reason, destroyed_confirmed
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        params![
            receipt.pod_uid.as_str(),
            &receipt.pod_name,
            &receipt.namespace,
            receipt.runtime_class.name(),
            receipt.runtime_class.handler(),
            i64::try_from(receipt.resources.cpu_millicores).unwrap_or(i64::MAX),
            i64::try_from(receipt.resources.memory_mib).unwrap_or(i64::MAX),
            receipt.binding.tenant_id.to_string(),
            receipt.binding.mission_id.to_string(),
            receipt.binding.attempt_id.to_string(),
            i64::try_from(receipt.binding.generation).unwrap_or(i64::MAX),
            receipt.binding.mission_kind.as_str(),
            receipt.binding.data_workspace_id.map(|id| id.to_string()),
            receipt.claimed_at_ms,
            i64::try_from(receipt.admission_latency_ms).unwrap_or(i64::MAX),
            term_ts,
            term_reason,
            destroyed,
        ],
    )
    .map_err(|_| WarmPoolError::DurableStoreFailure("failed to persist durable Pod binding"))?;
    tx.commit()
        .map_err(|_| WarmPoolError::DurableStoreFailure("failed to commit durable Pod binding"))?;
    Ok(())
}

fn update_durable_termination_if_present(
    db: Option<&mut Connection>,
    pod_uid: &PodUidV1,
    terminated_at_ms: i64,
    reason: TerminationReasonV1,
    destroyed_confirmed: bool,
    require_row: bool,
) -> Result<(), WarmPoolError> {
    let Some(conn) = db else {
        return Ok(());
    };
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| {
            WarmPoolError::DurableStoreFailure("failed to begin immediate termination tx")
        })?;
    let affected = tx
        .execute(
            "UPDATE cloud_pod_bindings_v1
             SET terminated_at_ms = ?1, termination_reason = ?2, destroyed_confirmed = ?3
             WHERE pod_uid = ?4",
            params![
                terminated_at_ms,
                reason.code(),
                i64::from(destroyed_confirmed),
                pod_uid.as_str(),
            ],
        )
        .map_err(|_| WarmPoolError::DurableStoreFailure("failed to update durable termination"))?;
    if require_row && affected == 0 {
        return Err(WarmPoolError::DurableStoreFailure(
            "bound pod missing from durable registry during termination update",
        ));
    }
    tx.commit()
        .map_err(|_| WarmPoolError::DurableStoreFailure("failed to commit durable termination"))?;
    Ok(())
}

#[cfg(test)]
mod warm_pool_atomic_open_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn open_durable_enforces_0600_atomic_stage_and_rejects_permissive_or_symlink_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("warm_pool.sqlite");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

            let cfg = WarmPoolConfigV1 {
                enabled: true,
                max_virgin_pods: 4,
                ..WarmPoolConfigV1::default()
            };

            // 1. Fresh atomic open must produce 0600 (never 0644 umask!).
            let mgr = WarmPoolManager::open_durable(&db_path, cfg.clone()).unwrap();
            drop(mgr);
            let mode = std::fs::symlink_metadata(&db_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "BUG-SIGKILL-04: WarmPoolManager::open_durable must create 0600 file, got {:o}",
                mode
            );

            // 2. Permissive 0644 db on reopen MUST be rejected fail-closed.
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                WarmPoolManager::open_durable(&db_path, cfg.clone()).is_err(),
                "BUG-SIGKILL-04: group/world-readable warm_pool registry MUST be rejected"
            );
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            // 3. Symlinked -wal sidecar MUST be rejected fail-closed.
            let wal = PathBuf::from(format!("{}-wal", db_path.display()));
            let _ = std::fs::remove_file(&wal);
            let victim = dir.path().join("wal-victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            symlink(&victim, &wal).unwrap();
            assert!(
                WarmPoolManager::open_durable(&db_path, cfg).is_err(),
                "BUG-SIGKILL-04: symlinked -wal sidecar MUST be rejected"
            );
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        }
    }
}
