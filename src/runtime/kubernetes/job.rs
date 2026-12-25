//! Kubernetes `batch/v1` Job backend for AIFM-023 mission workers.
//!
//! Uses the existing strict HTTPS `Transport` and `KubernetesAuthorityV1`:
//! - Verifies `RuntimeClass` (`node.k8s.io/v1`) before admitting profiles that
//!   require gVisor (J05).
//! - Renders a closed, non-root, capability-dropped Job manifest with
//!   `automountServiceAccountToken: false` and projects a short-lived
//!   ServiceAccount token volume ONLY into the `bootstrap` container (never
//!   into the business `worker` container).
//! - Observes Pods strictly by `metadata.namespace` AND controller
//!   `ownerReferences` (`batch/v1` `Job`, exact `job_name` and `job_uid`),
//!   never trusting Pod labels alone.
//! - Deletes Jobs strictly with `preconditions.uid` so a recreated Job sharing
//!   the same name with a different UID is never deleted.
use super::{
    KubernetesAuthorityV1, KubernetesCredentials, KubernetesError, KubernetesResult,
    runtime_class::{
        RuntimeClassObservation, is_qualified_kernel_isolation_handler,
        verify_deny_all_egress_network_policy, verify_runtime_class,
        verify_worker_v2_egress_network_policy,
    },
    transport::Transport,
    valid_dns_label, valid_dns_subdomain, valid_immutable_image, valid_uid,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fmt, future::Future, pin::Pin, sync::Arc};
use uuid::Uuid;

pub type BackendFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, KubernetesJobError>> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KubernetesJobError {
    SandboxNotQualified(String),
    InvalidSpec(String),
    AlreadyExists,
    NotFound,
    PreconditionConflict,
    Transport(KubernetesError),
}

impl fmt::Display for KubernetesJobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SandboxNotQualified(reason) => write!(f, "sandbox not qualified: {reason}"),
            Self::InvalidSpec(reason) => write!(f, "invalid Kubernetes Job spec: {reason}"),
            Self::AlreadyExists => f.write_str("Kubernetes Job already exists"),
            Self::NotFound => f.write_str("Kubernetes Job not found"),
            Self::PreconditionConflict => f.write_str("Kubernetes Job UID precondition conflict"),
            Self::Transport(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for KubernetesJobError {}

impl From<KubernetesError> for KubernetesJobError {
    fn from(value: KubernetesError) -> Self {
        Self::Transport(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissionResourceProfileV1 {
    /// DAT J05 profile: 2 CPU, 4096 MiB RAM, 10240 MiB ephemeral-storage,
    /// 300s activeDeadlineSeconds, mandatory gVisor RuntimeClass.
    J05,
    /// Readiness probe profile: 2 CPU, 1024 MiB RAM, 256 MiB /tmp,
    /// 64 MiB /home/agent, optional/configured RuntimeClass.
    ReadinessProbe,
    /// Bounded AIFM bootstrap + Unleash profile (`bootstrap-abc-v1`).
    BootstrapAbcV1,
    /// Canonical `worker-missions.v2` profile (`workflow_run`, `automation_replay`,
    /// `commit_review` v2): mandatory gVisor/Kata kernel isolation, default-deny
    /// egress except pinned mTLS AIFM C12, short-lived projected Pod bearer token
    /// and worker mTLS identity mounted read-only in the main `worker` container
    /// (zero LLM/OAuth secrets).
    WorkerV2,
    /// Canonical `worker-missions.v2` isolated code diagnostic profile
    /// (`code_diagnostic_j05`): J05 resource envelope + mandatory gVisor/Kata +
    /// default-deny egress except pinned mTLS AIFM C12 + projected token & mTLS
    /// identity mounted read-only in the main `worker` container.
    WorkerV2J05,
    /// Canonical `worker-missions.v2` web research profile (`web_research` /
    /// `unleash-browser`): mandatory gVisor/Kata + default-deny egress except
    /// pinned mTLS AIFM C12 and off-pod web-egress mediator (`POST /egress/mediated-connect`,
    /// ≤ 30s live revocation latency; refused fail-closed when mediator is unconfigured)
    /// + projected tokens & mTLS identity mounted read-only in the main `worker` container.
    WorkerV2Web,
}

impl MissionResourceProfileV1 {
    /// Only canonical profile names are accepted (no undocumented aliases).
    pub fn from_profile_name(name: &str) -> Option<Self> {
        match name {
            "j05" => Some(Self::J05),
            "readiness-probe" => Some(Self::ReadinessProbe),
            "bootstrap-abc-v1" => Some(Self::BootstrapAbcV1),
            "worker-v2" => Some(Self::WorkerV2),
            "worker-v2-j05" => Some(Self::WorkerV2J05),
            "worker-v2-web" => Some(Self::WorkerV2Web),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::J05 => "j05",
            Self::ReadinessProbe => "readiness-probe",
            Self::BootstrapAbcV1 => "bootstrap-abc-v1",
            Self::WorkerV2 => "worker-v2",
            Self::WorkerV2J05 => "worker-v2-j05",
            Self::WorkerV2Web => "worker-v2-web",
        }
    }

    pub fn cpu_limit(self) -> &'static str {
        match self {
            Self::J05
            | Self::ReadinessProbe
            | Self::BootstrapAbcV1
            | Self::WorkerV2
            | Self::WorkerV2J05
            | Self::WorkerV2Web => "2",
        }
    }

    pub fn memory_limit(self) -> &'static str {
        match self {
            Self::J05 | Self::WorkerV2J05 | Self::WorkerV2Web => "4096Mi",
            Self::ReadinessProbe => "1024Mi",
            Self::BootstrapAbcV1 | Self::WorkerV2 => "2048Mi",
        }
    }

    pub fn ephemeral_storage_limit(self) -> &'static str {
        match self {
            Self::J05 | Self::WorkerV2J05 => "10240Mi",
            Self::ReadinessProbe => "1024Mi",
            Self::BootstrapAbcV1 => "2048Mi",
            Self::WorkerV2 | Self::WorkerV2Web => "4096Mi",
        }
    }

    pub fn tmp_size_limit(self) -> &'static str {
        "256Mi"
    }

    pub fn home_agent_size_limit(self) -> &'static str {
        "64Mi"
    }

    pub fn active_deadline_seconds(self) -> u32 {
        match self {
            Self::J05 | Self::BootstrapAbcV1 | Self::WorkerV2J05 => 300,
            Self::ReadinessProbe => 120,
            Self::WorkerV2 | Self::WorkerV2Web => 600,
        }
    }

    pub fn is_worker_v2(self) -> bool {
        matches!(self, Self::WorkerV2 | Self::WorkerV2J05 | Self::WorkerV2Web)
    }

    pub fn requires_gvisor_runtime_class(self) -> bool {
        matches!(self, Self::J05)
    }

    /// True for profiles that require a verified kernel-isolation RuntimeClass:
    /// `j05` (gVisor) and `worker-v2*` (`gVisor` or `Kata Containers`).
    pub fn requires_kernel_isolation_runtime_class(self) -> bool {
        matches!(
            self,
            Self::J05 | Self::WorkerV2 | Self::WorkerV2J05 | Self::WorkerV2Web
        )
    }

    pub fn requires_deny_all_egress_network_policy(self) -> bool {
        matches!(self, Self::J05)
    }

    pub fn requires_worker_v2_egress_network_policy(self) -> bool {
        self.is_worker_v2()
    }

    pub fn requires_bootstrap_projected_token(self) -> bool {
        matches!(self, Self::BootstrapAbcV1)
    }

    pub fn requires_worker_projected_token(self) -> bool {
        self.is_worker_v2()
    }

    pub fn requires_worker_mtls_identity(self) -> bool {
        self.is_worker_v2()
    }

    /// Closed egress-mode label value emitted on `worker-v2*` Jobs/Pods.
    pub fn worker_v2_egress_mode(self) -> Option<&'static str> {
        match self {
            Self::WorkerV2 | Self::WorkerV2J05 => Some("c12-only"),
            Self::WorkerV2Web => Some("c12-and-web-permits"),
            Self::J05 | Self::ReadinessProbe | Self::BootstrapAbcV1 => None,
        }
    }
}

/// Deterministic, RFC 1123 valid DNS label (<= 63 chars) derived from
/// `(mission_id, attempt_id, generation)`.
pub fn deterministic_job_name(mission_id: Uuid, attempt_id: Uuid, generation: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-guard:k8s-mission-job:v1\0");
    hasher.update(mission_id.as_bytes());
    hasher.update(attempt_id.as_bytes());
    hasher.update(generation.to_be_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("aig-m-{}", &digest[..24])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedTokenSpec {
    pub volume_name: String,
    pub mount_path: String,
    pub path: String,
    pub audience: String,
    pub expiration_seconds: u32,
}

impl ProjectedTokenSpec {
    pub fn validate(&self) -> Result<(), KubernetesJobError> {
        if !valid_dns_label(&self.volume_name)
            || !self.mount_path.starts_with('/')
            || self.mount_path.len() > 256
            || self.mount_path.contains("..")
            || self.mount_path.contains('\0')
            || self.path.is_empty()
            || self.path.len() > 128
            || self.path.contains('/')
            || self.path.contains("..")
            || self.path.contains('\0')
            || self.audience.is_empty()
            || self.audience.len() > 128
            || self.audience.bytes().any(|b| !b.is_ascii_graphic())
            || !(600..=3600).contains(&self.expiration_seconds)
        {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid projected ServiceAccount token configuration".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn is_forbidden_k8s_api_audience_str(audience: &str) -> bool {
        let trimmed = audience.trim().to_ascii_lowercase();
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(&trimmed);
        let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
        let host = match authority.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => authority,
        };
        let canonical = host.trim_end_matches('.');
        matches!(
            canonical,
            "kubernetes"
                | "kubernetes.default"
                | "kubernetes.default.svc"
                | "kubernetes.default.svc.cluster.local"
                | "kube-apiserver"
                | "api"
        )
    }

    fn is_forbidden_k8s_api_audience(&self) -> bool {
        Self::is_forbidden_k8s_api_audience_str(&self.audience)
    }
}

fn canonical_isolated_mount_path(path: &str) -> Option<&str> {
    if !path.starts_with('/')
        || path.len() > 256
        || path.contains('\0')
        || path.contains("//")
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
        || path.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return None;
    }
    let normalized = path.trim_end_matches('/');
    if normalized.is_empty() {
        return None;
    }
    for reserved in ["/tmp", "/home/agent", "/workspace"] {
        if normalized == reserved
            || normalized
                .strip_prefix(reserved)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return None;
        }
    }
    Some(normalized)
}

fn valid_web_egress_proxy_url(raw: &str) -> bool {
    let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let Some((host, port_str)) = rest.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && port > 0
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn extract_c12_host(c12_base_url: &str) -> Option<&str> {
    let rest = c12_base_url.strip_prefix("https://")?;
    let host = rest.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

fn mount_paths_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

/// Bounded read-only worker mTLS identity Secret mount for `worker-v2*`
/// profiles. Projects ONLY the closed key triple (`tls.crt`, `tls.key`,
/// `ca.crt`) with mode `0400` (`defaultMode: 256`, `optional: false`) so no
/// unrelated Secret keys or LLM/OAuth credentials can ever be exposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerMtlsIdentitySpec {
    pub volume_name: String,
    pub secret_name: String,
    pub mount_path: String,
}

impl WorkerMtlsIdentitySpec {
    pub fn validate(&self) -> Result<(), KubernetesJobError> {
        if !valid_dns_label(&self.volume_name)
            || !valid_dns_subdomain(&self.secret_name)
            || canonical_isolated_mount_path(&self.mount_path).is_none()
            || matches!(
                self.volume_name.as_str(),
                "tmp" | "home-agent" | "workspace"
            )
        {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid worker mTLS identity volume configuration".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobResumeContextV1 {
    pub resumed_from_operation_id: Uuid,
    pub approval_request_id: String,
    pub checkpoint_sha256: String,
    pub checkpoint_generation: u64,
    pub previous_pod_uid: Option<String>,
}

impl JobResumeContextV1 {
    pub fn validate(&self) -> Result<(), KubernetesJobError> {
        let valid_sha = self
            .checkpoint_sha256
            .strip_prefix("sha256:")
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if self.resumed_from_operation_id.is_nil()
            || self.approval_request_id.is_empty()
            || self.approval_request_id.len() > 128
            || !self
                .approval_request_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || !valid_sha
            || self.checkpoint_generation == 0
        {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid resume context in Kubernetes Job spec".into(),
            ));
        }
        if let Some(prev_uid) = &self.previous_pod_uid
            && !valid_uid(prev_uid)
        {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid previous_pod_uid in resume context".into(),
            ));
        }
        Ok(())
    }
}

/// OPUS-027 : champs de lancement `unleash worker mission` connus de Guard seul.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLaunchContextV1 {
    /// Origine HTTPS exacte de C12 (`https://<host>:<port>`), issue de `egress_policy.c12_control_endpoint`.
    pub c12_base_url: String,
    /// `sha256:<64hex>` de la politique attendue (`MissionAssignmentV1.policy_digest`).
    pub policy_digest: String,
}

impl WorkerLaunchContextV1 {
    pub fn from_c12_endpoint(host: &str, port: u16, policy_digest: &str) -> Self {
        Self {
            c12_base_url: format!("https://{host}:{port}"),
            policy_digest: policy_digest.to_owned(),
        }
    }

    fn validate(&self) -> Result<(), KubernetesJobError> {
        let origin_ok = self
            .c12_base_url
            .strip_prefix("https://")
            .is_some_and(|rest| {
                !rest.is_empty()
                    && rest.len() <= 255
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            });
        let digest_ok = self
            .policy_digest
            .strip_prefix("sha256:")
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if origin_ok && digest_ok {
            Ok(())
        } else {
            Err(KubernetesJobError::InvalidSpec(
                "invalid worker launch context".into(),
            ))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobLaunchSpec {
    pub cluster_id: String,
    pub namespace: String,
    pub job_name: String,
    pub mission_id: Uuid,
    pub attempt_id: Uuid,
    pub operation_id: Uuid,
    pub generation: u64,
    pub installation_id: Uuid,
    pub tenant_id: Uuid,
    pub image: String,
    pub service_account_name: String,
    pub profile: MissionResourceProfileV1,
    pub runtime_class_name: Option<String>,
    pub runtime_class_handler: Option<String>,
    pub projected_token: Option<ProjectedTokenSpec>,
    pub worker_mtls_identity: Option<WorkerMtlsIdentitySpec>,
    pub active_deadline_seconds: u32,
    pub resume_context: Option<JobResumeContextV1>,
    /// Optional immutable business data-workspace UUID (`ovpt.workspaces.v1`).
    pub data_workspace_id: Option<Uuid>,
    /// Optional non-PII business data-workspace slug (e.g. `ws-rh`).
    pub data_workspace_slug: Option<String>,
    /// OPUS-027 : obligatoire pour `worker-v2*`, interdit ailleurs.
    pub worker_launch: Option<WorkerLaunchContextV1>,
    /// OPUS-031 (G3): off-pod web-egress mediator proxy URL (`http(s)://host:port`),
    /// required exclusively on `WorkerV2Web` and forbidden on all other profiles.
    pub web_egress_proxy_url: Option<String>,
}

impl JobLaunchSpec {
    pub fn validate(&self) -> Result<(), KubernetesJobError> {
        if self.cluster_id.is_empty()
            || self.cluster_id.len() > 128
            || self.cluster_id.chars().any(char::is_control)
        {
            return Err(KubernetesJobError::InvalidSpec("invalid cluster_id".into()));
        }
        if !valid_dns_label(&self.namespace)
            || matches!(
                self.namespace.as_str(),
                "default" | "kube-system" | "kube-public" | "kube-node-lease"
            )
        {
            return Err(KubernetesJobError::InvalidSpec("invalid namespace".into()));
        }
        if !valid_dns_label(&self.job_name) {
            return Err(KubernetesJobError::InvalidSpec("invalid job_name".into()));
        }
        if !valid_immutable_image(&self.image) {
            return Err(KubernetesJobError::InvalidSpec(
                "image must be pinned with an immutable @sha256 digest".into(),
            ));
        }
        if !valid_dns_label(&self.service_account_name) {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid service_account_name".into(),
            ));
        }
        if self.generation == 0 || !(10..=3600).contains(&self.active_deadline_seconds) {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid generation or active_deadline_seconds".into(),
            ));
        }
        if let Some(rc) = &self.runtime_class_name
            && !valid_dns_label(rc)
        {
            return Err(KubernetesJobError::InvalidSpec(
                "invalid runtime_class_name".into(),
            ));
        }
        if self.profile.requires_kernel_isolation_runtime_class() {
            match (&self.runtime_class_name, &self.runtime_class_handler) {
                (Some(_), Some(handler)) => {
                    if self.profile.is_worker_v2()
                        && !is_qualified_kernel_isolation_handler(handler)
                    {
                        return Err(KubernetesJobError::SandboxNotQualified(
                            "worker-v2 profile requires a qualified gVisor or Kata RuntimeClass handler"
                                .into(),
                        ));
                    }
                }
                _ => {
                    return Err(KubernetesJobError::SandboxNotQualified(
                        "profile requires a configured kernel-isolation RuntimeClass".into(),
                    ));
                }
            }
        }
        let allows_projected_token = self.profile.requires_bootstrap_projected_token()
            || self.profile.requires_worker_projected_token();
        if !allows_projected_token && self.projected_token.is_some() {
            return Err(KubernetesJobError::InvalidSpec(
                "profile does not allow projected ServiceAccount token or bootstrap initContainer"
                    .into(),
            ));
        }
        if self.profile.requires_worker_projected_token() && self.projected_token.is_none() {
            return Err(KubernetesJobError::InvalidSpec(
                "worker-v2 profile requires a short-lived projected ServiceAccount token".into(),
            ));
        }
        let mut normalized_token_mount: Option<&str> = None;
        if let Some(token) = &self.projected_token {
            token.validate()?;
            if self.profile.requires_worker_projected_token() {
                let Some(norm_mount) = canonical_isolated_mount_path(&token.mount_path) else {
                    return Err(KubernetesJobError::InvalidSpec(
                        "worker-v2 projected token must target an AIFM audience and isolated mount path"
                            .into(),
                    ));
                };
                if token.is_forbidden_k8s_api_audience()
                    || matches!(
                        token.volume_name.as_str(),
                        "tmp" | "home-agent" | "workspace"
                    )
                {
                    return Err(KubernetesJobError::InvalidSpec(
                        "worker-v2 projected token must target an AIFM audience and isolated mount path"
                            .into(),
                    ));
                }
                normalized_token_mount = Some(norm_mount);
            }
        }
        if !self.profile.requires_worker_mtls_identity() && self.worker_mtls_identity.is_some() {
            return Err(KubernetesJobError::InvalidSpec(
                "profile does not allow mounting worker mTLS identity Secret".into(),
            ));
        }
        if self.profile.requires_worker_mtls_identity() {
            let Some(mtls) = &self.worker_mtls_identity else {
                return Err(KubernetesJobError::SandboxNotQualified(
                    "worker-v2 profile requires a configured worker mTLS identity Secret".into(),
                ));
            };
            mtls.validate()?;
            let norm_mtls = canonical_isolated_mount_path(&mtls.mount_path).ok_or_else(|| {
                KubernetesJobError::InvalidSpec(
                    "invalid worker mTLS identity volume configuration".into(),
                )
            })?;
            if let Some(token) = &self.projected_token
                && (mtls.volume_name == token.volume_name
                    || normalized_token_mount
                        .is_some_and(|norm_token| mount_paths_overlap(norm_mtls, norm_token)))
            {
                return Err(KubernetesJobError::InvalidSpec(
                    "worker mTLS identity volume/mount collides with projected token".into(),
                ));
            }
        }
        match (&self.worker_launch, self.profile.is_worker_v2()) {
            (Some(_), false) => {
                return Err(KubernetesJobError::InvalidSpec(
                    "profile does not accept a worker launch context".into(),
                ));
            }
            (Some(launch), true) => launch.validate()?,
            (None, true) => {
                return Err(KubernetesJobError::SandboxNotQualified(
                    "worker-v2 profile requires a worker launch context (C12 origin, policy digest)"
                        .into(),
                ));
            }
            (None, false) => {}
        }
        match (
            &self.web_egress_proxy_url,
            self.profile == MissionResourceProfileV1::WorkerV2Web,
        ) {
            (Some(_), false) => {
                return Err(KubernetesJobError::InvalidSpec(
                    "profile does not allow web_egress_proxy_url".into(),
                ));
            }
            (None, true) => {
                return Err(KubernetesJobError::InvalidSpec(
                    "worker-v2-web requires web_egress_proxy_url".into(),
                ));
            }
            (Some(raw), true) => {
                let valid = valid_web_egress_proxy_url(raw);
                if !valid {
                    return Err(KubernetesJobError::InvalidSpec(
                        "invalid web_egress_proxy_url".into(),
                    ));
                }
            }
            (None, false) => {}
        }
        if let Some(resume) = &self.resume_context {
            resume.validate()?;
        }
        crate::aifm::model::validate_optional_data_workspace(
            self.data_workspace_id,
            self.data_workspace_slug.as_deref(),
            false,
        )
        .map_err(|msg| KubernetesJobError::InvalidSpec(msg.to_owned()))?;
        let worker_secrets: Vec<&str> = self
            .worker_mtls_identity
            .as_ref()
            .map(|id| id.secret_name.as_str())
            .into_iter()
            .collect();
        crate::secret_reload::ensure_zero_secret_worker_bindings(
            &self.service_account_name,
            &worker_secrets,
        )
        .map_err(KubernetesJobError::InvalidSpec)?;
        Ok(())
    }

    pub fn render_job_manifest(&self) -> Result<Value, KubernetesJobError> {
        self.validate()?;

        let mut volumes = vec![
            json!({
                "name": "tmp",
                "emptyDir": { "sizeLimit": self.profile.tmp_size_limit() }
            }),
            json!({
                "name": "home-agent",
                "emptyDir": { "sizeLimit": self.profile.home_agent_size_limit() }
            }),
            json!({
                "name": "workspace",
                "emptyDir": { "sizeLimit": self.profile.ephemeral_storage_limit() }
            }),
        ];

        // Business code mounts. For `bootstrap-abc-v1`, the projected ServiceAccount
        // token is isolated strictly in the `bootstrap` initContainer and NEVER
        // mounted in `worker`. For `worker-v2*` profiles, the short-lived AIFM
        // projected token (auto-rotated by kubelet) and closed mTLS identity
        // Secret (`tls.crt`, `tls.key`, `ca.crt` only) are mounted read-only
        // into `worker` so every C12 POST dynamically re-reads `bearer_token_path`.
        let mut worker_mounts = vec![
            json!({ "name": "tmp", "mountPath": "/tmp" }),
            json!({ "name": "home-agent", "mountPath": "/home/agent" }),
            json!({ "name": "workspace", "mountPath": "/workspace" }),
        ];

        // Non-secret mission identifiers exposed to the container (zero secrets, zero OAuth tokens).
        let mut mission_env_items = vec![
            json!({ "name": "AIGUARD_MISSION_ID", "value": self.mission_id.to_string() }),
            json!({ "name": "AIGUARD_ATTEMPT_ID", "value": self.attempt_id.to_string() }),
            json!({ "name": "AIGUARD_OPERATION_ID", "value": self.operation_id.to_string() }),
            json!({
                "name": "AIGUARD_EXECUTION_MODE",
                "value": if self.resume_context.is_some() { "resume" } else { "initial" }
            }),
        ];
        if let Some(dws_id) = self.data_workspace_id {
            mission_env_items.push(json!({
                "name": "AIGUARD_DATA_WORKSPACE_ID",
                "value": dws_id.to_string()
            }));
        }
        if let Some(dws_slug) = &self.data_workspace_slug {
            mission_env_items.push(json!({
                "name": "AIGUARD_DATA_WORKSPACE_SLUG",
                "value": dws_slug
            }));
        }
        if let Some(resume) = &self.resume_context {
            mission_env_items.push(json!({
                "name": "AIGUARD_RESUMED_FROM_OPERATION_ID",
                "value": resume.resumed_from_operation_id.to_string()
            }));
            mission_env_items.push(json!({
                "name": "AIGUARD_APPROVAL_REQUEST_ID",
                "value": resume.approval_request_id
            }));
            mission_env_items.push(json!({
                "name": "AIGUARD_CHECKPOINT_SHA256",
                "value": resume.checkpoint_sha256
            }));
            mission_env_items.push(json!({
                "name": "AIGUARD_CHECKPOINT_GENERATION",
                "value": resume.checkpoint_generation.to_string()
            }));
        }

        let container_security_context = json!({
            "runAsNonRoot": true,
            "runAsUser": 1000,
            "runAsGroup": 1000,
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": { "drop": ["ALL"] },
            "seccompProfile": { "type": "RuntimeDefault" }
        });

        let resources = json!({
            "limits": {
                "cpu": self.profile.cpu_limit(),
                "memory": self.profile.memory_limit(),
                "ephemeral-storage": self.profile.ephemeral_storage_limit()
            },
            "requests": {
                "cpu": "250m",
                "memory": "256Mi",
                "ephemeral-storage": "256Mi"
            }
        });

        let mut bootstrap_init = None;
        if let Some(token) = &self.projected_token {
            volumes.push(json!({
                "name": token.volume_name,
                "projected": {
                    "defaultMode": 256,
                    "sources": [
                        {
                            "serviceAccountToken": {
                                "audience": token.audience,
                                "expirationSeconds": token.expiration_seconds,
                                "path": token.path
                            }
                        }
                    ]
                }
            }));
            if self.profile.requires_bootstrap_projected_token() {
                let bootstrap_mounts = vec![
                    json!({ "name": "tmp", "mountPath": "/tmp" }),
                    json!({ "name": "workspace", "mountPath": "/workspace" }),
                    json!({
                        "name": token.volume_name,
                        "mountPath": token.mount_path,
                        "readOnly": true
                    }),
                ];
                bootstrap_init = Some(json!([
                    {
                        "name": "bootstrap",
                        "image": self.image,
                        "imagePullPolicy": "IfNotPresent",
                        "env": Value::Array(mission_env_items.clone()),
                        "securityContext": container_security_context,
                        "resources": resources,
                        "volumeMounts": bootstrap_mounts
                    }
                ]));
            } else if self.profile.requires_worker_projected_token() {
                worker_mounts.push(json!({
                    "name": token.volume_name,
                    "mountPath": token.mount_path,
                    "readOnly": true
                }));
                let token_dir = token.mount_path.trim_end_matches('/');
                mission_env_items.push(json!({
                    "name": "AIGUARD_BEARER_TOKEN_PATH",
                    "value": format!("{token_dir}/{}", token.path)
                }));
                // CDX-SYS-005: Expose non-secret tenant, audience, and kubelet Downward API
                // Pod UID so `worker-v2*` bootstrap clients can present verifiable identity
                // metadata on C12 calls without carrying any static control secret.
                mission_env_items.push(json!({
                    "name": "AIGUARD_TENANT_ID",
                    "value": self.tenant_id.to_string()
                }));
                mission_env_items.push(json!({
                    "name": "AIGUARD_TOKEN_AUDIENCE",
                    "value": token.audience
                }));
                mission_env_items.push(json!({
                    "name": "AIGUARD_POD_UID",
                    "valueFrom": {
                        "fieldRef": {
                            "fieldPath": "metadata.uid"
                        }
                    }
                }));
            }
        }

        if let Some(mtls) = &self.worker_mtls_identity
            && self.profile.requires_worker_mtls_identity()
        {
            volumes.push(json!({
                "name": mtls.volume_name,
                "secret": {
                    "secretName": mtls.secret_name,
                    "defaultMode": 256,
                    "optional": false,
                    "items": [
                        { "key": "tls.crt", "path": "tls.crt" },
                        { "key": "tls.key", "path": "tls.key" },
                        { "key": "ca.crt", "path": "ca.crt" }
                    ]
                }
            }));
            worker_mounts.push(json!({
                "name": mtls.volume_name,
                "mountPath": mtls.mount_path,
                "readOnly": true
            }));
            let mtls_dir = mtls.mount_path.trim_end_matches('/');
            mission_env_items.push(json!({
                "name": "AIGUARD_WORKER_MTLS_CERT_PATH",
                "value": format!("{mtls_dir}/tls.crt")
            }));
            mission_env_items.push(json!({
                "name": "AIGUARD_WORKER_MTLS_KEY_PATH",
                "value": format!("{mtls_dir}/tls.key")
            }));
            mission_env_items.push(json!({
                "name": "AIGUARD_WORKER_MTLS_CA_PATH",
                "value": format!("{mtls_dir}/ca.crt")
            }));
        }

        if let Some(egress_mode) = self.profile.worker_v2_egress_mode() {
            mission_env_items.push(json!({
                "name": "AIGUARD_WORKER_EGRESS_MODE",
                "value": egress_mode
            }));
        }

        if self.profile.is_worker_v2() {
            // OPUS-027 : champs de lancement de `unleash worker mission` que Guard est seul à connaître.
            mission_env_items.push(json!({
                "name": "AIGUARD_INSTALLATION_ID",
                "value": self.installation_id.to_string()
            }));
            if let Some((_, hex)) = self.image.split_once("@sha256:") {
                mission_env_items.push(json!({
                    "name": "AIGUARD_IMAGE_DIGEST",
                    "value": format!("sha256:{hex}")
                }));
            }
            mission_env_items.push(json!({
                "name": "AIGUARD_ACTIVE_DEADLINE_SECONDS",
                "value": self.active_deadline_seconds.to_string()
            }));
            if let Some(launch) = &self.worker_launch {
                mission_env_items.push(json!({
                    "name": "AIGUARD_C12_BASE_URL",
                    "value": launch.c12_base_url
                }));
                mission_env_items.push(json!({
                    "name": "AIGUARD_POLICY_DIGEST",
                    "value": launch.policy_digest
                }));
            }
        }

        // OPUS-031 (G3 / D3 / D7): inject HTTPS_PROXY / HTTP_PROXY / NO_PROXY and dedicated
        // projected token (audience `ai-guard-web-egress`) strictly on `worker-v2-web`.
        if self.profile == MissionResourceProfileV1::WorkerV2Web
            && let Some(proxy_url) = &self.web_egress_proxy_url
        {
            volumes.push(json!({
                "name": "web-egress-token",
                "projected": {
                    "defaultMode": 256,
                    "sources": [{
                        "serviceAccountToken": {
                            "audience": "ai-guard-web-egress",
                            "expirationSeconds": 600,
                            "path": "token"
                        }
                    }]
                }
            }));
            worker_mounts.push(json!({
                "name": "web-egress-token",
                "mountPath": "/run/aifm/web-egress",
                "readOnly": true
            }));
            let c12_host = self
                .worker_launch
                .as_ref()
                .and_then(|l| extract_c12_host(&l.c12_base_url));
            let no_proxy = match c12_host {
                Some(h) => format!("{h},localhost,127.0.0.1,::1"),
                None => "localhost,127.0.0.1,::1".to_owned(),
            };
            mission_env_items.push(json!({ "name": "HTTPS_PROXY", "value": proxy_url }));
            mission_env_items.push(json!({ "name": "HTTP_PROXY", "value": proxy_url }));
            mission_env_items.push(json!({ "name": "NO_PROXY", "value": no_proxy }));
            mission_env_items.push(json!({
                "name": "AIGUARD_WEB_EGRESS_TOKEN_PATH",
                "value": "/run/aifm/web-egress/token"
            }));
        }

        let mission_env = Value::Array(mission_env_items);

        let mut pod_spec = json!({
            "restartPolicy": "Never",
            "serviceAccountName": self.service_account_name,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "shareProcessNamespace": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "fsGroup": 1000,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "volumes": volumes,
            "containers": [
                {
                    "name": "worker",
                    "image": self.image,
                    "imagePullPolicy": "IfNotPresent",
                    "env": mission_env,
                    "securityContext": container_security_context,
                    "resources": resources,
                    "volumeMounts": worker_mounts
                }
            ]
        });

        // OPUS-027 + M183 : le CMD `auto-entrypoint` de l'image Unleash refuse toute mission (exit 2).
        // Sous gVisor (`runsc`), tout `emptyDir` Kubernetes (y compris `medium: Memory`) passe par
        // le gofer `9p` (`v9fs`, refusé par `unleash-platform::fs_qualify` pour SQLite WAL) et sa
        // racine appartient à `0:1000` (`chmod 0700` → `EPERM`). `/dev/shm` est le `tmpfs` natif
        // in-sentry (`TMPFS_MAGIC`, comptabilisé dans `resources.limits.memory`), où UID `1000:1000`
        // crée et détient `--state-dir /dev/shm/unleash-mission`.
        if self.profile.is_worker_v2()
            && let Some(worker) = pod_spec
                .get_mut("containers")
                .and_then(|containers| containers.get_mut(0))
                .and_then(Value::as_object_mut)
        {
            worker.insert(
                "args".into(),
                json!([
                    "worker",
                    "mission",
                    "--state-dir",
                    "/dev/shm/unleash-mission"
                ]),
            );
        }

        if let Some(init_containers) = bootstrap_init
            && let Some(obj) = pod_spec.as_object_mut()
        {
            obj.insert("initContainers".into(), init_containers);
        }

        if let Some(rc) = &self.runtime_class_name
            && let Some(obj) = pod_spec.as_object_mut()
        {
            obj.insert("runtimeClassName".into(), Value::String(rc.clone()));
        }

        let mut job_labels = serde_json::Map::from_iter([
            ("app.kubernetes.io/managed-by".into(), json!("ai-guard")),
            (
                "ai-guard.ovpt.io/installation-id".into(),
                json!(self.installation_id.to_string()),
            ),
            (
                "ai-guard.ovpt.io/mission-id".into(),
                json!(self.mission_id.to_string()),
            ),
            (
                "ai-guard.ovpt.io/operation-id".into(),
                json!(self.operation_id.to_string()),
            ),
            (
                "ai-guard.ovpt.io/profile".into(),
                json!(self.profile.canonical_name()),
            ),
            (
                "ai-guard.ovpt.io/execution-mode".into(),
                json!(if self.resume_context.is_some() {
                    "resume"
                } else {
                    "initial"
                }),
            ),
        ]);
        let mut pod_labels = serde_json::Map::from_iter([
            ("app.kubernetes.io/managed-by".into(), json!("ai-guard")),
            ("job-name".into(), json!(self.job_name)),
            (
                "ai-guard.ovpt.io/mission-id".into(),
                json!(self.mission_id.to_string()),
            ),
            (
                "ai-guard.ovpt.io/profile".into(),
                json!(self.profile.canonical_name()),
            ),
            (
                "ai-guard.ovpt.io/execution-mode".into(),
                json!(if self.resume_context.is_some() {
                    "resume"
                } else {
                    "initial"
                }),
            ),
        ]);
        let mut annotations = serde_json::Map::new();
        if let Some(dws_id) = self.data_workspace_id {
            job_labels.insert(
                "ovpt.io/data-workspace-id".into(),
                json!(dws_id.to_string()),
            );
            pod_labels.insert(
                "ovpt.io/data-workspace-id".into(),
                json!(dws_id.to_string()),
            );
        }
        if let Some(egress_mode) = self.profile.worker_v2_egress_mode() {
            job_labels.insert("ai-guard.ovpt.io/egress-mode".into(), json!(egress_mode));
            pod_labels.insert("ai-guard.ovpt.io/egress-mode".into(), json!(egress_mode));
        }
        if let Some(resume) = &self.resume_context {
            job_labels.insert(
                "ai-guard.ovpt.io/resumed-from-operation-id".into(),
                json!(resume.resumed_from_operation_id.to_string()),
            );
            pod_labels.insert(
                "ai-guard.ovpt.io/resumed-from-operation-id".into(),
                json!(resume.resumed_from_operation_id.to_string()),
            );
            annotations.insert(
                "ai-guard.ovpt.io/checkpoint-sha256".into(),
                json!(resume.checkpoint_sha256),
            );
            annotations.insert(
                "ai-guard.ovpt.io/checkpoint-generation".into(),
                json!(resume.checkpoint_generation.to_string()),
            );
            annotations.insert(
                "ai-guard.ovpt.io/approval-request-id".into(),
                json!(resume.approval_request_id),
            );
        }

        let mut job_meta = serde_json::Map::from_iter([
            ("name".into(), json!(self.job_name)),
            ("namespace".into(), json!(self.namespace)),
            ("labels".into(), Value::Object(job_labels)),
        ]);
        let mut pod_meta =
            serde_json::Map::from_iter([("labels".into(), Value::Object(pod_labels))]);
        if !annotations.is_empty() {
            job_meta.insert("annotations".into(), Value::Object(annotations.clone()));
            pod_meta.insert("annotations".into(), Value::Object(annotations));
        }

        Ok(json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": Value::Object(job_meta),
            "spec": {
                "parallelism": 1,
                "completions": 1,
                "backoffLimit": 0,
                "activeDeadlineSeconds": self.active_deadline_seconds,
                "template": {
                    "metadata": Value::Object(pod_meta),
                    "spec": pod_spec
                }
            }
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedJob {
    pub cluster_id: String,
    pub namespace: String,
    pub job_name: String,
    pub job_uid: String,
    pub resource_version: String,
    pub active: u32,
    pub succeeded: u32,
    pub failed: u32,
    pub terminal_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedJobPod {
    pub pod_name: String,
    pub pod_uid: String,
    pub service_account: String,
    pub image: String,
    pub phase: String,
    pub oom_killed: bool,
    pub evicted: bool,
    pub exit_code: Option<i32>,
    pub started_at: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteJobOutcome {
    Deleted,
    AlreadyAbsent,
    PreconditionConflict,
}

/// The operation whose progress requires the Kubernetes observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissionRequestPurpose {
    Observation,
    Mutation,
}

pub trait MissionRuntimeBackend: Send + Sync {
    fn cluster_id(&self) -> &str;
    fn namespace(&self) -> &str;

    fn check_sandbox_qualified<'a>(
        &'a self,
        profile: MissionResourceProfileV1,
        runtime_class_name: Option<&'a str>,
        expected_handler: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>>;

    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob>;

    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>>;

    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>>;

    // Backends with distinct read and mutation queues override these lookups.
    fn get_job_for<'a>(
        &'a self,
        _purpose: MissionRequestPurpose,
        job_name: &'a str,
    ) -> BackendFuture<'a, Option<ObservedJob>> {
        self.get_job(job_name)
    }

    fn observe_job_pods_for<'a>(
        &'a self,
        _purpose: MissionRequestPurpose,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        self.observe_job_pods(job_name, expected_job_uid)
    }

    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome>;
}

pub struct KubernetesJobBackend {
    cluster_id: String,
    binding: KubernetesAuthorityV1,
    transport: Arc<Transport>,
}

impl fmt::Debug for KubernetesJobBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubernetesJobBackend")
            .field("cluster_id", &self.cluster_id)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl KubernetesJobBackend {
    pub fn connect(
        cluster_id: String,
        binding: KubernetesAuthorityV1,
        credentials: KubernetesCredentials,
    ) -> KubernetesResult<Self> {
        if cluster_id.is_empty()
            || cluster_id.len() > 128
            || cluster_id.chars().any(char::is_control)
        {
            return Err(KubernetesError::InvalidAuthority);
        }
        binding.validate()?;
        let transport = Arc::new(Transport::new(&binding, credentials)?);
        Ok(Self {
            cluster_id,
            binding,
            transport,
        })
    }

    pub fn binding(&self) -> &KubernetesAuthorityV1 {
        &self.binding
    }

    pub(crate) fn transport(&self) -> Arc<Transport> {
        Arc::clone(&self.transport)
    }
}

impl MissionRuntimeBackend for KubernetesJobBackend {
    fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    fn namespace(&self) -> &str {
        self.binding.namespace()
    }

    fn check_sandbox_qualified<'a>(
        &'a self,
        profile: MissionResourceProfileV1,
        runtime_class_name: Option<&'a str>,
        expected_handler: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async move {
            let observed_rc = if profile.requires_kernel_isolation_runtime_class() {
                let rc_name = runtime_class_name.ok_or_else(|| {
                    KubernetesJobError::SandboxNotQualified(
                        "kernel-isolation RuntimeClass is required for this profile".into(),
                    )
                })?;
                let handler = expected_handler.ok_or_else(|| {
                    KubernetesJobError::SandboxNotQualified(
                        "expected RuntimeClass handler is required for this profile".into(),
                    )
                })?;
                if profile.is_worker_v2() && !is_qualified_kernel_isolation_handler(handler) {
                    return Err(KubernetesJobError::SandboxNotQualified(
                        "worker-v2 profile requires a qualified gVisor or Kata RuntimeClass handler"
                            .into(),
                    ));
                }
                Some(verify_runtime_class(&self.transport, rc_name, handler).await?)
            } else if let (Some(rc_name), Some(handler)) = (runtime_class_name, expected_handler) {
                Some(verify_runtime_class(&self.transport, rc_name, handler).await?)
            } else {
                None
            };
            if profile.requires_deny_all_egress_network_policy() {
                verify_deny_all_egress_network_policy(&self.transport, self.binding.namespace())
                    .await?;
            }
            if profile.requires_worker_v2_egress_network_policy()
                && let Some(egress_mode) = profile.worker_v2_egress_mode()
            {
                verify_worker_v2_egress_network_policy(
                    &self.transport,
                    self.binding.namespace(),
                    profile.canonical_name(),
                    egress_mode,
                )
                .await?;
            }
            Ok(observed_rc)
        })
    }

    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        Box::pin(async move {
            spec.validate()?;
            if spec.namespace != self.binding.namespace() {
                return Err(KubernetesJobError::InvalidSpec(
                    "Job namespace differs from Kubernetes authority binding".into(),
                ));
            }
            let manifest = spec.render_job_manifest()?;
            let path = format!(
                "/apis/batch/v1/namespaces/{}/jobs?fieldValidation=Strict",
                self.binding.namespace()
            );
            let (status, value) = self.transport.post_json(&path, &manifest).await?;
            if status == 409 {
                return Err(KubernetesJobError::AlreadyExists);
            }
            parse_observed_job(
                &self.cluster_id,
                self.binding.namespace(),
                &spec.job_name,
                &value,
            )
        })
    }

    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        self.get_job_for(MissionRequestPurpose::Observation, job_name)
    }

    fn get_job_for<'a>(
        &'a self,
        purpose: MissionRequestPurpose,
        job_name: &'a str,
    ) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async move {
            if !valid_dns_label(job_name) {
                return Err(KubernetesJobError::InvalidSpec("invalid job_name".into()));
            }
            let path = format!(
                "/apis/batch/v1/namespaces/{}/jobs/{job_name}",
                self.binding.namespace()
            );
            let (status, value) = self.transport.get_json(&path, purpose).await?;
            if status == 404 {
                return Ok(None);
            }
            let observed =
                parse_observed_job(&self.cluster_id, self.binding.namespace(), job_name, &value)?;
            Ok(Some(observed))
        })
    }

    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        self.observe_job_pods_for(
            MissionRequestPurpose::Observation,
            job_name,
            expected_job_uid,
        )
    }

    fn observe_job_pods_for<'a>(
        &'a self,
        purpose: MissionRequestPurpose,
        job_name: &'a str,
        expected_job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async move {
            if !valid_dns_label(job_name) || !valid_uid(expected_job_uid) {
                return Err(KubernetesJobError::InvalidSpec(
                    "invalid job_name or expected_job_uid".into(),
                ));
            }
            let path = format!(
                "/api/v1/namespaces/{}/pods?labelSelector=job-name%3D{job_name}",
                self.binding.namespace()
            );
            let (status, value) = self.transport.get_json(&path, purpose).await?;
            if status == 404 {
                return Ok(Vec::new());
            }
            parse_owned_job_pods(self.binding.namespace(), job_name, expected_job_uid, &value)
        })
    }

    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async move {
            if !valid_dns_label(job_name) || !valid_uid(job_uid) {
                return Err(KubernetesJobError::InvalidSpec(
                    "invalid job_name or job_uid".into(),
                ));
            }
            let path = format!(
                "/apis/batch/v1/namespaces/{}/jobs/{job_name}",
                self.binding.namespace()
            );
            let body = json!({
                "apiVersion": "meta.k8s.io/v1",
                "kind": "DeleteOptions",
                "preconditions": { "uid": job_uid },
                "propagationPolicy": "Background"
            });
            let status = self.transport.delete_json_with_body(&path, &body).await?;
            match status {
                200 | 202 => Ok(DeleteJobOutcome::Deleted),
                404 => Ok(DeleteJobOutcome::AlreadyAbsent),
                409 | 412 => Ok(DeleteJobOutcome::PreconditionConflict),
                other => Err(KubernetesJobError::Transport(KubernetesError::ApiRejected(
                    other,
                ))),
            }
        })
    }
}

fn parse_observed_job(
    cluster_id: &str,
    expected_namespace: &str,
    expected_job_name: &str,
    value: &Value,
) -> Result<ObservedJob, KubernetesJobError> {
    if value.get("apiVersion").and_then(Value::as_str) != Some("batch/v1")
        || value.get("kind").and_then(Value::as_str) != Some("Job")
        || value.pointer("/metadata/namespace").and_then(Value::as_str) != Some(expected_namespace)
        || value.pointer("/metadata/name").and_then(Value::as_str) != Some(expected_job_name)
    {
        return Err(KubernetesJobError::Transport(
            KubernetesError::InvalidResponse,
        ));
    }
    let job_uid = value
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .filter(|uid| valid_uid(uid))
        .ok_or(KubernetesJobError::Transport(
            KubernetesError::InvalidResponse,
        ))?;
    let resource_version = value
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .filter(|rv| !rv.is_empty() && rv.len() <= 128 && rv.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(KubernetesJobError::Transport(
            KubernetesError::InvalidResponse,
        ))?;

    let active = value
        .pointer("/status/active")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let succeeded = value
        .pointer("/status/succeeded")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let failed = value
        .pointer("/status/failed")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let mut terminal_reason = None;
    if let Some(conditions) = value
        .pointer("/status/conditions")
        .and_then(Value::as_array)
    {
        for condition in conditions {
            let status_true = condition.get("status").and_then(Value::as_str) == Some("True");
            if !status_true {
                continue;
            }
            match condition.get("type").and_then(Value::as_str) {
                Some("Complete") => {
                    terminal_reason = Some("complete".to_owned());
                    break;
                }
                Some("Failed") => {
                    let reason = condition
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("Failed");
                    terminal_reason = Some(match reason {
                        "DeadlineExceeded" => "deadline_exceeded".to_owned(),
                        "BackoffLimitExceeded" => "backoff_limit_exceeded".to_owned(),
                        other => format!("job_failed:{other}"),
                    });
                    break;
                }
                _ => {}
            }
        }
    }
    if terminal_reason.is_none() {
        if succeeded > 0 {
            terminal_reason = Some("complete".to_owned());
        } else if failed > 0 && active == 0 {
            terminal_reason = Some("job_failed".to_owned());
        }
    }

    Ok(ObservedJob {
        cluster_id: cluster_id.to_owned(),
        namespace: expected_namespace.to_owned(),
        job_name: expected_job_name.to_owned(),
        job_uid: job_uid.to_owned(),
        resource_version: resource_version.to_owned(),
        active,
        succeeded,
        failed,
        terminal_reason,
    })
}

fn parse_owned_job_pods(
    expected_namespace: &str,
    expected_job_name: &str,
    expected_job_uid: &str,
    value: &Value,
) -> Result<Vec<ObservedJobPod>, KubernetesJobError> {
    if value.get("apiVersion").and_then(Value::as_str) != Some("v1")
        || value.get("kind").and_then(Value::as_str) != Some("PodList")
    {
        return Err(KubernetesJobError::Transport(
            KubernetesError::InvalidResponse,
        ));
    }
    let items =
        value
            .get("items")
            .and_then(Value::as_array)
            .ok_or(KubernetesJobError::Transport(
                KubernetesError::InvalidResponse,
            ))?;
    let mut pods = Vec::new();
    for item in items {
        if item.pointer("/metadata/namespace").and_then(Value::as_str) != Some(expected_namespace) {
            continue;
        }
        let Some(owner_refs) = item
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
        else {
            continue;
        };
        // Strictly require an explicit controller ownerReference matching the exact Job UID.
        let owned_by_job = owner_refs.iter().any(|owner| {
            owner.get("apiVersion").and_then(Value::as_str) == Some("batch/v1")
                && owner.get("kind").and_then(Value::as_str) == Some("Job")
                && owner.get("name").and_then(Value::as_str) == Some(expected_job_name)
                && owner.get("uid").and_then(Value::as_str) == Some(expected_job_uid)
                && owner.get("controller").and_then(Value::as_bool) == Some(true)
        });
        if !owned_by_job {
            continue;
        }
        let Some(pod_name) = item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty() && name.len() <= 253)
        else {
            continue;
        };
        let Some(pod_uid) = item
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .filter(|uid| valid_uid(uid))
        else {
            continue;
        };
        let service_account = item
            .pointer("/spec/serviceAccountName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let image = item
            .pointer("/spec/containers/0/image")
            .and_then(Value::as_str)
            .or_else(|| {
                item.pointer("/spec/initContainers/0/image")
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .to_owned();
        let phase = item
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_owned();
        let evicted = phase == "Failed"
            && item.pointer("/status/reason").and_then(Value::as_str) == Some("Evicted");
        let started_at = item
            .pointer("/status/startTime")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let mut oom_killed = false;
        let mut exit_code = None;
        for list_ptr in ["/status/containerStatuses", "/status/initContainerStatuses"] {
            if let Some(statuses) = item.pointer(list_ptr).and_then(Value::as_array) {
                for status in statuses {
                    for state_key in ["state", "lastState"] {
                        if let Some(terminated) =
                            status.get(state_key).and_then(|s| s.get("terminated"))
                        {
                            if terminated.get("reason").and_then(Value::as_str) == Some("OOMKilled")
                            {
                                oom_killed = true;
                            }
                            if let Some(code) = terminated
                                .get("exitCode")
                                .and_then(Value::as_i64)
                                .and_then(|c| i32::try_from(c).ok())
                                && (exit_code.is_none() || code != 0)
                            {
                                exit_code = Some(code);
                            }
                        }
                    }
                }
            }
        }

        pods.push(ObservedJobPod {
            pod_name: pod_name.to_owned(),
            pod_uid: pod_uid.to_owned(),
            service_account,
            image,
            phase,
            oom_killed,
            evicted,
            exit_code,
            started_at,
        });
    }
    Ok(pods)
}

#[cfg(all(test, unix))]
mod permit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_job_name_is_rfc1123_and_stable() {
        let m = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let a = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let n1 = deterministic_job_name(m, a, 1);
        let n2 = deterministic_job_name(m, a, 1);
        let n3 = deterministic_job_name(m, a, 2);
        assert_eq!(n1, n2);
        assert_ne!(n1, n3);
        assert!(n1.starts_with("aig-m-"));
        assert!(valid_dns_label(&n1));
    }

    #[test]
    fn profile_names_accept_only_canonical_identifiers() {
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("j05"),
            Some(MissionResourceProfileV1::J05)
        );
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("readiness-probe"),
            Some(MissionResourceProfileV1::ReadinessProbe)
        );
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("bootstrap-abc-v1"),
            Some(MissionResourceProfileV1::BootstrapAbcV1)
        );
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("worker-v2"),
            Some(MissionResourceProfileV1::WorkerV2)
        );
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("worker-v2-j05"),
            Some(MissionResourceProfileV1::WorkerV2J05)
        );
        assert_eq!(
            MissionResourceProfileV1::from_profile_name("worker-v2-web"),
            Some(MissionResourceProfileV1::WorkerV2Web)
        );
        for alias in [
            "j05-v1",
            "j05-gvisor-v1",
            "readiness",
            "readiness-v1",
            "bootstrap-v1",
            "worker",
            "worker-v1",
            "worker_v2",
            "worker-v2-browser",
            "worker-v2-cloud",
        ] {
            assert_eq!(MissionResourceProfileV1::from_profile_name(alias), None);
        }
    }

    #[test]
    fn j05_manifest_omits_bootstrap_and_projected_token_while_passing_mission_env() {
        let mission_id = Uuid::new_v4();
        let attempt_id = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let base_spec = JobLaunchSpec {
            cluster_id: "cluster-recette".into(),
            namespace: "aifm-recette".into(),
            job_name: "aig-m-0123456789abcdef01234567".into(),
            mission_id,
            attempt_id,
            operation_id,
            generation: 1,
            installation_id: Uuid::new_v4(),
            tenant_id: Uuid::new_v4(),
            image: "registry.internal/aifm/worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            service_account_name: "unleash-worker".into(),
            profile: MissionResourceProfileV1::J05,
            runtime_class_name: Some("gvisor".into()),
            runtime_class_handler: Some("runsc".into()),
            projected_token: None,
            worker_mtls_identity: None,
            active_deadline_seconds: 300,
            resume_context: None,
            data_workspace_id: None,
            data_workspace_slug: None,
            worker_launch: None,
            web_egress_proxy_url: None,
        };
        let manifest = base_spec.render_job_manifest().unwrap();
        let pod_spec = &manifest["spec"]["template"]["spec"];
        assert_eq!(pod_spec["automountServiceAccountToken"], false);
        assert_eq!(pod_spec["runtimeClassName"], "gvisor");
        assert!(pod_spec.get("initContainers").is_none());
        assert!(
            !pod_spec["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.get("projected").is_some())
        );
        let worker_env = pod_spec["containers"][0]["env"].as_array().unwrap();
        assert!(worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_MISSION_ID" && e["value"] == mission_id.to_string()
        }));
        assert!(worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_ATTEMPT_ID" && e["value"] == attempt_id.to_string()
        }));
        assert!(worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_OPERATION_ID" && e["value"] == operation_id.to_string()
        }));

        // J05 must reject projected_token if a caller tries to attach one.
        let mut forbidden_token_spec = base_spec.clone();
        forbidden_token_spec.projected_token = Some(ProjectedTokenSpec {
            volume_name: "identite-aifm".into(),
            mount_path: "/run/aifm/identity".into(),
            path: "token".into(),
            audience: "aifm-c12".into(),
            expiration_seconds: 600,
        });
        assert!(matches!(
            forbidden_token_spec.render_job_manifest(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));

        // bootstrap-abc-v1 isolates the projected token strictly to the bootstrap initContainer.
        let mut bootstrap_spec = forbidden_token_spec;
        bootstrap_spec.profile = MissionResourceProfileV1::BootstrapAbcV1;
        let bs_manifest = bootstrap_spec.render_job_manifest().unwrap();
        let bs_pod = &bs_manifest["spec"]["template"]["spec"];
        assert!(
            bs_pod["initContainers"][0]["volumeMounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["name"] == "identite-aifm" && m["readOnly"] == true)
        );
        assert!(
            !bs_pod["containers"][0]["volumeMounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["name"] == "identite-aifm")
        );
    }

    #[test]
    fn parse_owned_job_pods_ignores_label_only_decoy_and_classifies_oom() {
        let job_uid = "00000007-abcd-4abc-8123-000000000001";
        let owned_uid = "00000005-abcd-4abc-8123-000000000001";
        let list = json!({
            "apiVersion": "v1",
            "kind": "PodList",
            "items": [
                {
                    "metadata": {
                        "name": "decoy-pod",
                        "namespace": "aifm-recette",
                        "uid": "00000009-abcd-4abc-8123-000000000001",
                        "labels": { "job-name": "aig-m-test" },
                        "ownerReferences": [{
                            "apiVersion": "batch/v1",
                            "kind": "Job",
                            "name": "aig-m-test",
                            "uid": "00000099-abcd-4abc-8123-000000000001",
                            "controller": true
                        }]
                    },
                    "spec": { "serviceAccountName": "unleash-worker", "containers": [{ "image": "img" }] },
                    "status": { "phase": "Running" }
                },
                {
                    "metadata": {
                        "name": "owned-pod",
                        "namespace": "aifm-recette",
                        "uid": owned_uid,
                        "labels": { "job-name": "aig-m-test" },
                        "ownerReferences": [{
                            "apiVersion": "batch/v1",
                            "kind": "Job",
                            "name": "aig-m-test",
                            "uid": job_uid,
                            "controller": true
                        }]
                    },
                    "spec": { "serviceAccountName": "unleash-worker", "containers": [{ "image": "img" }] },
                    "status": {
                        "phase": "Failed",
                        "containerStatuses": [{
                            "name": "worker",
                            "state": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
                        }]
                    }
                }
            ]
        });
        let pods = parse_owned_job_pods("aifm-recette", "aig-m-test", job_uid, &list).unwrap();
        assert_eq!(pods.len(), 1);
        assert_eq!(pods[0].pod_uid, owned_uid);
        assert!(pods[0].oom_killed);
        assert_eq!(pods[0].exit_code, Some(137));
    }

    #[test]
    fn resume_context_manifest_emits_resume_env_labels_annotations_and_rejects_invalid() {
        let tenant_id = Uuid::new_v4();
        let mission_id = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let attempt_id = Uuid::new_v4();
        let resumed_from = Uuid::new_v4();
        let ckpt = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut spec = JobLaunchSpec {
            cluster_id: "cluster-recette".into(),
            namespace: "aifm-recette".into(),
            job_name: deterministic_job_name(mission_id, attempt_id, 2),
            mission_id,
            attempt_id,
            operation_id,
            generation: 2,
            installation_id: Uuid::new_v4(),
            tenant_id,
            data_workspace_id: None,
            data_workspace_slug: None,
            image: "registry.internal/aifm/unleash-worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            service_account_name: "unleash-worker".into(),
            profile: MissionResourceProfileV1::BootstrapAbcV1,
            runtime_class_name: Some("gvisor".into()),
            runtime_class_handler: Some("runsc".into()),
            active_deadline_seconds: 300,
            projected_token: Some(ProjectedTokenSpec {
                volume_name: "identite-aifm".into(),
                mount_path: "/run/aifm/identity".into(),
                path: "token".into(),
                audience: "aifm-c12".into(),
                expiration_seconds: 600,
            }),
            worker_mtls_identity: None,
            resume_context: Some(JobResumeContextV1 {
                resumed_from_operation_id: resumed_from,
                previous_pod_uid: Some("00000001-abcd-4abc-8123-000000000001".into()),
                approval_request_id: "appr_v1_unit_resume_0001".into(),
                checkpoint_sha256: ckpt.into(),
                checkpoint_generation: 1,
            }),
            worker_launch: None,
            web_egress_proxy_url: None,
        };

        let manifest = spec.render_job_manifest().expect("valid resume manifest");
        assert_eq!(
            manifest["metadata"]["labels"]["ai-guard.ovpt.io/execution-mode"],
            "resume"
        );
        assert_eq!(
            manifest["metadata"]["labels"]["ai-guard.ovpt.io/resumed-from-operation-id"],
            resumed_from.to_string()
        );
        assert_eq!(
            manifest["metadata"]["annotations"]["ai-guard.ovpt.io/checkpoint-sha256"],
            ckpt
        );
        assert_eq!(
            manifest["metadata"]["annotations"]["ai-guard.ovpt.io/checkpoint-generation"],
            "1"
        );
        assert_eq!(
            manifest["metadata"]["annotations"]["ai-guard.ovpt.io/approval-request-id"],
            "appr_v1_unit_resume_0001"
        );
        let worker_env = manifest["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(
            worker_env
                .iter()
                .any(|e| { e["name"] == "AIGUARD_EXECUTION_MODE" && e["value"] == "resume" })
        );
        assert!(worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_RESUMED_FROM_OPERATION_ID"
                && e["value"] == resumed_from.to_string()
        }));
        assert!(worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_APPROVAL_REQUEST_ID" && e["value"] == "appr_v1_unit_resume_0001"
        }));
        assert!(
            worker_env
                .iter()
                .any(|e| { e["name"] == "AIGUARD_CHECKPOINT_SHA256" && e["value"] == ckpt })
        );
        assert!(
            worker_env
                .iter()
                .any(|e| { e["name"] == "AIGUARD_CHECKPOINT_GENERATION" && e["value"] == "1" })
        );

        // Invalid checkpoint digest must fail closed.
        spec.resume_context.as_mut().unwrap().checkpoint_sha256 = "not-a-sha256".into();
        assert!(matches!(
            spec.render_job_manifest(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));

        // Zero checkpoint generation must fail closed.
        spec.resume_context.as_mut().unwrap().checkpoint_sha256 = ckpt.into();
        spec.resume_context.as_mut().unwrap().checkpoint_generation = 0;
        assert!(matches!(
            spec.render_job_manifest(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));
    }

    #[test]
    fn worker_v2_profiles_mount_projected_token_and_mtls_in_main_worker_and_enforce_kernel_isolation()
     {
        for (profile, rc_name, rc_handler, expected_egress_mode, expected_mem) in [
            (
                MissionResourceProfileV1::WorkerV2,
                "gvisor",
                "runsc",
                "c12-only",
                "2048Mi",
            ),
            (
                MissionResourceProfileV1::WorkerV2J05,
                "kata-containers",
                "kata-qemu",
                "c12-only",
                "4096Mi",
            ),
            (
                MissionResourceProfileV1::WorkerV2Web,
                "gvisor",
                "gvisor",
                "c12-and-web-permits",
                "4096Mi",
            ),
        ] {
            let spec = JobLaunchSpec {
                cluster_id: "cluster-recette".into(),
                namespace: "aifm-recette".into(),
                job_name: "aig-m-abcdef0123456789abcdef01".into(),
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                operation_id: Uuid::new_v4(),
                generation: 1,
                installation_id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                data_workspace_id: None,
                data_workspace_slug: None,
                image: "registry.internal/aifm/unleash-worker@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
                service_account_name: "unleash-worker".into(),
                profile,
                runtime_class_name: Some(rc_name.into()),
                runtime_class_handler: Some(rc_handler.into()),
                projected_token: Some(ProjectedTokenSpec {
                    volume_name: "identite-aifm".into(),
                    mount_path: "/run/aifm/identity".into(),
                    path: "token".into(),
                    audience: "aifm-c12".into(),
                    expiration_seconds: 600,
                }),
                worker_mtls_identity: Some(WorkerMtlsIdentitySpec {
                    volume_name: "identite-mtls-worker".into(),
                    secret_name: "unleash-worker-mtls".into(),
                    mount_path: "/run/aifm/mtls".into(),
                }),
                active_deadline_seconds: profile.active_deadline_seconds(),
                resume_context: None,
                worker_launch: Some(WorkerLaunchContextV1::from_c12_endpoint(
                    "c12-orchestrator.ovpt-aifm.svc.cluster.local",
                    8446,
                    &format!("sha256:{}", "a".repeat(64)),
                )),
                web_egress_proxy_url: (profile == MissionResourceProfileV1::WorkerV2Web).then(|| {
                    "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".to_owned()
                }),
            };

            let manifest = spec
                .render_job_manifest()
                .expect("worker-v2 profile manifest must render");
            assert_eq!(
                manifest["metadata"]["labels"]["ai-guard.ovpt.io/profile"],
                profile.canonical_name()
            );
            assert_eq!(
                manifest["metadata"]["labels"]["ai-guard.ovpt.io/egress-mode"],
                expected_egress_mode
            );
            let pod_spec = &manifest["spec"]["template"]["spec"];
            assert_eq!(pod_spec["automountServiceAccountToken"], false);
            assert_eq!(pod_spec["runtimeClassName"], rc_name);
            assert!(
                pod_spec.get("initContainers").is_none(),
                "worker-v2 must not inject bootstrap initContainer"
            );

            // Projected token & closed mTLS Secret (tls.crt/tls.key/ca.crt only, mode 0400)
            // are both mounted read-only directly into the main worker container.
            let worker = &pod_spec["containers"][0];
            assert_eq!(worker["name"], "worker");
            assert_eq!(worker["resources"]["limits"]["memory"], expected_mem);
            assert_eq!(worker["securityContext"]["readOnlyRootFilesystem"], true);
            assert_eq!(worker["securityContext"]["allowPrivilegeEscalation"], false);
            let mounts = worker["volumeMounts"].as_array().unwrap();
            assert!(mounts.iter().any(|m| {
                m["name"] == "identite-aifm"
                    && m["mountPath"] == "/run/aifm/identity"
                    && m["readOnly"] == true
            }));
            assert!(mounts.iter().any(|m| {
                m["name"] == "identite-mtls-worker"
                    && m["mountPath"] == "/run/aifm/mtls"
                    && m["readOnly"] == true
            }));

            let volumes = pod_spec["volumes"].as_array().unwrap();
            let mtls_vol = volumes
                .iter()
                .find(|v| v["name"] == "identite-mtls-worker")
                .expect("worker mTLS Secret volume present");
            assert_eq!(mtls_vol["secret"]["secretName"], "unleash-worker-mtls");
            assert_eq!(mtls_vol["secret"]["defaultMode"], 256);
            assert_eq!(mtls_vol["secret"]["optional"], false);
            assert_eq!(mtls_vol["secret"]["items"].as_array().unwrap().len(), 3);

            let env = worker["env"].as_array().unwrap();
            assert!(env.iter().any(|e| {
                e["name"] == "AIGUARD_BEARER_TOKEN_PATH" && e["value"] == "/run/aifm/identity/token"
            }));
            assert!(env.iter().any(|e| {
                e["name"] == "AIGUARD_WORKER_MTLS_CERT_PATH"
                    && e["value"] == "/run/aifm/mtls/tls.crt"
            }));
            assert!(env.iter().any(|e| {
                e["name"] == "AIGUARD_WORKER_MTLS_KEY_PATH"
                    && e["value"] == "/run/aifm/mtls/tls.key"
            }));
            assert!(env.iter().any(|e| {
                e["name"] == "AIGUARD_WORKER_MTLS_CA_PATH" && e["value"] == "/run/aifm/mtls/ca.crt"
            }));
            assert!(env.iter().any(|e| {
                e["name"] == "AIGUARD_WORKER_EGRESS_MODE" && e["value"] == expected_egress_mode
            }));
            // Zero LLM/OAuth secret env vars — cross-check directly with `verify_worker_zero_llm_secrets`.
            let env_keys: Vec<&str> = env
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect();
            assert!(
                crate::egress::browser_profile::verify_worker_zero_llm_secrets(&env_keys).is_ok(),
                "worker-v2 env vars must pass Worker Zero-Secret screening: {env_keys:?}"
            );

            // Pod 2 resume on worker-v2* preserves both projected token + mTLS mounts AND
            // emits JobResumeContextV1 labels/annotations/env with zero secrets.
            let mut resume_spec = spec.clone();
            let resumed_from = Uuid::new_v4();
            let ckpt_sha = format!("sha256:{}", "d".repeat(64));
            resume_spec.generation = 2;
            resume_spec.resume_context = Some(JobResumeContextV1 {
                resumed_from_operation_id: resumed_from,
                approval_request_id: "appr_v1_worker_v2_resume".into(),
                checkpoint_sha256: ckpt_sha.clone(),
                checkpoint_generation: 1,
                previous_pod_uid: Some("00000001-abcd-4abc-8123-000000000001".into()),
            });
            let resume_manifest = resume_spec
                .render_job_manifest()
                .expect("worker-v2 resume manifest must render");
            assert_eq!(
                resume_manifest["metadata"]["labels"]["ai-guard.ovpt.io/execution-mode"],
                "resume"
            );
            assert_eq!(
                resume_manifest["metadata"]["labels"]["ai-guard.ovpt.io/egress-mode"],
                expected_egress_mode
            );
            let resume_env = resume_manifest["spec"]["template"]["spec"]["containers"][0]["env"]
                .as_array()
                .unwrap();
            let resume_env_keys: Vec<&str> = resume_env
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect();
            assert!(
                crate::egress::browser_profile::verify_worker_zero_llm_secrets(&resume_env_keys)
                    .is_ok(),
                "worker-v2 resume env vars must pass Worker Zero-Secret screening: {resume_env_keys:?}"
            );
            assert!(resume_env.iter().any(|e| {
                e["name"] == "AIGUARD_BEARER_TOKEN_PATH" && e["value"] == "/run/aifm/identity/token"
            }));
            assert!(
                resume_env.iter().any(|e| {
                    e["name"] == "AIGUARD_CHECKPOINT_SHA256" && e["value"] == ckpt_sha
                })
            );

            // Dotted RFC 1123 DNS subdomain Kubernetes Secret name is accepted.
            let mut dotted_secret_spec = spec.clone();
            dotted_secret_spec
                .worker_mtls_identity
                .as_mut()
                .unwrap()
                .secret_name = "unleash.worker.mtls".into();
            assert!(dotted_secret_spec.render_job_manifest().is_ok());

            // Malformed Secret names fail closed.
            for bad_secret in ["unleash..mtls", ".unleash", "unleash.", "UPPER", "../etc"] {
                let mut bad_secret_spec = spec.clone();
                bad_secret_spec
                    .worker_mtls_identity
                    .as_mut()
                    .unwrap()
                    .secret_name = bad_secret.into();
                assert!(
                    matches!(
                        bad_secret_spec.render_job_manifest(),
                        Err(KubernetesJobError::InvalidSpec(_))
                    ),
                    "bad secret name '{bad_secret}' must fail closed"
                );
            }

            // Reject runc handler on worker-v2* fail-closed.
            let mut runc_spec = spec.clone();
            runc_spec.runtime_class_handler = Some("runc".into());
            assert!(matches!(
                runc_spec.render_job_manifest(),
                Err(KubernetesJobError::SandboxNotQualified(_))
            ));

            // Reject missing worker mTLS Secret fail-closed.
            let mut no_mtls_spec = spec.clone();
            no_mtls_spec.worker_mtls_identity = None;
            assert!(matches!(
                no_mtls_spec.render_job_manifest(),
                Err(KubernetesJobError::SandboxNotQualified(_))
            ));

            // Reject missing projected token fail-closed.
            let mut no_token_spec = spec.clone();
            no_token_spec.projected_token = None;
            assert!(matches!(
                no_token_spec.render_job_manifest(),
                Err(KubernetesJobError::InvalidSpec(_))
            ));

            // Reject Kubernetes API server audiences (including trailing slash, FQDN dot,
            // custom ports, http scheme, or path suffix) on worker-v2*.
            for k8s_aud in [
                "https://kubernetes.default.svc",
                "https://kubernetes.default.svc/",
                "https://kubernetes.default.svc:443",
                "https://kubernetes.default.svc.cluster.local:443/",
                "https://kubernetes.default.svc.cluster.local.",
                "https://kubernetes.default.svc.cluster.local.:6443/",
                "https://kubernetes.default.svc:8443",
                "http://kubernetes.default.svc",
                "https://kubernetes.default.svc/api",
                "https://kubernetes",
                "kubernetes.default",
            ] {
                let mut k8s_aud_spec = spec.clone();
                k8s_aud_spec.projected_token.as_mut().unwrap().audience = k8s_aud.into();
                assert!(
                    matches!(
                        k8s_aud_spec.render_job_manifest(),
                        Err(KubernetesJobError::InvalidSpec(_))
                    ),
                    "k8s API audience '{k8s_aud}' must fail closed"
                );
            }

            // Reject trailing-slash, nested, or workspace/tmp-resident credential mount paths.
            for bad_mtls_path in [
                "/tmp/",
                "/tmp/mtls",
                "/workspace/mtls",
                "/home/agent/mtls",
                "/run/aifm/identity/",
                "/run/aifm/identity/mtls",
                "/run/aifm",
            ] {
                let mut nested_spec = spec.clone();
                nested_spec
                    .worker_mtls_identity
                    .as_mut()
                    .unwrap()
                    .mount_path = bad_mtls_path.into();
                assert!(
                    matches!(
                        nested_spec.render_job_manifest(),
                        Err(KubernetesJobError::InvalidSpec(_))
                    ),
                    "overlapping or reserved mTLS mount path '{bad_mtls_path}' must fail closed"
                );
            }
        }

        // Legacy AIFM-023 profiles (j05, readiness-probe, bootstrap-abc-v1) MUST reject
        // worker_mtls_identity if someone tries to attach one.
        for aifm023_profile in [
            MissionResourceProfileV1::J05,
            MissionResourceProfileV1::ReadinessProbe,
            MissionResourceProfileV1::BootstrapAbcV1,
        ] {
            let bad_spec = JobLaunchSpec {
                cluster_id: "cluster-recette".into(),
                namespace: "aifm-recette".into(),
                job_name: "aig-m-abcdef0123456789abcdef01".into(),
                mission_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                operation_id: Uuid::new_v4(),
                generation: 1,
                installation_id: Uuid::new_v4(),
                tenant_id: Uuid::new_v4(),
                image: "registry.internal/aifm/worker@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
                service_account_name: "unleash-worker".into(),
                profile: aifm023_profile,
                runtime_class_name: Some("gvisor".into()),
                runtime_class_handler: Some("runsc".into()),
                projected_token: None,
                worker_mtls_identity: Some(WorkerMtlsIdentitySpec {
                    volume_name: "identite-mtls-worker".into(),
                    secret_name: "unleash-worker-mtls".into(),
                    mount_path: "/run/aifm/mtls".into(),
                }),
                active_deadline_seconds: 120,
                resume_context: None,
                data_workspace_id: None,
                data_workspace_slug: None,
                worker_launch: None,
                web_egress_proxy_url: None,
            };
            assert!(matches!(
                bad_spec.render_job_manifest(),
                Err(KubernetesJobError::InvalidSpec(_))
            ));
        }
    }

    // ---- OPUS-027 : contrat de lancement Job worker-v2* -> `unleash worker mission` ----
    fn opus_027_worker_v2_spec(resume: bool) -> JobLaunchSpec {
        JobLaunchSpec {
            cluster_id: "cluster-recette".into(),
            namespace: "aifm-recette".into(),
            job_name: "aig-m-abcdef0123456789abcdef01".into(),
            mission_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            generation: if resume { 2 } else { 1 },
            installation_id: Uuid::parse_str("00000000-0000-4000-8000-000000000027").unwrap(),
            tenant_id: Uuid::new_v4(),
            image: format!("registry.internal/aifm/unleash@sha256:{}", "c".repeat(64)),
            service_account_name: "unleash-worker".into(),
            profile: MissionResourceProfileV1::WorkerV2,
            runtime_class_name: Some("gvisor".into()),
            runtime_class_handler: Some("runsc".into()),
            projected_token: Some(ProjectedTokenSpec {
                volume_name: "identite-aifm".into(),
                mount_path: "/run/aifm/identity".into(),
                path: "token".into(),
                audience: "aifm-c12".into(),
                expiration_seconds: 600,
            }),
            worker_mtls_identity: Some(WorkerMtlsIdentitySpec {
                volume_name: "identite-mtls-worker".into(),
                secret_name: "unleash-worker-mtls".into(),
                mount_path: "/run/aifm/mtls".into(),
            }),
            active_deadline_seconds: 600,
            resume_context: resume.then(|| JobResumeContextV1 {
                resumed_from_operation_id: Uuid::new_v4(),
                approval_request_id: "appr_v1_opus_027".into(),
                checkpoint_sha256: format!("sha256:{}", "d".repeat(64)),
                checkpoint_generation: 1,
                previous_pod_uid: None,
            }),
            data_workspace_id: None,
            data_workspace_slug: None,
            worker_launch: Some(WorkerLaunchContextV1::from_c12_endpoint(
                "c12-orchestrator.ovpt-aifm.svc.cluster.local",
                8446,
                &format!("sha256:{}", "a".repeat(64)),
            )),
            web_egress_proxy_url: None,
        }
    }

    #[test]
    fn opus_027_worker_v2_container_invokes_explicit_mission_command() {
        for resume in [false, true] {
            let manifest = opus_027_worker_v2_spec(resume)
                .render_job_manifest()
                .expect("worker-v2 manifest");
            let worker = &manifest["spec"]["template"]["spec"]["containers"][0];
            assert_eq!(
                worker["args"],
                json!([
                    "worker",
                    "mission",
                    "--state-dir",
                    "/dev/shm/unleash-mission"
                ]),
                "worker-v2 (resume={resume}) doit invoquer `unleash worker mission --state-dir /dev/shm/unleash-mission`, pas le CMD auto-entrypoint"
            );
            assert!(
                worker.get("command").is_none(),
                "ENTRYPOINT de l'image conservé"
            );
            let env = worker["env"].as_array().unwrap();
            let get = |name: &str| {
                env.iter()
                    .find(|e| e["name"] == name)
                    .map(|e| e["value"].clone())
            };
            assert_eq!(
                get("AIGUARD_INSTALLATION_ID"),
                Some(json!("00000000-0000-4000-8000-000000000027"))
            );
            assert_eq!(
                get("AIGUARD_IMAGE_DIGEST"),
                Some(json!(format!("sha256:{}", "c".repeat(64))))
            );
            assert_eq!(get("AIGUARD_ACTIVE_DEADLINE_SECONDS"), Some(json!("600")));
        }
    }

    #[test]
    fn opus_027_non_worker_v2_profiles_keep_image_default_command() {
        let mut spec = opus_027_worker_v2_spec(false);
        spec.profile = MissionResourceProfileV1::J05;
        spec.projected_token = None;
        spec.worker_mtls_identity = None;
        spec.worker_launch = None;
        spec.active_deadline_seconds = 300;
        let manifest = spec.render_job_manifest().expect("j05 manifest");
        let worker = &manifest["spec"]["template"]["spec"]["containers"][0];
        assert!(worker.get("args").is_none());
        assert!(
            worker["env"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["name"] != "AIGUARD_IMAGE_DIGEST")
        );
    }

    #[test]
    fn opus_027_worker_launch_context_is_rendered_and_validated() {
        let spec = opus_027_worker_v2_spec(false);
        let launch = spec.worker_launch.clone().unwrap();
        let manifest = spec.render_job_manifest().expect("worker-v2 + launch");
        let env = manifest["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap()
            .clone();
        assert!(env.iter().any(|e| {
            e["name"] == "AIGUARD_C12_BASE_URL"
                && e["value"] == "https://c12-orchestrator.ovpt-aifm.svc.cluster.local:8446"
        }));
        assert!(
            env.iter()
                .any(|e| e["name"] == "AIGUARD_POLICY_DIGEST" && e["value"] == launch.policy_digest)
        );
        for (url, digest) in [
            ("http://c12:8446", launch.policy_digest.as_str()),
            ("https://c12:8446/internal", launch.policy_digest.as_str()),
            ("https://c12:8446", "sha256:XYZ"),
        ] {
            let mut bad = spec.clone();
            bad.worker_launch = Some(WorkerLaunchContextV1 {
                c12_base_url: url.into(),
                policy_digest: digest.into(),
            });
            assert!(
                matches!(
                    bad.render_job_manifest(),
                    Err(KubernetesJobError::InvalidSpec(_))
                ),
                "{url} {digest}"
            );
        }
        let mut none = spec.clone();
        none.worker_launch = None;
        assert!(matches!(
            none.render_job_manifest(),
            Err(KubernetesJobError::SandboxNotQualified(_))
        ));
        let mut j05 = spec.clone();
        j05.profile = MissionResourceProfileV1::J05;
        j05.projected_token = None;
        j05.worker_mtls_identity = None;
        j05.active_deadline_seconds = 300;
        assert!(matches!(
            j05.render_job_manifest(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));
    }

    #[test]
    fn opus_031_g3_worker_v2_web_injects_proxy_env_and_refuses_missing_mediator_url() {
        let mut spec = opus_027_worker_v2_spec(false);
        // WorkerV2 MUST NOT render HTTPS_PROXY/HTTP_PROXY/NO_PROXY.
        let c12_manifest = spec.render_job_manifest().expect("worker-v2 valid");
        let c12_env = c12_manifest["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        assert!(!c12_env.iter().any(|e| e["name"] == "HTTPS_PROXY"));

        // WorkerV2 with a proxy URL MUST be rejected.
        let mut bad_c12 = spec.clone();
        bad_c12.web_egress_proxy_url =
            Some("http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into());
        assert!(matches!(
            bad_c12.validate(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));

        // WorkerV2Web WITHOUT web_egress_proxy_url MUST fail validate().
        spec.profile = MissionResourceProfileV1::WorkerV2Web;
        assert!(matches!(
            spec.validate(),
            Err(KubernetesJobError::InvalidSpec(_))
        ));

        // WorkerV2Web WITH web_egress_proxy_url renders HTTPS_PROXY, HTTP_PROXY, NO_PROXY (C12 host),
        // and dedicated projected token audience `ai-guard-web-egress`.
        spec.web_egress_proxy_url =
            Some("http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into());
        let web_manifest = spec.render_job_manifest().expect("worker-v2-web valid");
        let pod_spec = &web_manifest["spec"]["template"]["spec"];
        let web_env = pod_spec["containers"][0]["env"].as_array().unwrap();
        assert!(web_env.iter().any(|e| {
            e["name"] == "HTTPS_PROXY"
                && e["value"] == "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128"
        }));
        assert!(web_env.iter().any(|e| {
            e["name"] == "HTTP_PROXY"
                && e["value"] == "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128"
        }));
        assert!(web_env.iter().any(|e| {
            e["name"] == "NO_PROXY"
                && e["value"]
                    .as_str()
                    .is_some_and(|v| v.contains("c12-orchestrator.ovpt-aifm.svc.cluster.local"))
        }));
        assert!(web_env.iter().any(|e| {
            e["name"] == "AIGUARD_WEB_EGRESS_TOKEN_PATH"
                && e["value"] == "/run/aifm/web-egress/token"
        }));
        assert!(pod_spec["volumes"].as_array().unwrap().iter().any(|v| {
            v["name"] == "web-egress-token"
                && v["projected"]["sources"][0]["serviceAccountToken"]["audience"]
                    == "ai-guard-web-egress"
        }));
    }

    #[test]
    fn m183_worker_v2_uses_dev_shm_state_dir_for_gvisor_tmpfs_and_preserves_pss_restricted() {
        for profile in [
            MissionResourceProfileV1::WorkerV2,
            MissionResourceProfileV1::WorkerV2J05,
            MissionResourceProfileV1::WorkerV2Web,
        ] {
            for resume in [false, true] {
                let mut spec = opus_027_worker_v2_spec(resume);
                spec.profile = profile;
                spec.active_deadline_seconds = profile.active_deadline_seconds();
                spec.web_egress_proxy_url = (profile == MissionResourceProfileV1::WorkerV2Web)
                    .then(|| {
                        "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".to_owned()
                    });
                let manifest = spec
                    .render_job_manifest()
                    .expect("worker-v2* manifest must render");
                let pod_spec = &manifest["spec"]["template"]["spec"];
                let worker = &pod_spec["containers"][0];

                // Under gVisor (`runsc`), Kubernetes `emptyDir` volumes (even `medium: Memory`)
                // are exposed via gofer as `9p` (`v9fs`, rejected by Unleash `fs_qualify` for
                // SQLite WAL), and their mount root is owned by `0:1000` (failing `chmod 0700`
                // with `EPERM`). Using `--state-dir /dev/shm/unleash-mission` places SQLite on
                // gVisor's native in-sentry `tmpfs` (bounded by container memory limit) in a
                // subdirectory owned by UID `1000:1000`.
                assert_eq!(
                    worker["args"],
                    json!([
                        "worker",
                        "mission",
                        "--state-dir",
                        "/dev/shm/unleash-mission"
                    ]),
                    "worker-v2 profile={profile:?} resume={resume} must pass --state-dir /dev/shm/unleash-mission"
                );
                let mounts = worker["volumeMounts"].as_array().unwrap();
                assert!(
                    !mounts.iter().any(|m| m["mountPath"] == "/dev/shm"),
                    "must not overlay /dev/shm with an emptyDir (would downgrade gVisor tmpfs to 9p)"
                );
                assert!(
                    mounts
                        .iter()
                        .any(|m| { m["name"] == "workspace" && m["mountPath"] == "/workspace" })
                );

                // Strict PSS restricted invariants preserved.
                assert_eq!(pod_spec["securityContext"]["runAsNonRoot"], true);
                assert_eq!(pod_spec["securityContext"]["runAsUser"], 1000);
                assert_eq!(pod_spec["securityContext"]["runAsGroup"], 1000);
                assert_eq!(
                    pod_spec["securityContext"]["seccompProfile"]["type"],
                    "RuntimeDefault"
                );
                assert_eq!(worker["securityContext"]["runAsNonRoot"], true);
                assert_eq!(worker["securityContext"]["allowPrivilegeEscalation"], false);
                assert_eq!(worker["securityContext"]["readOnlyRootFilesystem"], true);
                assert_eq!(
                    worker["securityContext"]["capabilities"]["drop"],
                    json!(["ALL"])
                );
                assert_eq!(
                    worker["securityContext"]["seccompProfile"]["type"],
                    "RuntimeDefault"
                );
            }
        }
    }
}
