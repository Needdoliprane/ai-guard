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
        RuntimeClassObservation, verify_deny_all_egress_network_policy, verify_runtime_class,
    },
    transport::Transport,
    valid_dns_label, valid_immutable_image, valid_uid,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fmt, future::Future, pin::Pin};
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
}

impl MissionResourceProfileV1 {
    /// Only canonical profile names are accepted (no undocumented aliases).
    pub fn from_profile_name(name: &str) -> Option<Self> {
        match name {
            "j05" => Some(Self::J05),
            "readiness-probe" => Some(Self::ReadinessProbe),
            "bootstrap-abc-v1" => Some(Self::BootstrapAbcV1),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::J05 => "j05",
            Self::ReadinessProbe => "readiness-probe",
            Self::BootstrapAbcV1 => "bootstrap-abc-v1",
        }
    }

    pub fn cpu_limit(self) -> &'static str {
        match self {
            Self::J05 | Self::ReadinessProbe | Self::BootstrapAbcV1 => "2",
        }
    }

    pub fn memory_limit(self) -> &'static str {
        match self {
            Self::J05 => "4096Mi",
            Self::ReadinessProbe => "1024Mi",
            Self::BootstrapAbcV1 => "2048Mi",
        }
    }

    pub fn ephemeral_storage_limit(self) -> &'static str {
        match self {
            Self::J05 => "10240Mi",
            Self::ReadinessProbe => "1024Mi",
            Self::BootstrapAbcV1 => "2048Mi",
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
            Self::J05 => 300,
            Self::ReadinessProbe => 120,
            Self::BootstrapAbcV1 => 300,
        }
    }

    pub fn requires_gvisor_runtime_class(self) -> bool {
        matches!(self, Self::J05)
    }

    pub fn requires_deny_all_egress_network_policy(self) -> bool {
        matches!(self, Self::J05)
    }

    pub fn requires_bootstrap_projected_token(self) -> bool {
        matches!(self, Self::BootstrapAbcV1)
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
    pub active_deadline_seconds: u32,
    pub resume_context: Option<JobResumeContextV1>,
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
        if self.profile.requires_gvisor_runtime_class()
            && (self.runtime_class_name.is_none() || self.runtime_class_handler.is_none())
        {
            return Err(KubernetesJobError::SandboxNotQualified(
                "profile requires a configured gVisor RuntimeClass".into(),
            ));
        }
        if !self.profile.requires_bootstrap_projected_token() && self.projected_token.is_some() {
            return Err(KubernetesJobError::InvalidSpec(
                "profile does not allow projected ServiceAccount token or bootstrap initContainer"
                    .into(),
            ));
        }
        if let Some(token) = &self.projected_token {
            token.validate()?;
        }
        if let Some(resume) = &self.resume_context {
            resume.validate()?;
        }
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

        // The business code container NEVER mounts the projected ServiceAccount token volume.
        let worker_mounts = vec![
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
        let mission_env = Value::Array(mission_env_items);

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

        let bootstrap_init = if let Some(token) = &self.projected_token {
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
            let bootstrap_mounts = vec![
                json!({ "name": "tmp", "mountPath": "/tmp" }),
                json!({ "name": "workspace", "mountPath": "/workspace" }),
                json!({
                    "name": token.volume_name,
                    "mountPath": token.mount_path,
                    "readOnly": true
                }),
            ];
            Some(json!([
                {
                    "name": "bootstrap",
                    "image": self.image,
                    "imagePullPolicy": "IfNotPresent",
                    "env": mission_env,
                    "securityContext": container_security_context,
                    "resources": resources,
                    "volumeMounts": bootstrap_mounts
                }
            ]))
        } else {
            None
        };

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
    transport: Transport,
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
        let transport = Transport::new(&binding, credentials)?;
        Ok(Self {
            cluster_id,
            binding,
            transport,
        })
    }

    pub fn binding(&self) -> &KubernetesAuthorityV1 {
        &self.binding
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
            let observed_rc = if profile.requires_gvisor_runtime_class() {
                let rc_name = runtime_class_name.ok_or_else(|| {
                    KubernetesJobError::SandboxNotQualified(
                        "gVisor RuntimeClass is required for J05".into(),
                    )
                })?;
                let handler = expected_handler.ok_or_else(|| {
                    KubernetesJobError::SandboxNotQualified(
                        "expected RuntimeClass handler is required for J05".into(),
                    )
                })?;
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
        for alias in [
            "j05-v1",
            "j05-gvisor-v1",
            "readiness",
            "readiness-v1",
            "bootstrap-v1",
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
            active_deadline_seconds: 300,
            resume_context: None,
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
            resume_context: Some(JobResumeContextV1 {
                resumed_from_operation_id: resumed_from,
                previous_pod_uid: Some("00000001-abcd-4abc-8123-000000000001".into()),
                approval_request_id: "appr_v1_unit_resume_0001".into(),
                checkpoint_sha256: ckpt.into(),
                checkpoint_generation: 1,
            }),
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
}
