//! Closed versioned DTOs and error envelopes for the AIFM-023 control plane.
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const POLICY_REVISION_REQUEST_V1: &str = "ai-guard.policy-revision-request.v1";
pub const POLICY_REVISION_OBSERVATION_V1: &str = "ai-guard.policy-revision-observation.v1";
pub const POLICY_ACTIVATION_REQUEST_V1: &str = "ai-guard.policy-activation-request.v1";
pub const POLICY_ACTIVATION_OBSERVATION_V1: &str = "ai-guard.policy-activation-observation.v1";
pub const POLICY_OBSERVATION_V1: &str = "ai-guard.policy-observation.v1";
pub const MISSION_OPERATION_REQUEST_V1: &str = "ai-guard.mission-operation-request.v1";
pub const MISSION_OBSERVATION_V1: &str = "ai-guard.mission-observation.v1";
pub const MISSION_ADMISSION_V1: &str = "ai-guard.mission-admission.v1";
pub const MISSION_CANCEL_REQUEST_V1: &str = "ai-guard.mission-cancel-request.v1";
pub const MISSION_REMOVE_REQUEST_V1: &str = "ai-guard.mission-remove-request.v1";
pub const MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1: &str =
    "ai-guard.mission-suspend-for-approval-request.v1";
pub const MISSION_RESUME_REQUEST_V1: &str = "ai-guard.mission-resume-request.v1";
pub const EPHEMERAL_SANDBOX_LIST_V1: &str = "ai-guard.ephemeral-sandboxes.v1";
pub const DATA_WORKSPACE_KILL_SWITCH_V1: &str = "ai-guard.data-workspace-kill-switch.v1";
pub const AIFM_ERROR_V1: &str = "ai-guard.aifm-error.v1";

/// Canonical business data-workspace slug (`ovpt.workspaces.v1` §2.3):
/// lowercase ASCII `[a-z0-9][a-z0-9-]{0,62}`, non-PII, safe for labels and env vars.
pub fn valid_data_workspace_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && (value.as_bytes()[0].is_ascii_lowercase() || value.as_bytes()[0].is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Deterministic canonical slug normalizer aligned with `ovpt.workspaces.v1` §2.3
/// (e.g. `"R&D Alpha"` -> `"r-d-alpha"`, `"/ovpt/entreprise-a/ws-rh"` -> `"ws-rh"`).
pub fn normalize_data_workspace_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let segment = trimmed
        .rsplit('/')
        .find(|s| !s.trim().is_empty())
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(segment.len().min(63));
    let mut prev_dash = true;
    for ch in segment.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            if out.len() < 63 {
                out.push(lower);
            }
            prev_dash = false;
        } else if !prev_dash && out.len() < 63 {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if valid_data_workspace_slug(&out) {
        Some(out)
    } else {
        None
    }
}

/// Validate an optional `(data_workspace_id, data_workspace_slug)` pair.
pub fn validate_optional_data_workspace(
    data_workspace_id: Option<Uuid>,
    data_workspace_slug: Option<&str>,
    required: bool,
) -> Result<(), &'static str> {
    if required && data_workspace_id.is_none() {
        return Err("data_workspace_id is required");
    }
    if data_workspace_id.is_some_and(|id| id.is_nil()) {
        return Err("data_workspace_id cannot be nil");
    }
    if data_workspace_slug.is_some() && data_workspace_id.is_none() {
        return Err("data_workspace_slug requires data_workspace_id");
    }
    if let Some(slug) = data_workspace_slug
        && !valid_data_workspace_slug(slug)
    {
        return Err("invalid data_workspace_slug");
    }
    Ok(())
}

pub fn valid_sha256_prefixed(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex_part| {
        hex_part.len() == 64
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub fn valid_git_commit_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && (value.as_bytes()[0].is_ascii_lowercase() || value.as_bytes()[0].is_ascii_digit())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

pub fn valid_positive_i64(value: u64) -> bool {
    (1..=i64::MAX as u64).contains(&value)
}

pub fn valid_nonempty_text(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.trim().is_empty()
        && !value.chars().any(char::is_control)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PutPolicyRevisionRequestV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub revision: u64,
    pub content_base64: String,
    pub content_sha256: String,
    pub profile: String,
    pub administrator_id: Uuid,
}

impl PutPolicyRevisionRequestV1 {
    pub fn validate(&self, path_revision: u64) -> Result<(), &'static str> {
        if self.schema_version != POLICY_REVISION_REQUEST_V1 {
            return Err("invalid schema_version");
        }
        if self.operation_id.is_nil() || self.administrator_id.is_nil() {
            return Err("nil UUID");
        }
        if !valid_positive_i64(self.revision) || self.revision != path_revision {
            return Err("revision invalid or mismatches path");
        }
        if self.content_base64.is_empty() || self.content_base64.len() > 512 * 1024 {
            return Err("content_base64 empty or exceeds limit");
        }
        if !valid_sha256_prefixed(&self.content_sha256) {
            return Err("invalid content_sha256");
        }
        if !valid_name(&self.profile) {
            return Err("invalid profile");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevisionObservationV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub revision: u64,
    pub content_sha256: String,
    pub administrator_id: Uuid,
    pub profile: String,
    pub state: String,
    #[serde(default)]
    pub replayed: bool,
    pub observed_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyActivationRequestV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub revision: u64,
    pub content_sha256: String,
    pub expected_generation: u64,
    pub administrator_id: Uuid,
}

impl PolicyActivationRequestV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != POLICY_ACTIVATION_REQUEST_V1 {
            return Err("invalid schema_version");
        }
        if self.operation_id.is_nil() || self.administrator_id.is_nil() {
            return Err("nil UUID");
        }
        if !valid_positive_i64(self.revision) || !valid_positive_i64(self.expected_generation) {
            return Err("invalid revision or expected_generation");
        }
        if !valid_sha256_prefixed(&self.content_sha256) {
            return Err("invalid content_sha256");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyActivationObservationV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub revision: u64,
    pub content_sha256: String,
    pub administrator_id: Uuid,
    pub expected_generation: u64,
    pub state: String,
    pub instance_id: Uuid,
    pub policy_generation: u64,
    pub activated_at: i64,
    pub observed_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyObservationV1 {
    pub schema_version: String,
    pub installation_id: Uuid,
    pub revision: u64,
    pub content_sha256: String,
    pub policy_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_policy_generation: Option<u64>,
    pub observed_at: i64,
    pub instance_id: Uuid,
    pub freshness_window_seconds: u64,
    pub fresh: bool,
    pub replica_divergent: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionAssignmentV1 {
    pub mission_id: Uuid,
    pub tenant_id: Uuid,
    pub project_id: Uuid,
    pub run_id: Uuid,
    pub attempt_id: Uuid,
    pub generation: u64,
    pub workflow: String,
    pub revision: u64,
    pub installation_id: Uuid,
    pub policy_digest: String,
    pub image_digest: String,
    pub expires_at: i64,
    /// Optional business data-workspace UUID (`ovpt.workspaces.v1`), immutable once bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
    /// Optional non-PII readable business data-workspace slug (e.g. `ws-rh`, `public`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

impl MissionAssignmentV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.mission_id.is_nil()
            || self.tenant_id.is_nil()
            || self.project_id.is_nil()
            || self.run_id.is_nil()
            || self.attempt_id.is_nil()
            || self.installation_id.is_nil()
        {
            return Err("mission assignment contains nil UUID");
        }
        if !valid_positive_i64(self.generation)
            || !valid_positive_i64(self.revision)
            || self.expires_at <= 0
        {
            return Err("mission assignment contains invalid numeric bound");
        }
        if !valid_name(&self.workflow) {
            return Err("invalid workflow name");
        }
        if !valid_sha256_prefixed(&self.policy_digest) || !valid_sha256_prefixed(&self.image_digest)
        {
            return Err("invalid policy_digest or image_digest");
        }
        validate_optional_data_workspace(
            self.data_workspace_id,
            self.data_workspace_slug.as_deref(),
            false,
        )?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionOperationRequestV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub mission: MissionAssignmentV1,
    pub workflow_digest: String,
    pub expected_policy_generation: u64,
    pub profile: String,
    pub source_commit: String,
}

impl MissionOperationRequestV1 {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != MISSION_OPERATION_REQUEST_V1 {
            return Err("invalid schema_version");
        }
        if self.operation_id.is_nil() {
            return Err("nil operation_id");
        }
        self.mission.validate()?;
        if !valid_sha256_prefixed(&self.workflow_digest) {
            return Err("invalid workflow_digest");
        }
        if !valid_positive_i64(self.expected_policy_generation) {
            return Err("invalid expected_policy_generation");
        }
        if !valid_name(&self.profile) {
            return Err("invalid profile");
        }
        if !valid_git_commit_sha(&self.source_commit) {
            return Err("invalid source_commit");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentityV1 {
    pub issuer: String,
    pub subject: String,
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub instance_id: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MissionOperationStateV1 {
    Accepted,
    PodObserved,
    SuspendedForApproval,
    Refused,
    Failed,
    Cancelled,
    Removed,
}

impl MissionOperationStateV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::PodObserved => "pod_observed",
            Self::SuspendedForApproval => "suspended_for_approval",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Removed => "removed",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "pod_observed" => Some(Self::PodObserved),
            "suspended_for_approval" => Some(Self::SuspendedForApproval),
            "refused" => Some(Self::Refused),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "removed" => Some(Self::Removed),
            _ => None,
        }
    }
}

/// Durable checkpoint & Pod 1 destruction proof recorded when a mission enters
/// `SUSPENDED_FOR_APPROVAL` (`HREQ-28`) awaiting `AIFM C15` human approval.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionApprovalCheckpointV1 {
    pub approval_request_id: String,
    pub approval_digest: String,
    pub checkpoint_sha256: String,
    pub checkpoint_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod1_uid: Option<String>,
    pub pod1_destruction_confirmed: bool,
    pub suspended_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionObservationV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub admission_id: Uuid,
    pub accepted: bool,
    pub state: MissionOperationStateV1,
    pub generation: u64,
    pub policy_generation: u64,
    pub cluster_id: String,
    pub namespace: String,
    pub job_name: String,
    pub job_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_replacement_detected: bool,
    pub identity: Option<WorkloadIdentityV1>,
    pub observed_at: i64,
    pub mission: MissionAssignmentV1,
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub workflow_digest: String,
    pub profile: String,
    pub source_commit: String,
    pub last_request_id: Uuid,
    pub last_request_action: String,
    pub terminal: bool,
    pub terminal_reason: Option<String>,
    pub resources_absent: bool,
    pub cleanup_confirmed: bool,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_checkpoint: Option<MissionApprovalCheckpointV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_from_operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_pod_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
}

/// Wire projection served by the installation-scoped mission admission endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionAdmissionViewV1 {
    pub schema_version: String,
    pub operation_id: Uuid,
    pub admission_id: Uuid,
    pub accepted: bool,
    pub state: MissionOperationStateV1,
    pub generation: u64,
    pub policy_generation: u64,
    pub cluster_id: String,
    pub namespace: String,
    pub job_name: String,
    pub job_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_replacement_detected: bool,
    pub mission: MissionAssignmentV1,
    pub identity: Option<WorkloadIdentityV1>,
    pub observed_at: i64,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_from_operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_pod_uid: Option<String>,
}

impl From<MissionObservationV1> for MissionAdmissionViewV1 {
    fn from(value: MissionObservationV1) -> Self {
        Self {
            schema_version: MISSION_ADMISSION_V1.into(),
            operation_id: value.operation_id,
            admission_id: value.admission_id,
            accepted: value.accepted,
            state: value.state,
            generation: value.generation,
            policy_generation: value.policy_generation,
            cluster_id: value.cluster_id,
            namespace: value.namespace,
            job_name: value.job_name,
            job_uid: value.job_uid,
            pod_name: value.pod_name,
            pod_uid: value.pod_uid,
            pod_replacement_detected: value.pod_replacement_detected,
            mission: value.mission,
            identity: value.identity,
            observed_at: value.observed_at,
            revocation_reason: value.revocation_reason,
            revoked_at: value.revoked_at,
            resumed_from_operation_id: value.resumed_from_operation_id,
            previous_pod_uid: value.previous_pod_uid,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionMutationRequestV1 {
    pub schema_version: String,
    pub request_id: Uuid,
    pub expected_generation: u64,
    pub job_uid: Option<String>,
    pub pod_uid: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
}

impl MissionMutationRequestV1 {
    pub fn validate(&self, expected_schema: &str, operation_id: Uuid) -> Result<(), &'static str> {
        if self.schema_version != expected_schema {
            return Err("invalid mutation schema_version");
        }
        if self.request_id.is_nil() || self.request_id == operation_id {
            return Err("mutation request_id must be a distinct non-nil UUID");
        }
        if !valid_positive_i64(self.expected_generation) {
            return Err("invalid expected_generation");
        }
        for uid in [&self.job_uid, &self.pod_uid].into_iter().flatten() {
            if !Uuid::parse_str(uid)
                .is_ok_and(|parsed| !parsed.is_nil() && parsed.to_string() == *uid)
            {
                return Err("invalid resource UID");
            }
        }
        if let Some(reason) = &self.reason
            && !valid_nonempty_text(reason, 256)
        {
            return Err("invalid mutation reason");
        }
        if self.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err("nil data_workspace_id");
        }
        Ok(())
    }
}

/// Closed request to suspend an active mission attempt into `SUSPENDED_FOR_APPROVAL`,
/// immediately destroy Pod 1 / Job 1, release tenant quota, and persist the durable
/// checkpoint bound to `GuardPort v1.1 (approval_v1)` / `AIFM C15`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionSuspendForApprovalRequestV1 {
    pub schema_version: String,
    pub request_id: Uuid,
    pub expected_generation: u64,
    pub job_uid: Option<String>,
    pub pod_uid: Option<String>,
    pub approval_request_id: String,
    pub approval_digest: String,
    pub checkpoint_sha256: String,
    pub checkpoint_generation: u64,
    #[serde(default)]
    pub approval_expires_at: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
}

impl MissionSuspendForApprovalRequestV1 {
    pub fn validate(&self, operation_id: Uuid) -> Result<(), &'static str> {
        if self.schema_version != MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1 {
            return Err("invalid suspend_for_approval schema_version");
        }
        if self.request_id.is_nil() || self.request_id == operation_id {
            return Err("suspend request_id must be a distinct non-nil UUID");
        }
        if !valid_positive_i64(self.expected_generation) {
            return Err("invalid expected_generation");
        }
        for uid in [&self.job_uid, &self.pod_uid].into_iter().flatten() {
            if !Uuid::parse_str(uid)
                .is_ok_and(|parsed| !parsed.is_nil() && parsed.to_string() == *uid)
            {
                return Err("invalid resource UID");
            }
        }
        if !valid_nonempty_text(&self.approval_request_id, 256) {
            return Err("invalid approval_request_id");
        }
        if !valid_sha256_prefixed(&self.approval_digest) {
            return Err("invalid approval_digest");
        }
        if !valid_sha256_prefixed(&self.checkpoint_sha256) {
            return Err("invalid checkpoint_sha256");
        }
        if !valid_positive_i64(self.checkpoint_generation) {
            return Err("invalid checkpoint_generation");
        }
        if let Some(exp) = self.approval_expires_at
            && exp <= 0
        {
            return Err("invalid approval_expires_at");
        }
        if let Some(reason) = &self.reason
            && !valid_nonempty_text(reason, 256)
        {
            return Err("invalid suspension reason");
        }
        if self.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err("nil data_workspace_id");
        }
        Ok(())
    }
}

/// Closed request to resume a `SUSPENDED_FOR_APPROVAL` mission on a brand-new
/// ephemeral Pod 2 (`unleash worker resume`) after verified `AIFM C15` approval.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MissionResumeRequestV1 {
    pub schema_version: String,
    pub resume_operation_id: Uuid,
    pub resume_attempt_id: Uuid,
    pub expected_generation: u64,
    pub expected_policy_generation: u64,
    pub policy_digest: String,
    pub approval_request_id: String,
    pub approval_digest: String,
    pub approval_id: String,
    pub approver_id: String,
    pub approved_at: i64,
    pub checkpoint_sha256: String,
    pub checkpoint_generation: u64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
}

impl MissionResumeRequestV1 {
    pub fn validate(&self, suspended_operation_id: Uuid) -> Result<(), &'static str> {
        if self.schema_version != MISSION_RESUME_REQUEST_V1 {
            return Err("invalid resume schema_version");
        }
        if self.resume_operation_id.is_nil() || self.resume_operation_id == suspended_operation_id {
            return Err("resume_operation_id must be a distinct non-nil UUID");
        }
        if self.resume_attempt_id.is_nil() {
            return Err("resume_attempt_id must be non-nil");
        }
        if !valid_positive_i64(self.expected_generation)
            || !valid_positive_i64(self.expected_policy_generation)
        {
            return Err("invalid generation bound");
        }
        if !valid_sha256_prefixed(&self.policy_digest) {
            return Err("invalid policy_digest");
        }
        if !valid_nonempty_text(&self.approval_request_id, 256) {
            return Err("invalid approval_request_id");
        }
        if !valid_sha256_prefixed(&self.approval_digest) {
            return Err("invalid approval_digest");
        }
        if !valid_nonempty_text(&self.approval_id, 256)
            || !valid_nonempty_text(&self.approver_id, 256)
        {
            return Err("invalid approval_id or approver_id");
        }
        if self.approved_at <= 0 || self.expires_at <= 0 {
            return Err("invalid approved_at or expires_at");
        }
        if !valid_sha256_prefixed(&self.checkpoint_sha256) {
            return Err("invalid checkpoint_sha256");
        }
        if !valid_positive_i64(self.checkpoint_generation) {
            return Err("invalid checkpoint_generation");
        }
        if self.data_workspace_id.is_some_and(|id| id.is_nil()) {
            return Err("nil data_workspace_id");
        }
        Ok(())
    }
}

/// Factual isolation evidence attached to a Mode 2 ephemeral sandbox.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralSandboxIsolationV1 {
    pub egress_blocked: bool,
    pub egress_policy: String,
    pub zero_secret_c14_relay: bool,
    pub non_root_readonly_rootfs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_class: Option<String>,
    pub namespace: String,
    pub cluster_id: String,
}

/// Human-dashboard read model for one Mode 2 ephemeral mission sandbox.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralSandboxViewV1 {
    pub operation_id: Uuid,
    pub mission_id: Uuid,
    pub workflow: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
    pub display_status: String,
    pub raw_state: MissionOperationStateV1,
    pub generation: u64,
    pub policy_generation: u64,
    pub isolation: EphemeralSandboxIsolationV1,
    pub residual_pods: u32,
    pub terminal: bool,
    pub cleanup_confirmed: bool,
    pub resources_absent: bool,
    pub quota_held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub created_at: i64,
    pub observed_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_checkpoint: Option<MissionApprovalCheckpointV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_from_operation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_pod_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    pub job_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

impl EphemeralSandboxViewV1 {
    pub(crate) fn is_active(&self) -> bool {
        matches!(
            self.display_status.as_str(),
            "PROVISIONING" | "RUNNING" | "RESUMING" | "DESTROYING"
        )
    }
}

/// Optional concurrency/sandbox quota override for one `(tenant_id, data_workspace_id)`
/// (strictly bounded by the global tenant quota).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DataWorkspaceQuotaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_active_missions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_persistent_workspaces: Option<u32>,
}

/// Request body for `POST .../data-workspaces/{data_workspace_id}/kill-switch`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DataWorkspaceKillSwitchRequestV1 {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub remove_volumes: bool,
}

/// Summary returned when revoking all ephemeral runs and persistent workspaces of one
/// `(tenant_id, data_workspace_id)` without disturbing sibling data workspaces.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataWorkspaceKillSwitchResponseV1 {
    pub schema_version: String,
    pub tenant_id: Uuid,
    pub data_workspace_id: Uuid,
    pub revocation_id: String,
    pub revoked_mission_ids: Vec<Uuid>,
    pub affected_operation_ids: Vec<Uuid>,
    pub killed_persistent_workspace_ids: Vec<Uuid>,
    pub ui_sessions_revoked: u64,
    pub cleanup_confirmed: bool,
}

/// Human-dashboard response for `GET /api/v1/human/ephemeral-sandboxes`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EphemeralSandboxListResponseV1 {
    pub schema_version: String,
    pub enabled: bool,
    pub active_count: usize,
    pub awaiting_approval_count: usize,
    pub destroyed_count: usize,
    pub residual_pods_total: u32,
    pub items: Vec<EphemeralSandboxViewV1>,
}

/// Human-dashboard emergency stop request for `POST /api/v1/human/ephemeral-sandboxes/{id}/kill`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KillEphemeralSandboxRequestV1 {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AifmErrorCodeV1 {
    InvalidRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    RequestTimeout,
    Conflict,
    PayloadTooLarge,
    QuotaExceeded,
    TooManyRequests,
    SandboxNotQualified,
    PolicyDivergent,
    ServiceUnavailable,
}

impl AifmErrorCodeV1 {
    fn message(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid request",
            Self::Unauthorized => "machine authentication is required",
            Self::Forbidden => "the request is not permitted",
            Self::NotFound => "resource not found",
            Self::RequestTimeout => "request body read timed out",
            Self::Conflict => "request conflicts with current durable state or policy generation",
            Self::PayloadTooLarge => "request body exceeds the allowed size",
            Self::QuotaExceeded => "active mission quota reached",
            Self::TooManyRequests => "credential concurrency limit reached",
            Self::SandboxNotQualified => {
                "gVisor RuntimeClass or j05 deny-all NetworkPolicy is not qualified"
            }
            Self::PolicyDivergent => "active policy is stale or inconsistent",
            Self::ServiceUnavailable => {
                "transient Kubernetes transport or companion store unavailability"
            }
        }
    }

    pub fn status_code(self) -> StatusCode {
        match self {
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::Conflict => StatusCode::CONFLICT,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::QuotaExceeded | Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::SandboxNotQualified | Self::PolicyDivergent | Self::ServiceUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::RequestTimeout
                | Self::QuotaExceeded
                | Self::TooManyRequests
                | Self::PolicyDivergent
                | Self::ServiceUnavailable
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AifmErrorEnvelopeV1 {
    pub schema_version: String,
    pub code: AifmErrorCodeV1,
    pub message: String,
    pub retryable: bool,
    pub correlation_id: Uuid,
}

impl AifmErrorEnvelopeV1 {
    pub fn new(code: AifmErrorCodeV1, correlation_id: Uuid) -> Self {
        Self {
            schema_version: AIFM_ERROR_V1.into(),
            code,
            message: code.message().to_owned(),
            retryable: code.retryable(),
            correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUIDES: [&str; 3] = [
        include_str!("../../docs/aifm-integration.md"),
        include_str!("../../docs/aifm-integration.fr.md"),
        include_str!("../../docs/engineering/AIFM_023_HANDOFF_RETURN.md"),
    ];

    #[test]
    fn documented_error_envelopes_match_wire_format() {
        for guide in GUIDES {
            let mut checked = 0;
            for block in guide.split("\n```json\n").skip(1) {
                let (json, _) = block.split_once("\n```").unwrap();
                let example: serde_json::Value = serde_json::from_str(json).unwrap();
                if example["schema_version"] == AIFM_ERROR_V1 {
                    let code = serde_json::from_value(example["code"].clone()).unwrap();
                    let id = serde_json::from_value(example["correlation_id"].clone()).unwrap();
                    let actual = serde_json::to_value(AifmErrorEnvelopeV1::new(code, id)).unwrap();
                    assert_eq!(actual, example);
                    checked += 1;
                }
            }
            assert!(checked > 0, "guide must include a public error example");
        }
    }

    #[test]
    fn documented_policy_fields_and_request_limits_match_the_wire() {
        let limit = AifmErrorCodeV1::TooManyRequests;
        let code = serde_json::to_value(limit).unwrap();
        let credential_limit = format!(
            "`{} {}`",
            limit.status_code().as_u16(),
            code.as_str().unwrap()
        );
        for guide in GUIDES {
            let notices: Vec<_> = guide
                .lines()
                .filter(|line| {
                    line.contains("credential")
                        && line.contains("concurr")
                        && line.contains("`429 ")
                })
                .collect();
            assert!(!notices.is_empty());
            for notice in notices {
                assert!(notice.contains(&credential_limit), "{notice}");
            }
            assert!(guide.contains("`durable_policy_generation`"));
            let limits: Vec<_> = guide
                .lines()
                .filter(|line| line.contains("`reason`") && line.contains("256"))
                .collect();
            assert!(!limits.is_empty());
            for limit in limits {
                assert!(
                    limit.contains("256 UTF-8 bytes") || limit.contains("256 octets UTF-8"),
                    "{limit}"
                );
            }
        }

        // Exercise the same cancel/remove payloads that the operator can copy from the handoff.
        let mut checked = 0;
        for block in GUIDES[2].split("\n```json\n").skip(1) {
            let (json, _) = block.split_once("\n```").unwrap();
            let example: serde_json::Value = serde_json::from_str(json).unwrap();
            if matches!(
                example["schema_version"].as_str(),
                Some(MISSION_CANCEL_REQUEST_V1 | MISSION_REMOVE_REQUEST_V1)
            ) {
                let mut request: MissionMutationRequestV1 =
                    serde_json::from_value(example).unwrap();
                for (characters, accepted) in [(128, true), (129, false)] {
                    request.reason = Some("é".repeat(characters));
                    assert_eq!(
                        request
                            .validate(&request.schema_version, Uuid::from_u128(42))
                            .is_ok(),
                        accepted
                    );
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 2);
    }
}
