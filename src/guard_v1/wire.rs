//! Closed wire DTOs, strict validation, and secret rejection for Unleash
//! GuardPort v1 (`unleash.guard.v1`) and negotiated v1.1 (`unleash.guard.v1.1`).

use crate::guard_v1::{
    CONTRACT_V1, CONTRACT_V1_1, DOMAIN_AUDIT_RESPONSE_V1, DOMAIN_CAPABILITIES_RESPONSE_V1,
    DOMAIN_EVALUATE_RESPONSE_V1, DOMAIN_EVALUATE_RESPONSE_V1_1, DOMAIN_HEALTH_RESPONSE_V1,
    DOMAIN_HEALTH_RESPONSE_V1_1, DOMAIN_POLICY_SUMMARY_RESPONSE_V1, DOMAIN_REVOCATION_RESPONSE_V1,
    jcs,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_ATTRIBUTE_COUNT: usize = 64;
pub const MAX_ATTRIBUTE_KEY_LEN: usize = 128;
pub const MAX_ATTRIBUTE_VALUE_LEN: usize = 4_096;
pub const MAX_WIRE_STR_LEN: usize = 512;
pub const MAX_WIRE_CONSTRAINTS: usize = 64;
pub const MAX_JSON_INSPECT_DEPTH: usize = 32;

/// Closed effect classes evaluated by `POST /v1/evaluate` (`local_read` is accepted
/// for audit/test parity even though Unleash evaluates it locally).
pub const SUPPORTED_EFFECT_CLASSES: &[&str] = &[
    "local_write",
    "process_exec",
    "terminal_input",
    "git_local_write",
    "git_remote",
    "connector_read",
    "connector_write",
    "browser_action",
    "model_dispatch",
    "network_egress",
];

pub fn is_valid_action_kind(kind: &str) -> bool {
    kind == "local_read" || SUPPORTED_EFFECT_CLASSES.contains(&kind)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireGuardDecision {
    Allow,
    Deny,
    RequireApproval,
}

impl WireGuardDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::RequireApproval => "require_approval",
        }
    }

    pub fn from_str_checked(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            "require_approval" => Some(Self::RequireApproval),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireHealthStatus {
    Healthy,
    Degraded,
    Unavailable,
}

/// Closed constraint item matching `unleash_action_broker::GuardConstraint`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConstraintV1 {
    pub constraint_id: String,
    pub kind: String,
    pub parameters: BTreeMap<String, String>,
    #[serde(default)]
    pub contradiction_group: Option<String>,
    #[serde(default)]
    pub continuous: bool,
}

/// Closed error codes returned on `/v1/*` non-200 responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GuardErrorCodeV1 {
    InvalidRequest,
    DuplicateJsonKey,
    UnknownField,
    UnsupportedContractVersion,
    SecretRejected,
    InvalidDeadline,
    Unauthorized,
    ForbiddenRole,
    TenantMismatch,
    MtlsIdentityMismatch,
    NotFound,
    IdempotencyConflict,
    RevisionConflict,
    ApprovalStateConflict,
    PayloadTooLarge,
    RequestTimeout,
    UnsupportedMediaType,
    RateLimited,
    InternalError,
    AuditIntegrityError,
    UpstreamJevUnavailable,
    ServiceUnavailable,
    BudgetExhausted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardErrorDetailV1 {
    pub code: GuardErrorCodeV1,
    pub message: String,
    pub retryable: bool,
    pub retry_after_s: Option<u64>,
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_request_hash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardErrorResponseV1 {
    pub schema_version: String,
    pub error: GuardErrorDetailV1,
}

/// Exact `GET /v1/health` response under `unleash.guard.v1`.
/// ZERO extra fields permitted (`deny_unknown_fields` in `unleash-guard-adapter`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardHealthResponseV1 {
    pub schema_version: String,
    pub status: WireHealthStatus,
    pub contract_version: String,
    pub policy_version: String,
    pub checked_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalHealthPayloadV1<'a> {
    schema_version: &'a str,
    status: WireHealthStatus,
    contract_version: &'a str,
    policy_version: &'a str,
    checked_at_ms: i64,
}

impl GuardHealthResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalHealthPayloadV1 {
            schema_version: &self.schema_version,
            status: self.status,
            contract_version: &self.contract_version,
            policy_version: &self.policy_version,
            checked_at_ms: self.checked_at_ms,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_HEALTH_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// Negotiated `GET /v1/health` response under `unleash.guard.v1.1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardHealthResponseV1_1 {
    pub schema_version: String,
    pub status: WireHealthStatus,
    pub contract_version: String,
    pub policy_version: String,
    pub policy_revision: u64,
    pub policy_digest: String,
    pub capabilities: GuardCapabilitiesBodyV1,
    pub checked_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalHealthPayloadV1_1<'a> {
    schema_version: &'a str,
    status: WireHealthStatus,
    contract_version: &'a str,
    policy_version: &'a str,
    policy_revision: u64,
    policy_digest: &'a str,
    capabilities: &'a GuardCapabilitiesBodyV1,
    checked_at_ms: i64,
}

impl GuardHealthResponseV1_1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalHealthPayloadV1_1 {
            schema_version: &self.schema_version,
            status: self.status,
            contract_version: &self.contract_version,
            policy_version: &self.policy_version,
            policy_revision: self.policy_revision,
            policy_digest: &self.policy_digest,
            capabilities: &self.capabilities,
            checked_at_ms: self.checked_at_ms,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_HEALTH_RESPONSE_V1_1,
            &bytes,
        )?);
        Ok(())
    }
}

/// Shared capabilities structure embedded in `v1.1` health and returned by `GET /v1/capabilities`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCapabilitiesBodyV1 {
    pub protocol_version: String,
    pub contract_versions: Vec<String>,
    pub mapping_profiles: Vec<String>,
    pub default_mapping_profile: String,
    pub supports_revocation: bool,
    pub supports_suspend_resume: bool,
    pub supports_execute_authorized_action: bool,
    pub supports_remote_approval: bool,
    pub supports_remote_policy_write: bool,
    pub supports_policy_summary: bool,
    pub supports_audit_reference: bool,
    pub supported_obligations: Vec<String>,
    pub supported_effect_classes: Vec<String>,
    pub max_timeout_ms: u64,
    pub recommended_timeout_ms: u64,
}

/// `GET /v1/capabilities` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCapabilitiesResponseV1 {
    pub schema_version: String,
    pub protocol_version: String,
    pub contract_versions: Vec<String>,
    pub mapping_profiles: Vec<String>,
    pub default_mapping_profile: String,
    pub supports_revocation: bool,
    pub supports_suspend_resume: bool,
    pub supports_execute_authorized_action: bool,
    pub supports_remote_approval: bool,
    pub supports_remote_policy_write: bool,
    pub supports_policy_summary: bool,
    pub supports_audit_reference: bool,
    pub supported_obligations: Vec<String>,
    pub supported_effect_classes: Vec<String>,
    pub max_timeout_ms: u64,
    pub recommended_timeout_ms: u64,
    pub checked_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalCapabilitiesPayload<'a> {
    schema_version: &'a str,
    protocol_version: &'a str,
    contract_versions: &'a [String],
    mapping_profiles: &'a [String],
    default_mapping_profile: &'a str,
    supports_revocation: bool,
    supports_suspend_resume: bool,
    supports_execute_authorized_action: bool,
    supports_remote_approval: bool,
    supports_remote_policy_write: bool,
    supports_policy_summary: bool,
    supports_audit_reference: bool,
    supported_obligations: &'a [String],
    supported_effect_classes: &'a [String],
    max_timeout_ms: u64,
    recommended_timeout_ms: u64,
    checked_at_ms: i64,
}

impl GuardCapabilitiesResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalCapabilitiesPayload {
            schema_version: &self.schema_version,
            protocol_version: &self.protocol_version,
            contract_versions: &self.contract_versions,
            mapping_profiles: &self.mapping_profiles,
            default_mapping_profile: &self.default_mapping_profile,
            supports_revocation: self.supports_revocation,
            supports_suspend_resume: self.supports_suspend_resume,
            supports_execute_authorized_action: self.supports_execute_authorized_action,
            supports_remote_approval: self.supports_remote_approval,
            supports_remote_policy_write: self.supports_remote_policy_write,
            supports_policy_summary: self.supports_policy_summary,
            supports_audit_reference: self.supports_audit_reference,
            supported_obligations: &self.supported_obligations,
            supported_effect_classes: &self.supported_effect_classes,
            max_timeout_ms: self.max_timeout_ms,
            recommended_timeout_ms: self.recommended_timeout_ms,
            checked_at_ms: self.checked_at_ms,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_CAPABILITIES_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// Exact `POST /v1/evaluate` request under `unleash.guard.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardEvaluateRequestV1 {
    pub schema_version: String,
    pub request_id: String,
    pub action_id: String,
    pub action_kind: String,
    pub target_scope: String,
    pub policy_digest: String,
    pub intent_digest: String,
    pub attributes: BTreeMap<String, String>,
}

/// Exact `POST /v1/evaluate` response under `unleash.guard.v1`.
/// ZERO extra fields permitted (`deny_unknown_fields` in `unleash-guard-adapter`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardEvaluateResponseV1 {
    pub schema_version: String,
    pub request_id: String,
    pub decision: WireGuardDecision,
    pub evaluation_id: String,
    pub policy_version: String,
    pub reason_code: String,
    pub reason_message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub constraints: Vec<GuardConstraintV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalEvaluatePayloadV1<'a> {
    schema_version: &'a str,
    request_id: &'a str,
    decision: WireGuardDecision,
    evaluation_id: &'a str,
    policy_version: &'a str,
    reason_code: &'a str,
    reason_message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
    constraints: &'a [GuardConstraintV1],
}

impl GuardEvaluateResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalEvaluatePayloadV1 {
            schema_version: &self.schema_version,
            request_id: &self.request_id,
            decision: self.decision,
            evaluation_id: &self.evaluation_id,
            policy_version: &self.policy_version,
            reason_code: &self.reason_code,
            reason_message: &self.reason_message,
            expires_at_ms: self.expires_at_ms,
            constraints: &self.constraints,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_EVALUATE_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// Structured subject object in `unleash.guard.v1.1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectV1_1 {
    pub kind: String,
    pub canonical_key: String,
    pub principal_id: String,
    pub cause_ref: String,
    #[serde(default)]
    pub invocation_id: Option<String>,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub replay_worker_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub mission_id: Option<String>,
    #[serde(default)]
    pub role_id: Option<String>,
    #[serde(default)]
    pub role_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationRequirementsV1_1 {
    pub mode: String,
    pub require_process_confinement: bool,
    pub required_capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalResolutionV1_1 {
    pub approval_id: String,
    pub previous_evaluation_id: String,
    pub decision: String,
    pub actor_id: String,
    pub decided_at_ms: i64,
    #[serde(default)]
    pub note: Option<String>,
    pub approval_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardEvaluateRequestV1_1 {
    pub schema_version: String,
    pub request_id: String,
    pub authorization_evaluation_id: String,
    pub action_id: String,
    pub action_kind: String,
    pub verb: String,
    pub subject: SubjectV1_1,
    pub target_scope: String,
    pub resources: Vec<String>,
    pub resource_count: u64,
    pub policy_digest: String,
    pub intent_digest: String,
    pub action_deadline_ms: i64,
    pub isolation_requirements: IsolationRequirementsV1_1,
    #[serde(default)]
    pub approval_resolution: Option<ApprovalResolutionV1_1>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl GuardEvaluateRequestV1_1 {
    pub(crate) fn validate_structured_fields(&self) -> Result<(), WireValidationError> {
        let subject = &self.subject;
        validate_non_empty_wire_field(&subject.canonical_key, MAX_WIRE_STR_LEN)?;
        for value in [
            &subject.invocation_id,
            &subject.attempt_id,
            &subject.replay_worker_id,
            &subject.agent_id,
            &subject.mission_id,
            &subject.role_id,
            &subject.data_workspace_id,
            &subject.data_workspace_slug,
        ]
        .into_iter()
        .flatten()
        {
            validate_non_empty_wire_field(value, MAX_WIRE_STR_LEN)?;
        }
        if let Some(raw_id) = subject.data_workspace_id.as_deref()
            && (raw_id.trim() != raw_id
                || uuid::Uuid::parse_str(raw_id)
                    .ok()
                    .is_none_or(|id| id.is_nil() || id.to_string() != raw_id))
        {
            return Err(WireValidationError::InvalidRequest(
                "subject.data_workspace_id must be a canonical non-nil UUID without whitespace",
            ));
        }
        if let Some(raw_slug) = subject.data_workspace_slug.as_deref() {
            let valid_slug = raw_slug.trim() == raw_slug
                && !raw_slug.is_empty()
                && raw_slug.len() <= 63
                && raw_slug
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && raw_slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid_slug {
                return Err(WireValidationError::InvalidRequest(
                    "subject.data_workspace_slug must match ^[a-z0-9][a-z0-9-]{0,62}$ without whitespace",
                ));
            }
        }
        if subject.role_version == Some(0) {
            return Err(WireValidationError::InvalidRequest(
                "role_version must be positive",
            ));
        }
        for value in &self.resources {
            validate_non_empty_wire_field(value, MAX_ATTRIBUTE_VALUE_LEN)?;
        }
        if self
            .isolation_requirements
            .required_capabilities
            .iter()
            .any(|capability| {
                !matches!(
                    capability.as_str(),
                    "filesystem_write_scoping"
                        | "forbidden_paths_read_deny"
                        | "network_egress_proxy_only"
                        | "clean_environment"
                        | "subprocess_inheritance"
                )
            })
        {
            return Err(WireValidationError::InvalidRequest(
                "unknown isolation capability",
            ));
        }
        if self
            .approval_resolution
            .as_ref()
            .and_then(|approval| approval.note.as_ref())
            .is_some_and(|note| note.len() > MAX_WIRE_STR_LEN)
        {
            return Err(WireValidationError::InvalidRequest(
                "approval note exceeds its field limit",
            ));
        }
        if self.attributes.keys().any(|key| {
            matches!(
                key.as_str(),
                "subject"
                    | "subject_kind"
                    | "canonical_key"
                    | "principal_id"
                    | "cause_ref"
                    | "invocation_id"
                    | "attempt_id"
                    | "replay_worker_id"
                    | "agent_id"
                    | "mission_id"
                    | "role_id"
                    | "role_version"
            )
        }) {
            return Err(WireValidationError::InvalidRequest(
                "subject identity belongs in the structured subject",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonEntryV1_1 {
    pub code: String,
    pub message: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardEvaluateResponseV1_1 {
    pub schema_version: String,
    pub request_id: String,
    pub authorization_evaluation_id: String,
    pub decision: WireGuardDecision,
    pub evaluation_id: String,
    pub policy_version: String,
    pub policy_revision: u64,
    pub reason_code: String,
    pub reason_message: String,
    pub reasons: Vec<ReasonEntryV1_1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub constraints: Vec<GuardConstraintV1>,
    pub audit_ref: String,
    pub request_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalEvaluatePayloadV1_1<'a> {
    schema_version: &'a str,
    request_id: &'a str,
    authorization_evaluation_id: &'a str,
    decision: WireGuardDecision,
    evaluation_id: &'a str,
    policy_version: &'a str,
    policy_revision: u64,
    reason_code: &'a str,
    reason_message: &'a str,
    reasons: &'a [ReasonEntryV1_1],
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
    constraints: &'a [GuardConstraintV1],
    audit_ref: &'a str,
    request_hash: &'a str,
}

impl GuardEvaluateResponseV1_1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalEvaluatePayloadV1_1 {
            schema_version: &self.schema_version,
            request_id: &self.request_id,
            authorization_evaluation_id: &self.authorization_evaluation_id,
            decision: self.decision,
            evaluation_id: &self.evaluation_id,
            policy_version: &self.policy_version,
            policy_revision: self.policy_revision,
            reason_code: &self.reason_code,
            reason_message: &self.reason_message,
            reasons: &self.reasons,
            expires_at_ms: self.expires_at_ms,
            constraints: &self.constraints,
            audit_ref: &self.audit_ref,
            request_hash: &self.request_hash,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_EVALUATE_RESPONSE_V1_1,
            &bytes,
        )?);
        Ok(())
    }
}

/// `POST /v1/revocations` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardRevocationRequestV1 {
    pub schema_version: String,
    pub request_id: String,
    pub revocation_id: String,
    pub subject_kind: String,
    pub subject_key: String,
    pub scope: String,
    #[serde(default)]
    pub project_id: Option<String>,
    pub reason: String,
    pub revision: u64,
    pub actor_id: String,
}

/// `POST /v1/revocations` & `GET /v1/revocations/{revocation_id}` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardRevocationResponseV1 {
    pub schema_version: String,
    pub request_id: String,
    pub revocation_id: String,
    pub remote_ref: String,
    pub status: String,
    pub subject_kind: String,
    pub subject_key: String,
    pub scope: String,
    pub project_id: Option<String>,
    pub reason: String,
    pub revision: u64,
    pub revoked_at_ms: i64,
    pub audit_ref: String,
    /// Explicitly `"unavailable"` ONLY when durable audit storage was unavailable
    /// while the revocation was activated in-memory and queued for catch-up
    /// (`AGENTS.md` revocation-under-audit-outage invariant). Omitted when audit
    /// committed durably to preserve strict Unleash closed wire compatibility.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_audit_unavailable"
    )]
    pub audit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

fn deserialize_optional_audit_unavailable<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value != "unavailable" {
        return Err(serde::de::Error::custom(
            "revocation response field `audit` may only be \"unavailable\" when present",
        ));
    }
    Ok(Some(value))
}

#[derive(Serialize)]
struct CanonicalRevocationPayload<'a> {
    schema_version: &'a str,
    request_id: &'a str,
    revocation_id: &'a str,
    remote_ref: &'a str,
    status: &'a str,
    subject_kind: &'a str,
    subject_key: &'a str,
    scope: &'a str,
    project_id: &'a Option<String>,
    reason: &'a str,
    revision: u64,
    revoked_at_ms: i64,
    audit_ref: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit: Option<&'a str>,
}

impl GuardRevocationResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        if let Some(audit) = self.audit.as_deref()
            && audit != "unavailable"
        {
            anyhow::bail!(
                "revocation response field `audit` may only be \"unavailable\" when present"
            );
        }
        jcs::guard_canonical_bytes(&CanonicalRevocationPayload {
            schema_version: &self.schema_version,
            request_id: &self.request_id,
            revocation_id: &self.revocation_id,
            remote_ref: &self.remote_ref,
            status: &self.status,
            subject_kind: &self.subject_kind,
            subject_key: &self.subject_key,
            scope: &self.scope,
            project_id: &self.project_id,
            reason: &self.reason,
            revision: self.revision,
            revoked_at_ms: self.revoked_at_ms,
            audit_ref: &self.audit_ref,
            audit: self.audit.as_deref(),
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_REVOCATION_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// `GET /v1/policy/summary` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardPolicySummaryResponseV1 {
    pub schema_version: String,
    pub policy_version: String,
    pub policy_revision: u64,
    pub policy_digest: String,
    pub profile: String,
    pub remote_write_supported: bool,
    pub external_admin_url: Option<String>,
    pub summary: String,
    pub jev_enabled: bool,
    pub active_revocations_count: u64,
    pub checked_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalPolicySummaryPayload<'a> {
    schema_version: &'a str,
    policy_version: &'a str,
    policy_revision: u64,
    policy_digest: &'a str,
    profile: &'a str,
    remote_write_supported: bool,
    external_admin_url: &'a Option<String>,
    summary: &'a str,
    jev_enabled: bool,
    active_revocations_count: u64,
    checked_at_ms: i64,
}

impl GuardPolicySummaryResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalPolicySummaryPayload {
            schema_version: &self.schema_version,
            policy_version: &self.policy_version,
            policy_revision: self.policy_revision,
            policy_digest: &self.policy_digest,
            profile: &self.profile,
            remote_write_supported: self.remote_write_supported,
            external_admin_url: &self.external_admin_url,
            summary: &self.summary,
            jev_enabled: self.jev_enabled,
            active_revocations_count: self.active_revocations_count,
            checked_at_ms: self.checked_at_ms,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_POLICY_SUMMARY_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// `GET /v1/audit/{audit_ref}` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardAuditReferenceResponseV1 {
    pub schema_version: String,
    pub audit_id: String,
    pub kind: String,
    pub status: String,
    pub observed_at_ms: i64,
    pub audit_seq: i64,
    pub audit_hash: String,
    pub request_id: String,
    pub evaluation_id: Option<String>,
    pub revocation_id: Option<String>,
    pub request_hash: String,
    pub decision: Option<WireGuardDecision>,
    pub reason_code: Option<String>,
    pub policy_version: Option<String>,
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
}

#[derive(Serialize)]
struct CanonicalAuditReferencePayload<'a> {
    schema_version: &'a str,
    audit_id: &'a str,
    kind: &'a str,
    status: &'a str,
    observed_at_ms: i64,
    audit_seq: i64,
    audit_hash: &'a str,
    request_id: &'a str,
    evaluation_id: &'a Option<String>,
    revocation_id: &'a Option<String>,
    request_hash: &'a str,
    decision: Option<WireGuardDecision>,
    reason_code: &'a Option<String>,
    policy_version: &'a Option<String>,
    expires_at_ms: Option<i64>,
}

impl GuardAuditReferenceResponseV1 {
    pub fn canonical_signing_bytes(&self) -> anyhow::Result<Vec<u8>> {
        jcs::guard_canonical_bytes(&CanonicalAuditReferencePayload {
            schema_version: &self.schema_version,
            audit_id: &self.audit_id,
            kind: &self.kind,
            status: &self.status,
            observed_at_ms: self.observed_at_ms,
            audit_seq: self.audit_seq,
            audit_hash: &self.audit_hash,
            request_id: &self.request_id,
            evaluation_id: &self.evaluation_id,
            revocation_id: &self.revocation_id,
            request_hash: &self.request_hash,
            decision: self.decision,
            reason_code: &self.reason_code,
            policy_version: &self.policy_version,
            expires_at_ms: self.expires_at_ms,
        })
    }

    pub fn sign_hmac(&mut self, key: &[u8]) -> anyhow::Result<()> {
        let bytes = self.canonical_signing_bytes()?;
        self.signature_sha256 = Some(jcs::hmac_sha256_hex_with_domain(
            key,
            DOMAIN_AUDIT_RESPONSE_V1,
            &bytes,
        )?);
        Ok(())
    }
}

/// Validation refusal classification mapped cleanly to closed HTTP error codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireValidationError {
    InvalidRequest(&'static str),
    SecretRejected(&'static str),
    UnsupportedContract,
    InvalidDeadline(&'static str),
}

/// Unicode bidirectional formatting controls (Trojan Source / visual audit spoofing):
/// - `U+061C` (Arabic Letter Mark)
/// - `U+200E..=U+200F` (LRM, RLM)
/// - `U+202A..=U+202E` (LRE, RLE, PDF, LRO, RLO)
/// - `U+2066..=U+2069` (LRI, RLI, FSI, PDI)
pub fn is_forbidden_bidi_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn validate_non_empty_wire_field(
    value: &str,
    max_len: usize,
) -> Result<(), WireValidationError> {
    if value.trim().is_empty() {
        return Err(WireValidationError::InvalidRequest(
            "required wire field is empty",
        ));
    }
    if value.len() > max_len {
        return Err(WireValidationError::InvalidRequest(
            "wire field exceeds maximum byte length",
        ));
    }
    if value
        .chars()
        .any(|c| c.is_control() || is_forbidden_bidi_char(c))
    {
        return Err(WireValidationError::InvalidRequest(
            "control or bidi formatting characters are forbidden in wire fields",
        ));
    }
    Ok(())
}

pub fn validate_contract_schema(schema_version: &str) -> Result<(), WireValidationError> {
    if matches!(schema_version, CONTRACT_V1 | CONTRACT_V1_1) {
        Ok(())
    } else {
        Err(WireValidationError::UnsupportedContract)
    }
}

fn split_identifier_tokens(key: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = key.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev = idx.checked_sub(1).and_then(|i| chars.get(i)).copied();
        let next = chars.get(idx + 1).copied();
        let camel_boundary = if ch.is_ascii_uppercase() {
            prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit())
                || (prev.is_some_and(|p| p.is_ascii_uppercase())
                    && next.is_some_and(|n| n.is_ascii_lowercase()))
        } else {
            false
        };
        if camel_boundary && !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn is_forbidden_attribute_key(key: &str) -> bool {
    let tokens = split_identifier_tokens(key);
    if tokens.is_empty() {
        return false;
    }
    if tokens.iter().any(|tok| {
        matches!(
            tok.as_str(),
            "secret"
                | "secrets"
                | "password"
                | "passwd"
                | "passphrase"
                | "pwd"
                | "token"
                | "tokens"
                | "bearer"
                | "jwt"
                | "oauth"
                | "authorization"
                | "cookie"
                | "cookies"
                | "credential"
                | "credentials"
                | "apikey"
        )
    }) {
        return true;
    }
    if tokens.len() == 1 && tokens[0] == "auth" {
        return true;
    }
    tokens.windows(2).any(|pair| {
        let (left, right) = (pair[0].as_str(), pair[1].as_str());
        (right == "key"
            && matches!(
                left,
                "api"
                    | "private"
                    | "signing"
                    | "hmac"
                    | "encryption"
                    | "master"
                    | "access"
                    | "secret"
                    | "ssh"
                    | "auth"
            ))
            || matches!(
                (left, right),
                ("auth", "header") | ("bearer" | "o", "auth") | ("set", "cookie")
            )
    })
}

fn has_token_marker(haystack: &str, prefix: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack.get(search_from..).and_then(|s| s.find(prefix)) {
        let abs_idx = search_from + rel_idx;
        let boundary_ok = abs_idx == 0
            || haystack
                .as_bytes()
                .get(abs_idx - 1)
                .is_some_and(|b| !b.is_ascii_alphanumeric());
        if boundary_ok {
            return true;
        }
        search_from = abs_idx + prefix.len();
    }
    false
}

fn has_auth_scheme_marker(lower_haystack: &str, scheme: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel_idx) = lower_haystack
        .get(search_from..)
        .and_then(|s| s.find(scheme))
    {
        let abs_idx = search_from + rel_idx;
        let before_ok = abs_idx == 0
            || lower_haystack
                .as_bytes()
                .get(abs_idx - 1)
                .is_some_and(|b| !b.is_ascii_alphanumeric());
        let after_idx = abs_idx + scheme.len();
        let after_ok = lower_haystack
            .as_bytes()
            .get(after_idx)
            .is_some_and(u8::is_ascii_whitespace);
        if before_ok && after_ok {
            return true;
        }
        search_from = after_idx;
    }
    false
}

fn has_key_value_secret_marker(value: &str) -> bool {
    for (idx, ch) in value.char_indices() {
        if ch != '=' && ch != ':' {
            continue;
        }
        let Some(before) = value.get(..idx) else {
            continue;
        };
        let trimmed_before = before.trim_end_matches([' ', '\t', '"', '\'']);
        let start = trimmed_before
            .char_indices()
            .rfind(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .map_or(0, |(pos, c)| pos + c.len_utf8());
        if let Some(candidate) = trimmed_before.get(start..)
            && !candidate.is_empty()
            && is_forbidden_attribute_key(candidate)
        {
            return true;
        }
    }
    false
}

fn has_embedded_url_userinfo(value: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel) = value.get(search_from..).and_then(|s| s.find("://")) {
        let after = search_from + rel + 3;
        if let Some(rest) = value.get(after..) {
            let authority_end = rest
                .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
                .unwrap_or(rest.len());
            if let Some(auth) = rest.get(..authority_end)
                && auth.contains('@')
            {
                return true;
            }
        }
        search_from = after;
    }
    false
}

fn inspect_json_value_for_secrets(val: &Value, depth: usize) -> Result<(), WireValidationError> {
    if depth > MAX_JSON_INSPECT_DEPTH {
        return Err(WireValidationError::SecretRejected(
            "nested JSON inspection depth exceeded",
        ));
    }
    match val {
        Value::String(s) => check_no_sensitive_text_inner(s, depth + 1),
        Value::Array(items) => {
            for item in items {
                inspect_json_value_for_secrets(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_attribute_key(k) {
                    return Err(WireValidationError::SecretRejected(
                        "forbidden secret key detected in nested JSON",
                    ));
                }
                check_no_sensitive_text_inner(k, depth + 1)?;
                inspect_json_value_for_secrets(v, depth + 1)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn check_no_sensitive_text_inner(value: &str, depth: usize) -> Result<(), WireValidationError> {
    if value.len() > MAX_ATTRIBUTE_VALUE_LEN {
        return Err(WireValidationError::InvalidRequest(
            "field value exceeds maximum allowed byte length",
        ));
    }
    if value
        .chars()
        .any(|c| (c.is_control() && c != '\t') || is_forbidden_bidi_char(c))
    {
        return Err(WireValidationError::InvalidRequest(
            "forbidden control or bidi character detected",
        ));
    }
    if has_embedded_url_userinfo(value) {
        return Err(WireValidationError::SecretRejected(
            "embedded URL credentials are forbidden",
        ));
    }
    let lower = value.to_ascii_lowercase();
    let has_sensitive_marker = has_auth_scheme_marker(&lower, "bearer")
        || has_auth_scheme_marker(&lower, "basic")
        || lower.contains("-----begin ")
        || lower.contains("unleash_dev_")
        || lower.contains("raw_secret")
        || lower.contains("os-secret:")
        || has_key_value_secret_marker(value)
        || has_token_marker(&lower, "sk-")
        || has_token_marker(&lower, "ghp_")
        || has_token_marker(&lower, "gho_")
        || has_token_marker(&lower, "ghu_")
        || has_token_marker(&lower, "ghs_")
        || has_token_marker(&lower, "ghr_")
        || has_token_marker(&lower, "github_pat_")
        || has_token_marker(&lower, "xoxb-")
        || has_token_marker(&lower, "xoxp-")
        || has_token_marker(&lower, "xoxa-")
        || has_token_marker(value, "AKIA")
        || has_token_marker(value, "AIza");
    if has_sensitive_marker {
        return Err(WireValidationError::SecretRejected(
            "secret material or credential marker detected in request",
        ));
    }
    let trimmed = value.trim();
    if depth <= MAX_JSON_INSPECT_DEPTH
        && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        inspect_json_value_for_secrets(&parsed, depth + 1)?;
    }
    Ok(())
}

/// Check text against Unleash-parity secret rules AND AI-Guard's configured `Redactor`.
pub fn check_no_sensitive_text(
    value: &str,
    redactor: &crate::redaction::Redactor,
) -> Result<(), WireValidationError> {
    check_no_sensitive_text_inner(value, 0)?;
    if redactor.text(value) != value {
        return Err(WireValidationError::SecretRejected(
            "sensitive literal detected by gateway redactor",
        ));
    }
    Ok(())
}

/// Inspect every incoming string before using an identifier in a reply or audit projection.
pub(crate) fn check_document_text(
    value: &Value,
    redactor: &crate::redaction::Redactor,
) -> Result<(), WireValidationError> {
    match value {
        Value::String(text) => check_no_sensitive_text(text, redactor),
        Value::Array(values) => values
            .iter()
            .try_for_each(|v| check_document_text(v, redactor)),
        Value::Object(object) => object
            .values()
            .try_for_each(|v| check_document_text(v, redactor)),
        _ => Ok(()),
    }
}

/// Keep a receipt usable when its prefix and a valid identifier exceed the wire limit.
pub(crate) fn bounded_revocation_ref(remote_ref: String) -> String {
    if remote_ref.len() <= MAX_WIRE_STR_LEN {
        return remote_ref;
    }
    use sha2::{Digest, Sha256};
    format!(
        "aig-sha256-{}",
        hex::encode(Sha256::digest(remote_ref.as_bytes()))
    )
}

pub fn validate_attributes(
    attributes: &BTreeMap<String, String>,
    redactor: &crate::redaction::Redactor,
) -> Result<(), WireValidationError> {
    if attributes.len() > MAX_ATTRIBUTE_COUNT {
        return Err(WireValidationError::InvalidRequest(
            "attributes count exceeds maximum limit (64)",
        ));
    }
    for (key, value) in attributes {
        if matches!(key.as_str(), "tenant" | "tenant_id" | "credential_role") {
            return Err(WireValidationError::InvalidRequest(
                "tenant and gateway role are established by authentication",
            ));
        }
        if key.trim().is_empty()
            || key.len() > MAX_ATTRIBUTE_KEY_LEN
            || key
                .chars()
                .any(|c| c.is_control() || is_forbidden_bidi_char(c))
        {
            return Err(WireValidationError::InvalidRequest(
                "attribute key is empty, too long, or contains control/bidi characters",
            ));
        }
        if is_forbidden_attribute_key(key) {
            return Err(WireValidationError::SecretRejected(
                "forbidden sensitive attribute key rejected",
            ));
        }
        check_no_sensitive_text(key, redactor)?;
        check_no_sensitive_text(value, redactor)?;
    }
    Ok(())
}

/// Validated subject kinds for `POST /v1/revocations`.
pub fn validate_revocation_subject(
    subject_kind: &str,
    subject_key: &str,
) -> Result<(), WireValidationError> {
    if subject_key
        .chars()
        .any(|c| c.is_control() || is_forbidden_bidi_char(c))
    {
        return Err(WireValidationError::InvalidRequest(
            "subject_key contains forbidden control or bidi characters",
        ));
    }
    let expected_prefix = match subject_kind {
        "agent" => "agent:",
        "invocation" => "invocation:",
        "replay_worker" => "replay_worker:",
        "principal" => "principal:",
        "role_version" => "role:",
        "skill_version" => "skill:",
        "control_plane" => "control_plane:",
        "mission" => "mission:",
        "data_workspace" => "data_workspace:",
        "tenant" => "tenant:",
        _ => {
            return Err(WireValidationError::InvalidRequest(
                "unsupported subject_kind for revocation",
            ));
        }
    };
    let rest =
        subject_key
            .strip_prefix(expected_prefix)
            .ok_or(WireValidationError::InvalidRequest(
                "subject_key prefix does not match subject_kind",
            ))?;
    if rest.trim().is_empty() {
        return Err(WireValidationError::InvalidRequest(
            "subject_key identifier suffix is empty",
        ));
    }
    if subject_kind == "data_workspace"
        && !uuid::Uuid::parse_str(rest)
            .ok()
            .is_some_and(|u| !u.is_nil() && u.to_string() == rest)
    {
        return Err(WireValidationError::InvalidRequest(
            "data_workspace subject_key must be data_workspace:<canonical-non-nil-uuid>",
        ));
    }
    if matches!(subject_kind, "role_version" | "skill_version") {
        let Some((id, ver)) = rest.rsplit_once('@') else {
            return Err(WireValidationError::InvalidRequest(
                "role_version/skill_version subject_key must follow <id>@<version>",
            ));
        };
        if id.trim().is_empty()
            || !ver
                .parse::<u64>()
                .is_ok_and(|version| version.to_string() == ver)
        {
            return Err(WireValidationError::InvalidRequest(
                "invalid versioned subject_key",
            ));
        }
    }
    Ok(())
}

/// Sanitize a response text string so it contains no secrets, no control chars, and fits `<= 512` bytes.
pub fn sanitize_response_text(raw: &str, redactor: &crate::redaction::Redactor) -> String {
    let masked = redactor.text(raw);
    let cleaned: String = masked
        .chars()
        .map(|c| {
            if c.is_control() || is_forbidden_bidi_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    if cleaned.len() <= MAX_WIRE_STR_LEN {
        return cleaned;
    }
    let mut end = MAX_WIRE_STR_LEN;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}
