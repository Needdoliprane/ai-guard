//! Owned supervised reservation (`broker_reservation_owned_v1`).
//!
//! Decided by the maintainer on 29 November 2026 for G05/E3 in owned mode:
//! one dedicated owned operation, authenticated by the broker subject, admits
//! a supervised reservation for the tenant of the authenticated source. In a
//! single Store transaction under the source epoch it revalidates the broker
//! subject and its grant, applies the execution decision and commits quota and
//! attribution together. The presence profile (`broker_supervision_owned_v2`)
//! keeps its seven operations. The route belongs to the closed owned
//! execution set (`broker_execution_owned_v1`, native-session lot), whose
//! handler calls the Store body of this lot; nothing here registers a route.
//!
//! Nothing here authenticates, opens a Store or performs I/O. A request names
//! the subject its broker expects to be engaged; the control plane rebuilds
//! the real subject in the transaction and refuses any difference. The
//! attribution in a result is a copy of the durable event, never a proof: a
//! deserialized value grants no permission for a later operation.
//!
//! Commitments use `crate::control::content_hash` with a domain distinct from
//! every other purpose. The request hash is the operation's input hash in
//! `worker_mutations`; its receipt identifies the event by sequence and hash.
//! A replay with the same operation identity and the same request returns the
//! same receipt; any divergence is a conflict.
use super::owned_supervision::{
    OwnedBrokerSubjectV2, OwnedChecked, OwnedSourceFormatV2, OwnedSupervisionErrorCodeV2 as Code,
};
use super::*;
use crate::control::{AdmissionResultV1, SupervisedAdmissionV1, content_hash};

pub const OWNED_RESERVATION_PROFILE_V1: &str = "broker_reservation_owned_v1";
pub const OWNED_RESERVATION_VERSION_V1: u32 = 1;
/// Request bound of the execution-set member. The Store also bounds the
/// complete typed input (request and subject) to 64 KiB before any write.
pub const MAX_OWNED_RESERVATION_REQUEST_BYTES: usize = 64 * 1024 + 4 * 1024;
pub const MAX_OWNED_RESERVATION_RESULT_BYTES: usize = 512 * 1024;

const REQUEST_DOMAIN: &str = "ai-guard:broker-reservation-owned:v1:request";
const ATTRIBUTION_DOMAIN: &str = "ai-guard:broker-reservation-owned:v1:attribution";
const SETTLEMENT_DOMAIN: &str = "ai-guard:broker-reservation-owned:v1:settlement";
pub const OWNED_SETTLEMENT_VERSION_V1: u32 = 1;

fn check(ok: bool, code: Code) -> OwnedChecked<()> {
    if ok { Ok(()) } else { Err(code) }
}

fn uuid_field(value: &str) -> OwnedChecked<()> {
    registry_uuid(value).map_err(|_| Code::InvalidRequest)
}

/// Closed refusals of the owned reservation rail (the reservation, its worker
/// transitions and its first claim), distinct from the shared owned proof
/// codes. The execution-set handler maps each one to its own code;
/// none of them commits anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedReservationRefusalV1 {
    /// The request names another subject (broker, incarnation, tenant, grant).
    IdentityMismatch,
    /// This operation identity already holds other content.
    OperationConflict,
    /// The session or the decision request already holds a worker, or the
    /// worker's state or rail does not admit the step: a worker of another
    /// rail, or an owned reservation closed since it was reserved.
    StateConflict,
    /// The Session grant ended or its initiator lost `LaunchSession`.
    LaunchClosed,
    /// The launch authority is not granted to this broker for its runtime, or
    /// an owned worker is presented by another broker or incarnation.
    Forbidden,
    /// The execution authority (`lease.active`) is not live.
    SupervisionInactive,
    /// The source format is not admitted by the profile.
    FormatNotAdmitted,
    /// An explicitly selected execution capability is no longer offered.
    CapabilityUnavailable,
    /// The request or its durable decision receipt does not match.
    InvalidRequest,
}

/// Subject the presenting broker expects to be engaged: its journal pins.
/// The binding revision is not pinned, so a renewed binding of the same
/// broker, incarnation and grant replays the same operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedReservationSubjectV1 {
    pub installation_id: String,
    pub closure_id: String,
    pub tenant_id: String,
    pub control_namespace_uuid: String,
    pub source_id: String,
    pub source_format: u32,
    pub broker_id: String,
    pub incarnation_id: String,
    pub credential_id: String,
    pub grant_revision: u64,
}

impl OwnedReservationSubjectV1 {
    pub fn validate(&self) -> OwnedChecked<()> {
        crate::tenancy::validate_tenant_id(&self.tenant_id).map_err(|_| Code::InvalidRequest)?;
        for id in [
            &self.installation_id,
            &self.closure_id,
            &self.control_namespace_uuid,
            &self.source_id,
            &self.broker_id,
            &self.incarnation_id,
            &self.credential_id,
        ] {
            uuid_field(id)?;
        }
        check(
            OwnedSourceFormatV2::from_verified(self.source_format).is_some(),
            Code::MigrationRequired,
        )?;
        check(
            self.grant_revision > 0 && revision(self.grant_revision).is_ok(),
            Code::InvalidRequest,
        )
    }

    /// The pins of an engaged owned subject. The binding revision and the
    /// observed closure revision are not pins.
    pub fn from_engaged(subject: &OwnedBrokerSubjectV2) -> Self {
        Self {
            installation_id: subject.installation_id.clone(),
            closure_id: subject.closure_id.clone(),
            tenant_id: subject.tenant_id.clone(),
            control_namespace_uuid: subject.control_namespace_uuid.clone(),
            source_id: subject.source_id.clone(),
            source_format: subject.source_format,
            broker_id: subject.broker_id.clone(),
            incarnation_id: subject.incarnation_id.clone(),
            credential_id: subject.credential_id.clone(),
            grant_revision: subject.grant_revision,
        }
    }
}

/// Wire request. The operation is chosen by the server route, never by a
/// field; `profile` only lets a misdirected body fail closed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedSupervisedReservationRequestV1 {
    pub version: u32,
    pub profile: String,
    pub subject: OwnedReservationSubjectV1,
    pub admission: SupervisedAdmissionV1,
    /// Committed native launch operation whose material authorizes this
    /// reservation. Paired with `launch_material_hash`; required on the
    /// owned HTTP execution route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_operation_id: Option<uuid::Uuid>,
    /// Canonical `OwnedLaunchMaterialV1::material_hash` verified before start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_material_hash: Option<String>,
}

impl OwnedSupervisedReservationRequestV1 {
    pub fn validate(&self) -> OwnedChecked<()> {
        check(
            self.version == OWNED_RESERVATION_VERSION_V1
                && self.profile == OWNED_RESERVATION_PROFILE_V1,
            Code::ProtocolMismatch,
        )?;
        self.subject.validate()?;
        self.admission
            .validate()
            .map_err(|_| Code::InvalidRequest)?;
        check(
            self.launch_operation_id.is_some() == self.launch_material_hash.is_some(),
            Code::InvalidRequest,
        )?;
        if let Some(op_id) = self.launch_operation_id {
            check(!op_id.is_nil(), Code::InvalidRequest)?;
        }
        if let Some(hash) = &self.launch_material_hash {
            crate::control::hash(hash).map_err(|_| Code::InvalidRequest)?;
        }
        let admission = &self.admission.admission;
        // The nil UUID is a valid wire UUID elsewhere; never here.
        for id in [
            &admission.operation_id,
            &admission.decision_request.request_id,
            &admission.launch.session_id,
            &admission.launch.authority_id,
        ] {
            uuid_field(id)?;
        }
        // An owned broker cannot claim human approval: the approved phase
        // belongs to the nominative review path, never to this subject.
        check(
            !self.admission.admission.decision_request.human_approved
                && self
                    .admission
                    .admission
                    .decision_request
                    .approval_hash
                    .is_none(),
            Code::Forbidden,
        )
    }

    /// Input hash of the operation in `worker_mutations`. It covers the
    /// expected subject, so the same operation presented under another
    /// subject is a conflict rather than a replay.
    pub fn input_hash(&self) -> OwnedChecked<String> {
        self.validate()?;
        content_hash(REQUEST_DOMAIN, self).map_err(|_| Code::InvalidRequest)
    }

    pub fn operation_id(&self) -> &str {
        &self.admission.admission.operation_id
    }
}

/// Durable attribution of one owned reservation, written by the control plane
/// in the same event as the reservation. It links the tenant, namespace,
/// source, broker and incarnation to the operation, the worker, the attempt
/// and the runtime authority, with the revisions verified at commit and the
/// hash of the engaged request. A refusal (policy or quota) has no worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedReservationAttributionV1 {
    pub version: u32,
    pub profile: String,
    pub installation_id: String,
    pub closure_id: String,
    pub tenant_id: String,
    pub control_namespace_uuid: String,
    pub source_id: String,
    pub source_format: u32,
    pub broker_id: String,
    pub incarnation_id: String,
    pub credential_id: String,
    pub binding_revision: u64,
    pub grant_revision: u64,
    pub authority_id: String,
    pub runtime_kind: BrokerRuntimeKindV1,
    pub operation_id: String,
    pub session_id: String,
    /// The durable `security.decision` receipt the reservation applied.
    pub decision_receipt_seq: i64,
    pub decision_receipt_hash: String,
    pub session_grant_revision: u64,
    pub worker_id: Option<String>,
    pub attempt_id: Option<String>,
    pub request_hash: String,
    pub verified_at: String,
    /// Committed native launch operation bound to this reservation, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_operation_id: Option<String>,
    /// Canonical `OwnedLaunchMaterialV1::material_hash` bound at reservation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_material_hash: Option<String>,
    /// Committed E1 tenant egress policy digest active at reservation time when
    /// `launch.egress` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_tenant_policy_digest: Option<String>,
    /// Committed E1 session egress policy digest active at reservation time when
    /// `launch.egress` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_session_policy_digest: Option<String>,
}

impl OwnedReservationAttributionV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        require(
            self.version == OWNED_RESERVATION_VERSION_V1
                && self.profile == OWNED_RESERVATION_PROFILE_V1
                && OwnedSourceFormatV2::from_verified(self.source_format).is_some()
                && self.binding_revision > 0
                && self.grant_revision > 0
                && self.session_grant_revision > 0
                && self.runtime_kind != BrokerRuntimeKindV1::Kubernetes
                && self.worker_id.is_some() == self.attempt_id.is_some()
                && self.launch_operation_id.is_some() == self.launch_material_hash.is_some()
                && self.egress_tenant_policy_digest.is_some()
                    == self.egress_session_policy_digest.is_some(),
        )?;
        crate::tenancy::validate_tenant_id(&self.tenant_id)?;
        for id in [
            &self.installation_id,
            &self.closure_id,
            &self.control_namespace_uuid,
            &self.source_id,
            &self.broker_id,
            &self.incarnation_id,
            &self.credential_id,
            &self.operation_id,
            &self.session_id,
        ] {
            registry_uuid(id)?;
        }
        for id in self
            .worker_id
            .iter()
            .chain(self.attempt_id.iter())
            .chain(self.launch_operation_id.iter())
        {
            registry_uuid(id)?;
        }
        for digest in self
            .launch_material_hash
            .iter()
            .chain(self.egress_tenant_policy_digest.iter())
            .chain(self.egress_session_policy_digest.iter())
        {
            crate::control::hash(digest)?;
        }
        for value in [
            self.binding_revision,
            self.grant_revision,
            self.session_grant_revision,
        ] {
            revision(value)?;
        }
        require(self.decision_receipt_seq > 0)?;
        crate::control::hash(&self.decision_receipt_hash)?;
        BrokerAuthorityV1 {
            authority_id: self.authority_id.clone(),
            runtime_kind: self.runtime_kind,
        }
        .validate()?;
        require(
            self.request_hash.len() == 64
                && self
                    .request_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        )?;
        let at = parse_time(&self.verified_at)?;
        require(format_time(at) == self.verified_at)
    }

    /// The subject this attribution engaged, for comparison with a request.
    pub fn subject(&self) -> OwnedReservationSubjectV1 {
        OwnedReservationSubjectV1 {
            installation_id: self.installation_id.clone(),
            closure_id: self.closure_id.clone(),
            tenant_id: self.tenant_id.clone(),
            control_namespace_uuid: self.control_namespace_uuid.clone(),
            source_id: self.source_id.clone(),
            source_format: self.source_format,
            broker_id: self.broker_id.clone(),
            incarnation_id: self.incarnation_id.clone(),
            credential_id: self.credential_id.clone(),
            grant_revision: self.grant_revision,
        }
    }

    /// Descriptive digest of the attribution, for evidence comparison only.
    pub fn digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        content_hash(ATTRIBUTION_DOMAIN, self)
    }
}

/// The owned SQLite source formats on which this rail reserves, transitions,
/// settles and claims an owned worker: SQLite 15 and native SQLite 16.
/// SQLite 14 leaves the product (decision of 29 November 2026) and is refused
/// fail-closed.
pub fn admits_sqlite_reservation(format: OwnedSourceFormatV2) -> bool {
    matches!(
        format,
        OwnedSourceFormatV2::Format15 | OwnedSourceFormatV2::Format16
    )
}

/// What the presenter states about the runtime object of a never-claimed
/// worker when it settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnedSettlementEvidenceV1 {
    /// No runtime object of this attempt exists.
    Absent,
    /// The runtime object of this attempt's durable creation was removed.
    Removed,
}

/// Provenance of that evidence: seen by the presenter in the runtime, or
/// only stated by it. Neither is verified by the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnedSettlementProvenanceV1 {
    Declared,
    Observed,
}

/// Settlement of an owned worker whose start was never claimed (H2): its
/// quota is released into `cancelled`, nothing is created or started. The
/// operation identity is the mutation identity in `worker_mutations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedSettlementRequestV1 {
    pub version: u32,
    pub operation_id: String,
    pub worker_id: String,
    pub attempt_id: String,
    pub expected_revision: u64,
    pub evidence: OwnedSettlementEvidenceV1,
    pub provenance: OwnedSettlementProvenanceV1,
    /// Time of the observation or statement, as the presenter gives it.
    pub observed_at: String,
}

impl OwnedSettlementRequestV1 {
    pub fn validate(&self) -> OwnedChecked<()> {
        check(
            self.version == OWNED_SETTLEMENT_VERSION_V1
                && self.expected_revision > 0
                && parse_time(&self.observed_at).is_ok(),
            Code::InvalidRequest,
        )?;
        for id in [&self.operation_id, &self.worker_id, &self.attempt_id] {
            uuid_field(id)?;
        }
        Ok(())
    }
}

/// Who presented a settlement, recorded by the control plane with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnedSettlementPresenterV1 {
    /// The attributed broker incarnation, authenticated in the transaction.
    Broker {
        broker_id: String,
        incarnation_id: String,
    },
    /// The revocation of the attributed broker, in its own transaction: its
    /// operation and event. It settles only a reserved worker, which has no
    /// runtime object, with `absent` evidence `declared` by the revocation.
    Revocation {
        operation_id: String,
        event_seq: i64,
    },
    /// A nominative local operator holding `SettleExecution` in the tenant,
    /// revalidated in the transaction, for a worker whose attributed
    /// incarnation can no longer present (its broker is revoked or a later
    /// grant names another incarnation). Its evidence is `declared`.
    Operator {
        principal: crate::identity::PrincipalRefV1,
        capability: crate::identity::HumanCapabilityV1,
    },
}

/// The durable settlement input: the request and its recorded presenter.
/// Its hash covers both, so the same request from another presenter is
/// another input under the same operation identity, hence a conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedSettlementV1 {
    pub request: OwnedSettlementRequestV1,
    pub presenter: OwnedSettlementPresenterV1,
}

impl OwnedSettlementV1 {
    pub fn input_hash(&self) -> anyhow::Result<String> {
        content_hash(SETTLEMENT_DOMAIN, self)
    }
}

/// Positive result: the exact supervised admission result, whose receipt is
/// the durable event (sequence and hash) of this operation, and the copy of
/// its durable attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedSupervisedReservationResultV1 {
    pub version: u32,
    pub profile: String,
    pub admission: AdmissionResultV1,
    pub attribution: OwnedReservationAttributionV1,
}

impl OwnedSupervisedReservationResultV1 {
    /// Publisher-side check of a decoded result against its request: the
    /// receipt must name this operation and request hash, and the
    /// attribution must engage the requested subject.
    pub fn verify_for(&self, request: &OwnedSupervisedReservationRequestV1) -> OwnedChecked<()> {
        let input_hash = request.input_hash()?;
        check(
            self.version == OWNED_RESERVATION_VERSION_V1
                && self.profile == OWNED_RESERVATION_PROFILE_V1,
            Code::ProtocolMismatch,
        )?;
        self.attribution
            .validate()
            .map_err(|_| Code::ProtocolMismatch)?;
        let receipt = &self.admission.receipt;
        check(
            receipt.operation_id == request.operation_id()
                && receipt.input_hash == input_hash
                && receipt.audit_seq > 0
                && crate::control::hash(&receipt.audit_hash).is_ok()
                && self.attribution.request_hash == input_hash
                && self.attribution.operation_id == request.operation_id()
                && self.attribution.subject() == request.subject
                && self.attribution.session_id == request.admission.admission.launch.session_id
                && self.attribution.authority_id == request.admission.admission.launch.authority_id
                && self.attribution.runtime_kind
                    == BrokerRuntimeKindV1::for_launch(
                        request.admission.admission.launch.runtime_kind,
                    )
                && self.attribution.decision_receipt_seq
                    == request.admission.admission.receipt.audit_seq
                && self.attribution.decision_receipt_hash
                    == request.admission.admission.receipt.audit_hash
                && request.launch_operation_id.is_none_or(|op| {
                    self.attribution.launch_operation_id.as_deref() == Some(op.to_string().as_str())
                        && self.attribution.launch_material_hash == request.launch_material_hash
                })
                && (request.admission.admission.launch.egress.is_some()
                    || (self.attribution.egress_tenant_policy_digest.is_none()
                        && self.attribution.egress_session_policy_digest.is_none())),
            Code::ProtocolMismatch,
        )?;
        match (&self.admission.worker, self.admission.refusal) {
            (Some(worker), None) => check(
                self.attribution.worker_id.as_deref() == Some(worker.worker_id.as_str())
                    && self.attribution.attempt_id.as_deref()
                        == Some(worker.attempt.attempt_id.as_str())
                    && worker.admission_operation_id == request.operation_id()
                    && (request.admission.admission.launch.egress.is_none()
                        || (self.attribution.egress_tenant_policy_digest.is_some()
                            && self.attribution.egress_session_policy_digest.is_some())),
                Code::ProtocolMismatch,
            ),
            (None, Some(_)) => check(
                self.attribution.worker_id.is_none() && self.attribution.attempt_id.is_none(),
                Code::ProtocolMismatch,
            ),
            _ => Err(Code::ProtocolMismatch),
        }
    }
}

#[cfg(test)]
#[path = "owned_reservation_tests.rs"]
mod tests;
