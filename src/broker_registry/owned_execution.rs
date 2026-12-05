//! Closed contract of the owned broker-execution profile
//! [`OWNED_EXECUTION_PROFILE_V1`] (coordination decision D1 of 29 November
//! 2026). It is distinct from `broker_supervision_owned_v2`: presence keeps its
//! seven operations, and any new execution operation needs a new profile
//! version here, never an implicit extension of the presence profile.
//!
//! The same owned broker binding authenticates both profiles. Nothing in this
//! module authenticates, authorizes, opens a Store, reads a file or performs
//! I/O. A classified target grants no permission: the control transport gate
//! still authenticates the bearer, and each member revalidates the engaged
//! broker subject inside its own checked transaction. The operation and the
//! identifiers it acts on are chosen by the exact server route, never by a
//! request field, a query or a header.
//!
//! The members cover the whole native session chain: launch discovery and
//! material, the initial decision and the supervised reservation, the worker
//! transitions, Arms and start claims, the import, verification and export
//! helpers, the broker-observed execution events and the provider activity.
//! A member without a wired Store operation answers the closed
//! [`OwnedExecutionErrorCodeV1::OperationNotAvailable`] refusal; it never
//! falls back to another profile or to a legacy route.
pub(crate) mod conversation;

use super::owned_supervision::{OwnedRemoteFailureV2, OwnedRetryClassV2};
use super::owned_supervision::{OwnedSupervisionErrorCodeV2, classify_remote_failure};
use serde_json::Value;
use uuid::Uuid;

pub const OWNED_EXECUTION_PROFILE_V1: &str = "broker_execution_owned_v1";
pub const OWNED_EXECUTION_VERSION_V1: u32 = 1;

/// Gateway-root prefix of every member, after the relay removed `/control`.
const GATEWAY_PREFIX: &str = "/api/v1/owned/brokers/";
/// Same prefix inside the `/api/v1` router nest.
const ROUTER_PREFIX: &str = "/owned/brokers/";

/// Request bodies never exceed the shared control transport bound.
pub const MAX_OWNED_EXECUTION_REQUEST_BYTES: usize = 262_144;
/// Responses never exceed the trusted ingress control response bound.
pub const MAX_OWNED_EXECUTION_RESPONSE_BYTES: usize = 512 * 1024;
pub const MAX_OWNED_EXECUTION_ERROR_BYTES: usize = 4 * 1024;
const SMALL_REQUEST_BYTES: usize = 1024;
const RECEIPT_RESPONSE_BYTES: usize = 16 * 1024;
const RECORD_BYTES: usize = 64 * 1024;

/// Result of the pure owned-execution validators; the error is a closed code.
pub type OwnedExecutionChecked<T> = std::result::Result<T, OwnedExecutionErrorCodeV1>;

/// Closed operation set of the execution profile. The server route dispatch
/// selects it; a wire field never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedBrokerExecutionOperationV1 {
    /// Bounded page of the launches whose target designates this broker.
    LaunchInbox,
    /// Exact retained launch receipt, target revision and execution spec.
    LaunchMaterial,
    /// Initial decision derived by the gateway from the launch material.
    InitialDecision,
    /// Supervised reservation: quota, worker and attribution together.
    SupervisedReservation,
    WorkerTransition,
    Arm,
    ArmRead,
    WorkerClaim,
    HelperClaim,
    HelperObservation,
    HelperCleanup,
    ExportRequest,
    /// Closed broker-observed kinds bound to one worker, never general ingestion.
    ExecutionEvents,
    /// Declared provider activity emitted during an execution.
    ProviderActivity,
    /// Bounded page of the human STOPs of launches designated to the
    /// authenticated broker, including launches already running.
    StopInbox,
    /// Broker settlement of a never-claimed owned worker before start (`run-2 D2`).
    AbandonBeforeStart,
    /// Native owned E3 egress channel opening (`control16` / Store15 & Store16).
    EgressChannelOpen,
    /// Native owned E2 egress destination decision against Store15/Store16 E1 policy.
    EgressDecide,
    /// Native owned E3 post-resolution numeric connect permit.
    EgressConnectPermit,
    /// Native owned E3 broker egress flow/channel observation.
    EgressObserve,
    /// Native owned E3 read-only live egress decision renewal check.
    EgressRenew,
    /// Native R5 directed relay grant for workers attributed to this broker.
    RelayGrant,
    /// Native R5 relay grant revocation.
    RelayRevoke,
    /// Native R5 relay message prune.
    RelayPrune,
    /// Native R5 relay retention status read.
    RelayRetention,
}

/// Identifiers carried by the exact route of each member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedExecutionRouteScopeV1 {
    Broker,
    Launch,
    Worker,
    WorkerArm,
}

impl OwnedBrokerExecutionOperationV1 {
    pub const ALL: [Self; 25] = [
        Self::LaunchInbox,
        Self::LaunchMaterial,
        Self::InitialDecision,
        Self::SupervisedReservation,
        Self::WorkerTransition,
        Self::Arm,
        Self::ArmRead,
        Self::WorkerClaim,
        Self::HelperClaim,
        Self::HelperObservation,
        Self::HelperCleanup,
        Self::ExportRequest,
        Self::ExecutionEvents,
        Self::ProviderActivity,
        Self::StopInbox,
        Self::AbandonBeforeStart,
        Self::EgressChannelOpen,
        Self::EgressDecide,
        Self::EgressConnectPermit,
        Self::EgressObserve,
        Self::EgressRenew,
        Self::RelayGrant,
        Self::RelayRevoke,
        Self::RelayPrune,
        Self::RelayRetention,
    ];

    pub const fn method(self) -> &'static str {
        match self {
            Self::LaunchMaterial | Self::ArmRead | Self::RelayRetention => "GET",
            Self::LaunchInbox
            | Self::StopInbox
            | Self::InitialDecision
            | Self::SupervisedReservation
            | Self::WorkerTransition
            | Self::Arm
            | Self::WorkerClaim
            | Self::HelperClaim
            | Self::HelperObservation
            | Self::HelperCleanup
            | Self::ExportRequest
            | Self::ExecutionEvents
            | Self::ProviderActivity
            | Self::AbandonBeforeStart
            | Self::EgressChannelOpen
            | Self::EgressDecide
            | Self::EgressConnectPermit
            | Self::EgressObserve
            | Self::EgressRenew
            | Self::RelayGrant
            | Self::RelayRevoke
            | Self::RelayPrune => "POST",
        }
    }

    pub const fn scope(self) -> OwnedExecutionRouteScopeV1 {
        match self {
            Self::LaunchInbox
            | Self::StopInbox
            | Self::SupervisedReservation
            | Self::RelayGrant
            | Self::RelayRevoke
            | Self::RelayPrune
            | Self::RelayRetention => OwnedExecutionRouteScopeV1::Broker,
            Self::LaunchMaterial | Self::InitialDecision => OwnedExecutionRouteScopeV1::Launch,
            Self::ArmRead => OwnedExecutionRouteScopeV1::WorkerArm,
            Self::WorkerTransition
            | Self::Arm
            | Self::WorkerClaim
            | Self::HelperClaim
            | Self::HelperObservation
            | Self::HelperCleanup
            | Self::ExportRequest
            | Self::ExecutionEvents
            | Self::ProviderActivity
            | Self::AbandonBeforeStart
            | Self::EgressChannelOpen
            | Self::EgressDecide
            | Self::EgressConnectPermit
            | Self::EgressObserve
            | Self::EgressRenew => OwnedExecutionRouteScopeV1::Worker,
        }
    }

    /// Route suffix after the launch or worker identifier, or the whole
    /// broker-scoped path. The Arm read appends its own identifier.
    const fn suffix(self) -> &'static str {
        match self {
            Self::LaunchInbox => "launch-inbox",
            Self::StopInbox => "stop-inbox",
            Self::SupervisedReservation => "supervised-reservations",
            Self::LaunchMaterial => "",
            Self::InitialDecision => "decision",
            Self::WorkerTransition => "transitions",
            Self::Arm | Self::ArmRead => "arms",
            Self::WorkerClaim => "armed-start-claims",
            Self::HelperClaim => "helper-start-claims",
            Self::HelperObservation => "helper-observations",
            Self::HelperCleanup => "helper-cleanup",
            Self::ExportRequest => "export-requests",
            Self::ExecutionEvents => "events",
            Self::ProviderActivity => "provider-activity",
            Self::AbandonBeforeStart => "settlements",
            Self::EgressChannelOpen => "egress-channel-openings",
            Self::EgressDecide => "egress-decisions",
            Self::EgressConnectPermit => "egress-connect-permits",
            Self::EgressObserve => "egress-observations",
            Self::EgressRenew => "egress-renewals",
            Self::RelayGrant => "relay-grants",
            Self::RelayRevoke => "relay-revokes",
            Self::RelayPrune => "relay-prunes",
            Self::RelayRetention => "relay-retention",
        }
    }

    /// Axum template inside the `/api/v1` nest. Its placeholder names match
    /// the guarded route inventory of the owned gateway.
    pub fn router_path(self) -> String {
        self.template(ROUTER_PREFIX)
    }

    /// Gateway-root template, as reported by the matched route.
    pub fn gateway_template(self) -> String {
        self.template(GATEWAY_PREFIX)
    }

    fn template(self, prefix: &str) -> String {
        match self.scope() {
            OwnedExecutionRouteScopeV1::Broker => format!("{prefix}{}", self.suffix()),
            OwnedExecutionRouteScopeV1::Launch if self.suffix().is_empty() => {
                format!("{prefix}launches/{{operation_id}}")
            }
            OwnedExecutionRouteScopeV1::Launch => {
                format!("{prefix}launches/{{operation_id}}/{}", self.suffix())
            }
            OwnedExecutionRouteScopeV1::Worker => {
                format!("{prefix}workers/{{id}}/{}", self.suffix())
            }
            OwnedExecutionRouteScopeV1::WorkerArm => {
                format!("{prefix}workers/{{id}}/{}/{{arm_id}}", self.suffix())
            }
        }
    }

    /// Reads publish without a durable effect; every other member may commit.
    pub const fn mutating(self) -> bool {
        !matches!(
            self,
            Self::LaunchInbox
                | Self::StopInbox
                | Self::LaunchMaterial
                | Self::ArmRead
                | Self::EgressRenew
                | Self::RelayRetention
        )
    }

    /// Maximum request body; zero means a bodyless GET.
    pub const fn request_limit(self) -> usize {
        match self {
            Self::LaunchMaterial | Self::ArmRead | Self::RelayRetention => 0,
            Self::LaunchInbox | Self::StopInbox | Self::InitialDecision => SMALL_REQUEST_BYTES,
            Self::WorkerClaim
            | Self::HelperClaim
            | Self::HelperObservation
            | Self::HelperCleanup
            | Self::ExportRequest
            | Self::AbandonBeforeStart
            | Self::EgressChannelOpen
            | Self::EgressDecide
            | Self::EgressConnectPermit
            | Self::EgressObserve
            | Self::EgressRenew
            | Self::RelayGrant
            | Self::RelayRevoke
            | Self::RelayPrune => RECORD_BYTES,
            Self::SupervisedReservation
            | Self::WorkerTransition
            | Self::Arm
            | Self::ExecutionEvents
            | Self::ProviderActivity => MAX_OWNED_EXECUTION_REQUEST_BYTES,
        }
    }

    pub const fn response_limit(self) -> usize {
        match self {
            Self::HelperObservation
            | Self::HelperCleanup
            | Self::ExportRequest
            | Self::ExecutionEvents
            | Self::ProviderActivity
            | Self::EgressChannelOpen
            | Self::EgressDecide
            | Self::EgressConnectPermit
            | Self::EgressObserve
            | Self::EgressRenew
            | Self::RelayGrant
            | Self::RelayRevoke
            | Self::RelayPrune => RECEIPT_RESPONSE_BYTES,
            Self::LaunchInbox
            | Self::StopInbox
            | Self::InitialDecision
            | Self::HelperClaim
            | Self::RelayRetention => RECORD_BYTES,
            Self::LaunchMaterial
            | Self::SupervisedReservation
            | Self::WorkerTransition
            | Self::Arm
            | Self::ArmRead
            | Self::WorkerClaim
            | Self::AbandonBeforeStart => MAX_OWNED_EXECUTION_RESPONSE_BYTES,
        }
    }
}

/// One exactly classified member target. The identifiers come only from the
/// canonical path segments of the same request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnedExecutionTargetV1 {
    operation: OwnedBrokerExecutionOperationV1,
    launch_operation_id: Option<Uuid>,
    worker_id: Option<Uuid>,
    arm_id: Option<Uuid>,
}

/// Lowercase hyphenated, non-nil UUID only: no braces, URN, uppercase or
/// simple form, so one identifier has exactly one accepted spelling.
fn canonical(segment: &str) -> Option<Uuid> {
    let id = Uuid::parse_str(segment).ok()?;
    (!id.is_nil() && id.hyphenated().to_string() == segment).then_some(id)
}

impl OwnedExecutionTargetV1 {
    /// Broker-scoped target without path identifiers.
    pub fn broker(operation: OwnedBrokerExecutionOperationV1) -> OwnedExecutionChecked<Self> {
        Self::checked(operation, None, None, None)
    }

    pub fn launch(
        operation: OwnedBrokerExecutionOperationV1,
        launch_operation_id: Uuid,
    ) -> OwnedExecutionChecked<Self> {
        Self::checked(operation, Some(launch_operation_id), None, None)
    }

    pub fn worker(
        operation: OwnedBrokerExecutionOperationV1,
        worker_id: Uuid,
    ) -> OwnedExecutionChecked<Self> {
        Self::checked(operation, None, Some(worker_id), None)
    }

    pub fn worker_arm(worker_id: Uuid, arm_id: Uuid) -> OwnedExecutionChecked<Self> {
        Self::checked(
            OwnedBrokerExecutionOperationV1::ArmRead,
            None,
            Some(worker_id),
            Some(arm_id),
        )
    }

    fn checked(
        operation: OwnedBrokerExecutionOperationV1,
        launch_operation_id: Option<Uuid>,
        worker_id: Option<Uuid>,
        arm_id: Option<Uuid>,
    ) -> OwnedExecutionChecked<Self> {
        use OwnedExecutionRouteScopeV1 as Scope;
        let shape = match operation.scope() {
            Scope::Broker => launch_operation_id.is_none() && worker_id.is_none(),
            Scope::Launch => launch_operation_id.is_some() && worker_id.is_none(),
            Scope::Worker => launch_operation_id.is_none() && worker_id.is_some(),
            Scope::WorkerArm => launch_operation_id.is_none() && worker_id.is_some(),
        };
        let arm_shape = (operation.scope() == Scope::WorkerArm) == arm_id.is_some();
        let non_nil = [launch_operation_id, worker_id, arm_id]
            .into_iter()
            .flatten()
            .all(|id| !id.is_nil());
        if shape && arm_shape && non_nil {
            Ok(Self {
                operation,
                launch_operation_id,
                worker_id,
                arm_id,
            })
        } else {
            Err(OwnedExecutionErrorCodeV1::InvalidRequest)
        }
    }

    pub const fn operation(self) -> OwnedBrokerExecutionOperationV1 {
        self.operation
    }
    pub const fn launch_operation_id(self) -> Option<Uuid> {
        self.launch_operation_id
    }
    pub const fn worker_id(self) -> Option<Uuid> {
        self.worker_id
    }
    pub const fn arm_id(self) -> Option<Uuid> {
        self.arm_id
    }

    /// Canonical gateway-root path of this target, used by the broker client.
    pub fn path(self) -> String {
        let suffix = self.operation.suffix();
        match (self.launch_operation_id, self.worker_id, self.arm_id) {
            (None, None, None) => format!("{GATEWAY_PREFIX}{suffix}"),
            (Some(launch), None, None) if suffix.is_empty() => {
                format!("{GATEWAY_PREFIX}launches/{launch}")
            }
            (Some(launch), None, None) => format!("{GATEWAY_PREFIX}launches/{launch}/{suffix}"),
            (None, Some(worker), None) => format!("{GATEWAY_PREFIX}workers/{worker}/{suffix}"),
            (None, Some(worker), Some(arm)) => {
                format!("{GATEWAY_PREFIX}workers/{worker}/{suffix}/{arm}")
            }
            // `checked` refuses every other shape before a value exists.
            _ => String::new(),
        }
    }

    /// Exact byte comparison of a gateway-root path and its method: no
    /// decoding, query, HEAD alias, trailing slash, prefix match or
    /// non-canonical identifier.
    pub fn classify(method: &str, path: &str) -> Option<Self> {
        use OwnedBrokerExecutionOperationV1 as Op;
        let rest = path.strip_prefix(GATEWAY_PREFIX)?;
        let segments: Vec<&str> = rest.split('/').collect();
        let target = match segments.as_slice() {
            ["launch-inbox"] => Self::broker(Op::LaunchInbox),
            ["stop-inbox"] => Self::broker(Op::StopInbox),
            ["supervised-reservations"] => Self::broker(Op::SupervisedReservation),
            ["relay-grants"] => Self::broker(Op::RelayGrant),
            ["relay-revokes"] => Self::broker(Op::RelayRevoke),
            ["relay-prunes"] => Self::broker(Op::RelayPrune),
            ["relay-retention"] => Self::broker(Op::RelayRetention),
            ["launches", launch] => Self::launch(Op::LaunchMaterial, canonical(launch)?),
            ["launches", launch, "decision"] => {
                Self::launch(Op::InitialDecision, canonical(launch)?)
            }
            ["workers", worker, "arms", arm] => {
                Self::worker_arm(canonical(worker)?, canonical(arm)?)
            }
            ["workers", worker, suffix] => {
                let operation = Op::ALL.into_iter().find(|operation| {
                    operation.scope() == OwnedExecutionRouteScopeV1::Worker
                        && operation.suffix() == *suffix
                })?;
                Self::worker(operation, canonical(worker)?)
            }
            _ => return None,
        }
        .ok()?;
        (target.operation.method() == method && target.path() == path).then_some(target)
    }
}

/// Closed stable error codes of the execution profile. The wire code, HTTP
/// status and retry class are fixed together; a body naming a known code
/// with another status or profile is unrecognized, never reinterpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OwnedExecutionErrorCodeV1 {
    AuthenticationRequired,
    Forbidden,
    InvalidRequest,
    ProtocolMismatch,
    /// Absent in the authenticated tenant; another tenant's resource is
    /// indistinguishable from an absent one.
    NotFound,
    /// The presented broker or incarnation differs from the engaged one.
    IdentityMismatch,
    OperationConflict,
    /// The durable state or revision does not admit this transition.
    StateConflict,
    /// The launch is revoked or expired, or its initiator lost the right.
    LaunchClosed,
    ClockUncertain,
    /// The authenticated source format is not a native V1 execution format.
    FormatNotAdmitted,
    /// The source has not proven its native execution authority.
    SupervisionInactive,
    SourceRebuildRequired,
    /// This member is classified but not wired in this build.
    OperationNotAvailable,
    ExecutionUnavailable,
    AuditUnavailable,
    ResponseWithheld,
    ResponseUnpublishable,
    CredentialAmbiguous,
}

impl OwnedExecutionErrorCodeV1 {
    pub const ALL: [Self; 19] = [
        Self::AuthenticationRequired,
        Self::Forbidden,
        Self::InvalidRequest,
        Self::ProtocolMismatch,
        Self::NotFound,
        Self::IdentityMismatch,
        Self::OperationConflict,
        Self::StateConflict,
        Self::LaunchClosed,
        Self::ClockUncertain,
        Self::FormatNotAdmitted,
        Self::SupervisionInactive,
        Self::SourceRebuildRequired,
        Self::OperationNotAvailable,
        Self::ExecutionUnavailable,
        Self::AuditUnavailable,
        Self::ResponseWithheld,
        Self::ResponseUnpublishable,
        Self::CredentialAmbiguous,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::AuthenticationRequired => "owned_execution_authentication_required",
            Self::Forbidden => "owned_execution_forbidden",
            Self::InvalidRequest => "owned_execution_invalid_request",
            Self::ProtocolMismatch => "owned_execution_protocol_mismatch",
            Self::NotFound => "owned_execution_not_found",
            Self::IdentityMismatch => "owned_execution_identity_mismatch",
            Self::OperationConflict => "owned_execution_operation_conflict",
            Self::StateConflict => "owned_execution_state_conflict",
            Self::LaunchClosed => "owned_execution_launch_closed",
            Self::ClockUncertain => "owned_execution_clock_uncertain",
            Self::FormatNotAdmitted => "owned_execution_format_not_admitted",
            Self::SupervisionInactive => "owned_execution_supervision_inactive",
            Self::SourceRebuildRequired => "owned_execution_source_rebuild_required",
            Self::OperationNotAvailable => "owned_execution_operation_not_available",
            Self::ExecutionUnavailable => "owned_execution_unavailable",
            Self::AuditUnavailable => "owned_execution_audit_unavailable",
            Self::ResponseWithheld => "owned_execution_response_withheld",
            Self::ResponseUnpublishable => "owned_execution_response_unpublishable",
            Self::CredentialAmbiguous => "owned_execution_credential_ambiguous",
        }
    }

    pub const fn status(self) -> u16 {
        match self {
            Self::AuthenticationRequired => 401,
            Self::Forbidden => 403,
            Self::InvalidRequest | Self::ProtocolMismatch => 400,
            Self::NotFound => 404,
            Self::IdentityMismatch
            | Self::OperationConflict
            | Self::StateConflict
            | Self::LaunchClosed
            | Self::ClockUncertain => 409,
            Self::FormatNotAdmitted
            | Self::SupervisionInactive
            | Self::SourceRebuildRequired
            | Self::OperationNotAvailable
            | Self::ExecutionUnavailable
            | Self::AuditUnavailable
            | Self::ResponseWithheld
            | Self::ResponseUnpublishable
            | Self::CredentialAmbiguous => 503,
        }
    }

    pub const fn retry(self) -> OwnedRetryClassV2 {
        match self {
            Self::ExecutionUnavailable => OwnedRetryClassV2::RetrySameOperation,
            Self::ResponseWithheld => OwnedRetryClassV2::ReconcileSameOperation,
            Self::SupervisionInactive
            | Self::SourceRebuildRequired
            | Self::OperationNotAvailable
            | Self::AuditUnavailable
            | Self::ResponseUnpublishable
            | Self::CredentialAmbiguous => OwnedRetryClassV2::WaitForOperator,
            Self::AuthenticationRequired
            | Self::Forbidden
            | Self::InvalidRequest
            | Self::ProtocolMismatch
            | Self::NotFound
            | Self::IdentityMismatch
            | Self::OperationConflict
            | Self::StateConflict
            | Self::LaunchClosed
            | Self::ClockUncertain
            | Self::FormatNotAdmitted => OwnedRetryClassV2::Stop,
        }
    }

    /// Fixed operator prose. It never contains a request value or a secret.
    pub const fn message(self) -> &'static str {
        match self {
            Self::AuthenticationRequired => "A current owned broker credential is required.",
            Self::Forbidden => {
                "The broker grant or binding is revoked, expired or outside its enrolled scope."
            }
            Self::InvalidRequest => "The owned broker execution request is invalid.",
            Self::ProtocolMismatch => {
                "The request does not match the owned execution profile or its commitments."
            }
            Self::NotFound => "The execution resource is absent for this authenticated broker.",
            Self::IdentityMismatch => {
                "The engaged broker identity differs from the current authenticated identity."
            }
            Self::OperationConflict => {
                "This operation identity was already recorded with different content."
            }
            Self::StateConflict => {
                "The durable execution state or revision does not admit this operation."
            }
            Self::LaunchClosed => {
                "The launch is revoked or expired, or its initiator no longer holds the right."
            }
            Self::ClockUncertain => {
                "The control clock precedes the durable execution state; reconcile the clock."
            }
            Self::FormatNotAdmitted => {
                "The tenant source format is not admitted by the owned execution profile."
            }
            Self::SupervisionInactive => {
                "The tenant source has not activated its native execution authority."
            }
            Self::SourceRebuildRequired => {
                "The authenticated source index must be rebuilt by restarting the control plane."
            }
            Self::OperationNotAvailable => {
                "This owned execution operation is not available in this control plane build."
            }
            Self::ExecutionUnavailable => {
                "Owned broker execution is temporarily unavailable; retry the same operation."
            }
            Self::AuditUnavailable => {
                "The mandatory audit is unavailable; the operation was not accepted."
            }
            Self::ResponseWithheld => {
                "The outcome cannot be published; reconcile the same operation by replay."
            }
            Self::ResponseUnpublishable => {
                "The control plane cannot publish a valid response; the operator must inspect it."
            }
            Self::CredentialAmbiguous => {
                "The credential is claimed by several classes or sources; resolve, then restart."
            }
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.code() == code)
    }

    /// The shared owned broker proof reports its closed presence codes; the
    /// execution profile publishes them under its own envelope.
    pub const fn from_supervision(code: OwnedSupervisionErrorCodeV2) -> Self {
        use OwnedSupervisionErrorCodeV2 as Supervision;
        match code {
            Supervision::AuthenticationRequired => Self::AuthenticationRequired,
            Supervision::Forbidden => Self::Forbidden,
            Supervision::InvalidRequest => Self::InvalidRequest,
            Supervision::ProtocolMismatch => Self::ProtocolMismatch,
            Supervision::IdentityMismatch => Self::IdentityMismatch,
            Supervision::OperationConflict => Self::OperationConflict,
            Supervision::SequenceConflict => Self::StateConflict,
            Supervision::ClockUncertain => Self::ClockUncertain,
            Supervision::MigrationRequired => Self::FormatNotAdmitted,
            Supervision::SourceRebuildRequired => Self::SourceRebuildRequired,
            Supervision::SupervisionUnavailable => Self::ExecutionUnavailable,
            Supervision::AuditUnavailable => Self::AuditUnavailable,
            Supervision::ResponseWithheld => Self::ResponseWithheld,
            Supervision::ResponseUnpublishable => Self::ResponseUnpublishable,
            Supervision::CredentialAmbiguous => Self::CredentialAmbiguous,
        }
    }

    /// After a possibly durable mutation, any later refusal withholds the
    /// response: the broker replays the same operation, never a new one. A
    /// deterministic publication refusal keeps its own code.
    pub fn withheld(self, mutating: bool) -> Self {
        if mutating && self != Self::ResponseUnpublishable {
            Self::ResponseWithheld
        } else {
            self
        }
    }

    /// Closed error envelope emitted by the control plane.
    pub fn body(self) -> Value {
        self.body_for(OWNED_EXECUTION_PROFILE_V1)
    }

    pub(crate) fn body_for(self, profile: &'static str) -> Value {
        serde_json::json!({"error": {
            "code": self.code(),
            "message": self.message(),
            "retry_action": self.retry().retry_action(),
            "profile": profile,
        }})
    }
}

/// A closed code serializes as its stable wire string only.
impl serde::Serialize for OwnedExecutionErrorCodeV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl std::fmt::Display for OwnedExecutionErrorCodeV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for OwnedExecutionErrorCodeV1 {}

/// Broker-side interpretation of a non-200 execution response. The gateway
/// transport and relay classes are shared with the presence profile; a
/// presence code on an execution route is a protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedExecutionRemoteFailureV1 {
    Execution(OwnedExecutionErrorCodeV1),
    /// Relay, gateway capacity, framing, coverage or audit budget refusal.
    Transport(OwnedRemoteFailureV2),
    Unrecognized,
}

impl OwnedExecutionRemoteFailureV1 {
    pub const fn retry(self) -> OwnedRetryClassV2 {
        match self {
            Self::Execution(code) => code.retry(),
            Self::Transport(failure) => failure.retry(),
            Self::Unrecognized => OwnedRetryClassV2::Stop,
        }
    }
}

/// Classify a bounded, already parsed error body. The caller must not
/// persist, log or display the remote prose; only the closed value is kept.
pub fn classify_execution_failure(status: u16, body: &Value) -> OwnedExecutionRemoteFailureV1 {
    classify_execution_failure_for(status, body, OWNED_EXECUTION_PROFILE_V1)
}

pub(crate) fn classify_execution_failure_for(
    status: u16,
    body: &Value,
    expected_profile: &str,
) -> OwnedExecutionRemoteFailureV1 {
    let code = body
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str);
    if let Some(execution) = code.and_then(OwnedExecutionErrorCodeV1::from_code) {
        let profile = body["error"].get("profile").and_then(Value::as_str);
        return if execution.status() == status && profile == Some(expected_profile) {
            OwnedExecutionRemoteFailureV1::Execution(execution)
        } else {
            OwnedExecutionRemoteFailureV1::Unrecognized
        };
    }
    match classify_remote_failure(status, body) {
        OwnedRemoteFailureV2::Owned(_) | OwnedRemoteFailureV2::Unrecognized => {
            OwnedExecutionRemoteFailureV1::Unrecognized
        }
        transport => OwnedExecutionRemoteFailureV1::Transport(transport),
    }
}

#[cfg(test)]
mod tests;
