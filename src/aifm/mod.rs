//! Mode 2 AIFM-023 control plane: live policy attestation, CAS activations,
//! mission dispatch, Kubernetes Job/Pod reconciliation, and C12 admission views.
//!
//! Strictly opt-in (`--aifm-config`): Mode 1 Standalone leaves this module
//! inactive (`GatewayState.aifm == None`) and Store15/16 untouched.
pub mod auth;
pub mod model;
pub mod service;
pub mod store;
pub mod warm_pool;
pub mod warm_pool_controller;

pub use auth::{
    AifmAuthError, AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineIdentity,
    AifmMachineRole,
};
pub use model::{
    AIFM_ERROR_V1, AifmErrorCodeV1, AifmErrorEnvelopeV1, MISSION_ADMISSION_V1,
    MISSION_CANCEL_REQUEST_V1, MISSION_OBSERVATION_V1, MISSION_OPERATION_REQUEST_V1,
    MISSION_REMOVE_REQUEST_V1, MISSION_RESUME_REQUEST_V1, MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1,
    MissionAdmissionViewV1, MissionApprovalCheckpointV1, MissionAssignmentV1,
    MissionMutationRequestV1, MissionObservationV1, MissionOperationRequestV1,
    MissionOperationStateV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
    POLICY_ACTIVATION_OBSERVATION_V1, POLICY_ACTIVATION_REQUEST_V1, POLICY_OBSERVATION_V1,
    POLICY_REVISION_OBSERVATION_V1, POLICY_REVISION_REQUEST_V1, PolicyActivationObservationV1,
    PolicyActivationRequestV1, PolicyObservationV1, PolicyRevisionObservationV1,
    PutPolicyRevisionRequestV1, WorkloadIdentityV1,
};
pub use service::{
    AIFM_CONFIG_SCHEMA_V1, AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmKubernetesConfigV1,
    AifmServerEgressPolicyV1, AifmService, AifmServiceError, AifmServiceRuntimeOptions,
    BrowserEgressEvaluateRequestV1, BrowserEgressPermitListResponseV1,
    BrowserEgressPermitRevokeResponseV1, C12EgressEvaluateRequestV1,
    IssueBrowserEgressPermitRequestV1, KillSwitchMissionReport, SystemClock,
    WarmPoolTerminateRequestV1,
};
pub use store::{AifmStore, AifmStoreError};
pub use warm_pool::{
    AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, KernelIsolationKindV1,
    PodClaimReceiptV1, PodResourceAllocationV1, PodUidV1, QualifiedRuntimeClassV1,
    TenantQuotaConfigV1, TenantQuotaUsageV1, TerminationReasonV1, VirginNetworkModeV1,
    VirginPodCandidateV1, VirginityViolationV1, WARM_POOL_CONFIG_SCHEMA_V1, WarmPodStateV1,
    WarmPoolAuditEventV1, WarmPoolAuditKindV1, WarmPoolConfigV1, WarmPoolError, WarmPoolManager,
    WarmPoolStatusSnapshotV1, verify_kernel_isolation_runtime_class,
    verify_runtime_class_for_profile, verify_runtime_class_observation, verify_virgin_pod,
};
