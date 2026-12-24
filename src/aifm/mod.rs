//! Mode 2 AIFM-023 control plane: live policy attestation, CAS activations,
//! mission dispatch, Kubernetes Job/Pod reconciliation, and C12 admission views.
//!
//! Strictly opt-in (`--aifm-config`): Mode 1 Standalone leaves this module
//! inactive (`GatewayState.aifm == None`) and Store15/16 untouched.
pub mod auth;
pub mod model;
pub mod persistent_workspaces;
pub mod service;
pub mod store;
pub mod warm_pool;
pub mod warm_pool_controller;

pub use auth::{
    AifmAuthError, AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineIdentity,
    AifmMachineRole,
};
pub use model::{
    AIFM_ERROR_V1, AifmErrorCodeV1, AifmErrorEnvelopeV1, DATA_WORKSPACE_KILL_SWITCH_V1,
    DataWorkspaceKillSwitchRequestV1, DataWorkspaceKillSwitchResponseV1, DataWorkspaceQuotaV1,
    EPHEMERAL_SANDBOX_LIST_V1, EphemeralSandboxIsolationV1, EphemeralSandboxListResponseV1,
    EphemeralSandboxViewV1, KillEphemeralSandboxRequestV1, MISSION_ADMISSION_V1,
    MISSION_CANCEL_REQUEST_V1, MISSION_OBSERVATION_V1, MISSION_OPERATION_REQUEST_V1,
    MISSION_REMOVE_REQUEST_V1, MISSION_RESUME_REQUEST_V1, MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1,
    MissionAdmissionViewV1, MissionApprovalCheckpointV1, MissionAssignmentV1,
    MissionMutationRequestV1, MissionObservationV1, MissionOperationRequestV1,
    MissionOperationStateV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
    POLICY_ACTIVATION_OBSERVATION_V1, POLICY_ACTIVATION_REQUEST_V1, POLICY_OBSERVATION_V1,
    POLICY_REVISION_OBSERVATION_V1, POLICY_REVISION_REQUEST_V1, PolicyActivationObservationV1,
    PolicyActivationRequestV1, PolicyObservationV1, PolicyRevisionObservationV1,
    PutPolicyRevisionRequestV1, WorkloadIdentityV1, normalize_data_workspace_slug,
    valid_data_workspace_slug, validate_optional_data_workspace,
};
pub use persistent_workspaces::{
    CreatePersistentWorkspaceRequestV1, DockerPersistentWorkspaceBackend, IssueUiTicketRequestV1,
    K8sOrphanResourcesReport, KillPersistentWorkspaceRequestV1,
    KubernetesPersistentWorkspaceBackend, PERSISTENT_WORKSPACE_SCHEMA_V1,
    PersistentWorkspaceActionRequestV1, PersistentWorkspaceBackend,
    PersistentWorkspaceBackendError, PersistentWorkspaceC14RelayConfigV1,
    PersistentWorkspaceCheckpointResponseV1, PersistentWorkspaceDeleteResponseV1,
    PersistentWorkspaceListResponseV1, PersistentWorkspaceRecordV1, PersistentWorkspaceResourcesV1,
    PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1, UI_PROXY_COOKIE_NAME,
    UI_PROXY_PATH_PREFIX, UiProxyAccessError, UiTicketResponseV1, VerifiedUiProxySessionV1,
    build_docker_run_args, build_kubernetes_workspace_network_policy,
    build_kubernetes_workspace_network_policy_for_peers, build_kubernetes_workspace_pod,
    build_kubernetes_workspace_pvc, build_zero_secret_worker_env, sign_proxy_identity_headers,
    sign_proxy_identity_headers_scoped, sign_ui_ticket_binding, verify_proxy_identity_signature,
    verify_proxy_identity_signature_scoped, verify_ui_ticket_binding, workspace_volume_name,
    workspace_workload_name,
};
pub use service::{
    AIFM_CONFIG_SCHEMA_V1, AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmKubernetesConfigV1,
    AifmServerEgressPolicyV1, AifmService, AifmServiceError, AifmServiceRuntimeOptions,
    BrowserEgressEvaluateRequestV1, BrowserEgressPermitListResponseV1,
    BrowserEgressPermitRevokeResponseV1, C12EgressEvaluateRequestV1, DataWorkspacePolicyConfigV1,
    IssueBrowserEgressPermitRequestV1, KillSwitchMissionReport, MediatedConnectDecisionV1,
    MediatedConnectRequestV1, PersistentWorkspaceBackendConfigV1, SystemClock,
    WarmPoolTerminateRequestV1, WebEgressMediatorConfigV1,
};
pub use store::{AifmStore, AifmStoreError, MissionCreatePhaseV1};
pub use warm_pool::{
    AttemptBindingV1, CloudMissionKindV1, IsolationProfileV1, KernelIsolationKindV1,
    PodClaimReceiptV1, PodResourceAllocationV1, PodUidV1, QualifiedRuntimeClassV1,
    TenantQuotaConfigV1, TenantQuotaUsageV1, TerminationReasonV1, VirginNetworkModeV1,
    VirginPodCandidateV1, VirginityViolationV1, WARM_POOL_CONFIG_SCHEMA_V1, WarmPodStateV1,
    WarmPoolAuditEventV1, WarmPoolAuditKindV1, WarmPoolConfigV1, WarmPoolError, WarmPoolManager,
    WarmPoolStatusSnapshotV1, verify_kernel_isolation_runtime_class,
    verify_runtime_class_for_profile, verify_runtime_class_observation, verify_virgin_pod,
};
