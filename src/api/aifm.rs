//! HTTP handlers for the Mode 2 AIFM-023 control plane under
//! `/api/v1/installations/{installation_id}/...`.
//!
//! Authentication (`AifmAuthenticated`) always runs BEFORE parsing `Path` or
//! consuming request bodies. In Mode 1 Standalone (`state.aifm == None`), all
//! routes fail closed with `404 Not Found`.
use super::{GatewayState, guard_v1};
use crate::{
    aifm::{
        AifmErrorCodeV1, AifmErrorEnvelopeV1, AifmMachineIdentity, AifmService, AifmServiceError,
        AttemptBindingV1, BrowserEgressEvaluateRequestV1, C12EgressEvaluateRequestV1,
        CreatePersistentWorkspaceRequestV1, DataWorkspaceKillSwitchRequestV1,
        IssueBrowserEgressPermitRequestV1, IssueUiTicketRequestV1,
        KillPersistentWorkspaceRequestV1, MissionMutationRequestV1, MissionObservationV1,
        MissionOperationRequestV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
        PersistentWorkspaceActionRequestV1, PolicyActivationRequestV1, PutPolicyRevisionRequestV1,
        VirginPodCandidateV1, WarmPoolTerminateRequestV1,
    },
    guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::de::DeserializeOwned;
use std::{sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
const MAX_POLICY_REVISION_BYTES: usize = 2 * 1024 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

const AIFM_POLICY_REVISION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-revisions/{revision}";
const AIFM_POLICY_ACTIVATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations";
const AIFM_POLICY_ACTIVATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations/{operation_id}";
const AIFM_POLICY_OBSERVATION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-observation";
const AIFM_MISSION_OPERATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations";
const AIFM_MISSION_OPERATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}";
const AIFM_MISSION_ADMISSION_PATH: &str =
    "/api/v1/installations/{installation_id}/missions/{mission_id}/admission";
const AIFM_MISSION_CANCEL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel";
const AIFM_MISSION_REMOVE_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove";
const AIFM_MISSION_SUSPEND_FOR_APPROVAL_PATH: &str = "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/suspend-for-approval";
const AIFM_MISSION_RESUME_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/resume";
const AIFM_WARM_POOL_STATUS_PATH: &str = "/api/v1/installations/{installation_id}/warm-pool/status";
const AIFM_WARM_POOL_ADMIT_VIRGIN_PATH: &str =
    "/api/v1/installations/{installation_id}/warm-pool/virgin-pods";
const AIFM_WARM_POOL_CLAIM_PATH: &str = "/api/v1/installations/{installation_id}/warm-pool/claim";
const AIFM_WARM_POOL_TERMINATE_POD_PATH: &str =
    "/api/v1/installations/{installation_id}/warm-pool/pods/{pod_uid}/terminate";
const AIFM_EGRESS_BROWSER_EVALUATE_PATH: &str =
    "/api/v1/installations/{installation_id}/egress/browser-evaluate";
const AIFM_EGRESS_MEDIATED_CONNECT_PATH: &str =
    "/api/v1/installations/{installation_id}/egress/mediated-connect";
const AIFM_EGRESS_C12_EVALUATE_PATH: &str =
    "/api/v1/installations/{installation_id}/egress/c12-evaluate";
const AIFM_EGRESS_BROWSER_PERMITS_PATH: &str =
    "/api/v1/installations/{installation_id}/egress/browser-permits";
const AIFM_EGRESS_BROWSER_PERMIT_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/egress/browser-permits/{permit_id}";
const AIFM_PERSISTENT_WORKSPACES_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces";
const AIFM_PERSISTENT_WORKSPACE_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}";
const AIFM_PERSISTENT_WORKSPACE_START_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/start";
const AIFM_PERSISTENT_WORKSPACE_RESUME_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/resume";
const AIFM_PERSISTENT_WORKSPACE_PAUSE_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/pause";
const AIFM_PERSISTENT_WORKSPACE_SLEEP_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/sleep";
const AIFM_PERSISTENT_WORKSPACE_CHECKPOINT_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/checkpoint";
const AIFM_PERSISTENT_WORKSPACE_UI_TICKET_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/ui-ticket";
const AIFM_PERSISTENT_WORKSPACE_KILL_PATH: &str =
    "/api/v1/installations/{installation_id}/persistent-workspaces/{workspace_id}/kill";
const AIFM_DATA_WORKSPACE_KILL_SWITCH_PATH: &str =
    "/api/v1/installations/{installation_id}/data-workspaces/{data_workspace_id}/kill-switch";

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(
            "/installations/{installation_id}/policy-revisions/{revision}",
            put(put_policy_revision)
                .get(get_policy_revision)
                .layer(DefaultBodyLimit::max(MAX_POLICY_REVISION_BYTES)),
        )
        .route(
            "/installations/{installation_id}/policy-activations",
            post(activate_policy),
        )
        .route(
            "/installations/{installation_id}/policy-activations/{operation_id}",
            get(get_policy_activation),
        )
        .route(
            "/installations/{installation_id}/policy-observation",
            get(observe_policy),
        )
        .route(
            "/installations/{installation_id}/mission-operations",
            post(submit_mission_operation).get(list_mission_operations),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}",
            get(get_mission_operation),
        )
        .route(
            "/installations/{installation_id}/missions/{mission_id}/admission",
            get(observe_mission_admission),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/cancel",
            post(cancel_mission_operation),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/remove",
            post(remove_mission_operation),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/suspend-for-approval",
            post(suspend_mission_for_approval),
        )
        .route(
            "/installations/{installation_id}/mission-operations/{operation_id}/resume",
            post(resume_mission_operation),
        )
        .route(
            "/installations/{installation_id}/warm-pool/status",
            get(get_warm_pool_status),
        )
        .route(
            "/installations/{installation_id}/warm-pool/virgin-pods",
            post(admit_warm_pool_virgin_pod),
        )
        .route(
            "/installations/{installation_id}/warm-pool/claim",
            post(claim_warm_pool_pod),
        )
        .route(
            "/installations/{installation_id}/warm-pool/pods/{pod_uid}/terminate",
            post(terminate_warm_pool_pod),
        )
        .route(
            "/installations/{installation_id}/egress/browser-evaluate",
            post(evaluate_browser_egress),
        )
        .route(
            "/installations/{installation_id}/egress/mediated-connect",
            post(evaluate_mediated_connect),
        )
        .route(
            "/installations/{installation_id}/egress/c12-evaluate",
            post(evaluate_c12_egress),
        )
        .route(
            "/installations/{installation_id}/egress/browser-permits",
            post(issue_browser_egress_permit).get(list_browser_egress_permits),
        )
        .route(
            "/installations/{installation_id}/egress/browser-permits/{permit_id}",
            get(get_browser_egress_permit).delete(revoke_browser_egress_permit),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces",
            post(create_persistent_workspace).get(list_persistent_workspaces),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}",
            get(get_persistent_workspace).delete(delete_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/start",
            post(start_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/resume",
            post(start_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/pause",
            post(pause_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/sleep",
            post(pause_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/checkpoint",
            post(checkpoint_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/ui-ticket",
            post(issue_persistent_workspace_ui_ticket),
        )
        .route(
            "/installations/{installation_id}/persistent-workspaces/{workspace_id}/kill",
            post(kill_persistent_workspace),
        )
        .route(
            "/installations/{installation_id}/data-workspaces/{data_workspace_id}/kill-switch",
            post(kill_switch_data_workspace),
        )
}

pub(super) fn is_aifm_template(template: &str) -> bool {
    matches!(
        template,
        AIFM_POLICY_REVISION_PATH
            | AIFM_POLICY_ACTIVATIONS_PATH
            | AIFM_POLICY_ACTIVATION_DETAIL_PATH
            | AIFM_POLICY_OBSERVATION_PATH
            | AIFM_MISSION_OPERATIONS_PATH
            | AIFM_MISSION_OPERATION_DETAIL_PATH
            | AIFM_MISSION_ADMISSION_PATH
            | AIFM_MISSION_CANCEL_PATH
            | AIFM_MISSION_REMOVE_PATH
            | AIFM_MISSION_SUSPEND_FOR_APPROVAL_PATH
            | AIFM_MISSION_RESUME_PATH
            | AIFM_WARM_POOL_STATUS_PATH
            | AIFM_WARM_POOL_ADMIT_VIRGIN_PATH
            | AIFM_WARM_POOL_CLAIM_PATH
            | AIFM_WARM_POOL_TERMINATE_POD_PATH
            | AIFM_EGRESS_BROWSER_EVALUATE_PATH
            | AIFM_EGRESS_MEDIATED_CONNECT_PATH
            | AIFM_EGRESS_C12_EVALUATE_PATH
            | AIFM_EGRESS_BROWSER_PERMITS_PATH
            | AIFM_EGRESS_BROWSER_PERMIT_DETAIL_PATH
            | AIFM_PERSISTENT_WORKSPACES_PATH
            | AIFM_PERSISTENT_WORKSPACE_DETAIL_PATH
            | AIFM_PERSISTENT_WORKSPACE_START_PATH
            | AIFM_PERSISTENT_WORKSPACE_RESUME_PATH
            | AIFM_PERSISTENT_WORKSPACE_PAUSE_PATH
            | AIFM_PERSISTENT_WORKSPACE_SLEEP_PATH
            | AIFM_PERSISTENT_WORKSPACE_CHECKPOINT_PATH
            | AIFM_PERSISTENT_WORKSPACE_UI_TICKET_PATH
            | AIFM_PERSISTENT_WORKSPACE_KILL_PATH
            | AIFM_DATA_WORKSPACE_KILL_SWITCH_PATH
    )
}

type AifmApiResult<T> = Result<T, (StatusCode, Json<AifmErrorEnvelopeV1>)>;

fn err_response(error: AifmServiceError) -> (StatusCode, Json<AifmErrorEnvelopeV1>) {
    (error.status_code(), Json(error.envelope()))
}

fn err_code(code: AifmErrorCodeV1) -> (StatusCode, Json<AifmErrorEnvelopeV1>) {
    err_response(AifmServiceError::new(code))
}

struct AifmAuthenticated {
    service: Arc<AifmService>,
    identity: AifmMachineIdentity,
    _permit: OwnedSemaphorePermit,
}

impl FromRequestParts<GatewayState> for AifmAuthenticated {
    type Rejection = (StatusCode, Json<AifmErrorEnvelopeV1>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &GatewayState,
    ) -> Result<Self, Self::Rejection> {
        // Fail closed in Mode 1 Standalone before touching credentials, path or body.
        let Some(service) = state.aifm.as_ref().cloned() else {
            return Err(err_code(AifmErrorCodeV1::NotFound));
        };
        let identity = match service.authenticator().authenticate_headers(&parts.headers) {
            Ok(identity) => identity,
            Err(_) => {
                // 11-008: Rate-capped companion audit trail for HTTP 401 refusals.
                let audit_service = Arc::clone(&service);
                let method = parts.method.as_str().to_owned();
                let path = parts.uri.path().to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    audit_service.record_auth_refusal(
                        "auth.refused.unauthorized",
                        "unauthenticated",
                        &method,
                        &path,
                        "invalid_or_missing_bearer",
                    );
                })
                .await;
                return Err(err_code(AifmErrorCodeV1::Unauthorized));
            }
        };
        // Enforce per-credential mTLS client certificate identity pinning when configured.
        if !identity.mtls_allowed_identities.is_empty() {
            let peer_cert = parts.extensions.get::<crate::tls::PeerClientCert>();
            let mtls_ok = peer_cert.is_some_and(|cert| {
                identity
                    .mtls_allowed_identities
                    .iter()
                    .any(|allowed| cert.matches_allowed(allowed))
            });
            if !mtls_ok {
                let audit_service = Arc::clone(&service);
                let actor = identity.credential_id.clone();
                let method = parts.method.as_str().to_owned();
                let path = parts.uri.path().to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    audit_service.record_auth_refusal(
                        "auth.refused.mtls_identity_mismatch",
                        &actor,
                        &method,
                        &path,
                        "mtls_client_cert_missing_or_unauthorized",
                    );
                })
                .await;
                return Err(err_code(AifmErrorCodeV1::Forbidden));
            }
        }
        // 12B-002: Cap concurrent in-flight requests per authenticated credential.
        let Some(permit) = service.try_acquire_credential_slot(&identity.credential_id) else {
            return Err(err_code(AifmErrorCodeV1::TooManyRequests));
        };
        // 11-009 / CDX-GUARD-024 / Mandat 54: Reject forbidden identity/role override headers
        // and unexpected query strings (only list endpoints accept closed query params
        // validated via `deny_unknown_fields`).
        let allows_pagination_query = parts.method == axum::http::Method::GET
            && (parts.uri.path().ends_with("/egress/browser-permits")
                || parts.uri.path().ends_with("/persistent-workspaces")
                || parts.uri.path().ends_with("/mission-operations"));
        if super::has_forbidden_identity_header(&parts.headers)
            || (parts.uri.query().is_some() && !allows_pagination_query)
        {
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        Ok(Self {
            service,
            identity,
            _permit: permit,
        })
    }
}

async fn verify_scope_async(
    service: &Arc<AifmService>,
    identity: &AifmMachineIdentity,
    installation_id: Uuid,
) -> AifmApiResult<()> {
    let service = Arc::clone(service);
    let identity = identity.clone();
    tokio::task::spawn_blocking(move || {
        service.verify_installation_scope(&identity, installation_id)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)
}

async fn audit_forbidden_role(
    service: &Arc<AifmService>,
    identity: &AifmMachineIdentity,
    method: &'static str,
    path: &'static str,
    reason: &'static str,
) {
    let service = Arc::clone(service);
    let actor = identity.credential_id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        service.record_auth_refusal("auth.refused.forbidden", &actor, method, path, reason);
    })
    .await;
}

fn parse_canonical_uuid(raw: &str) -> Result<Uuid, (StatusCode, Json<AifmErrorEnvelopeV1>)> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw)
        .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))
}

fn parse_positive_revision(raw: &str) -> Result<u64, (StatusCode, Json<AifmErrorEnvelopeV1>)> {
    if raw.is_empty()
        || raw.len() > 19
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || raw.starts_with('0')
    {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    raw.parse::<u64>()
        .ok()
        .filter(|v| (1..=i64::MAX as u64).contains(v))
        .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))
}

fn is_length_limit_error(err: &dyn std::error::Error) -> bool {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = current {
        if e.to_string().to_ascii_lowercase().contains("length limit") {
            return true;
        }
        current = e.source();
    }
    false
}

async fn decode_strict_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    max_bytes: usize,
) -> AifmApiResult<T> {
    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        });
    if !content_type_ok {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    // 12B-002: Immediately reject declared Content-Length > max_bytes without
    // polling the request body, and reject malformed or duplicate headers.
    let mut content_lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(first) = content_lengths.next() {
        if content_lengths.next().is_some() {
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        let declared = first
            .to_str()
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))?;
        if declared > max_bytes as u64 {
            return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
        }
    }
    // 12B-002: Bound body collection wall-clock time to defeat slow-body stalls.
    let bytes = match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, max_bytes))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            if is_length_limit_error(&err) {
                return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
            }
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        Err(_) => return Err(err_code(AifmErrorCodeV1::RequestTimeout)),
    };
    if bytes.is_empty() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    if bytes.len() > max_bytes {
        return Err(err_code(AifmErrorCodeV1::PayloadTooLarge));
    }
    let value = crate::json::decode_unique(&bytes, 32)
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    serde_json::from_value(value).map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))
}

async fn put_policy_revision(
    auth: AifmAuthenticated,
    Path((installation_raw, revision_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_write_policy() || identity.tenant_id != service.tenant_id() {
        audit_forbidden_role(
            &service,
            &identity,
            "PUT",
            AIFM_POLICY_REVISION_PATH,
            if identity.tenant_id != service.tenant_id() {
                "primary_tenant_required"
            } else {
                "role_forbidden"
            },
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    if header_tenant.is_some_and(|t| t != service.tenant_id()) {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PutPolicyRevisionRequestV1 =
        decode_strict_json(&headers, body, MAX_POLICY_REVISION_BYTES).await?;
    let (status, obs) = tokio::task::spawn_blocking(move || {
        service.put_policy_revision(&identity, installation_id, revision, request)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_policy_revision(
    auth: AifmAuthenticated,
    Path((installation_raw, revision_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    let obs = tokio::task::spawn_blocking(move || {
        service.get_policy_revision(&identity, installation_id, revision)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn activate_policy(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_write_policy() || identity.tenant_id != service.tenant_id() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_POLICY_ACTIVATIONS_PATH,
            if identity.tenant_id != service.tenant_id() {
                "primary_tenant_required"
            } else {
                "role_forbidden"
            },
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    if header_tenant.is_some_and(|t| t != service.tenant_id()) {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PolicyActivationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = tokio::task::spawn_blocking(move || {
        service.activate_policy(&identity, installation_id, request)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_policy_activation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    let obs = tokio::task::spawn_blocking(move || {
        service.get_policy_activation(&identity, installation_id, operation_id)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn observe_policy(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let obs =
        tokio::task::spawn_blocking(move || service.observe_policy(&identity, installation_id))
            .await
            .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
            .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

fn bind_observation_egress(state: &GatewayState, obs: &MissionObservationV1) {
    let tenant_id = obs.tenant_id.to_string();
    let op_id = obs.operation_id.to_string();
    let attempt_id = obs.mission.attempt_id.to_string();
    state.kill_switch().bind_mission_egress(
        &tenant_id,
        obs.mission.mission_id,
        Some(&op_id),
        obs.pod_uid.as_deref(),
        Some(&attempt_id),
    );
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ListDataWorkspaceScopedQuery {
    #[serde(default)]
    data_workspace_id: Option<String>,
}

const HEADER_AIFM_TENANT_ID: &str = "x-aiguard-tenant-id";

fn extract_optional_tenant_header(headers: &HeaderMap) -> AifmApiResult<Option<Uuid>> {
    let mut vals = headers.get_all(HEADER_AIFM_TENANT_ID).iter();
    let Some(val) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    let s = val
        .to_str()
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?
        .trim();
    if s.is_empty() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    Ok(Some(parse_canonical_uuid(s)?))
}

fn merge_tenant_scope(
    body_id: Option<Uuid>,
    header_id: Option<Uuid>,
) -> AifmApiResult<Option<Uuid>> {
    if let Some(id) = body_id
        && id.is_nil()
    {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    if let (Some(b), Some(h)) = (body_id, header_id)
        && b != h
    {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    Ok(body_id.or(header_id))
}

fn resolve_request_tenant(
    service: &AifmService,
    mut identity: AifmMachineIdentity,
    header_tenant: Option<Uuid>,
) -> AifmApiResult<(AifmMachineIdentity, Uuid)> {
    let effective = service
        .resolve_effective_tenant(&identity, header_tenant)
        .map_err(err_response)?;
    identity.tenant_id = effective;
    Ok((identity, effective))
}

fn extract_optional_data_workspace_header(headers: &HeaderMap) -> AifmApiResult<Option<Uuid>> {
    let Some(val) = headers.get(crate::observability::HEADER_DATA_WORKSPACE_ID) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?
        .trim();
    if s.is_empty() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    Ok(Some(parse_canonical_uuid(s)?))
}

fn merge_data_workspace_scope(
    body_id: Option<Uuid>,
    header_id: Option<Uuid>,
) -> AifmApiResult<Option<Uuid>> {
    if let Some(id) = body_id
        && id.is_nil()
    {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    if let (Some(b), Some(h)) = (body_id, header_id)
        && b != h
    {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    Ok(body_id.or(header_id))
}

fn attach_aifm_log_meta(resp: &mut Response, tenant_id: Uuid, data_workspace_id: Option<Uuid>) {
    resp.extensions_mut()
        .insert(crate::observability::ResponseLogMeta {
            tenant_id: Some(tenant_id.to_string()),
            data_workspace_id: data_workspace_id.map(|id| id.to_string()),
            actor_type: Some("service"),
            error_code: None,
        });
}

async fn submit_mission_operation(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_OPERATIONS_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut request: MissionOperationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let _ = merge_tenant_scope(Some(request.mission.tenant_id), header_tenant)?;
    request.mission.data_workspace_id =
        merge_data_workspace_scope(request.mission.data_workspace_id, header_dws)?;
    let (status, obs) = service
        .submit_mission_operation(&identity, installation_id, request)
        .await
        .map_err(err_response)?;
    bind_observation_egress(&state, &obs);
    let tenant_id = obs.tenant_id;
    let dws_id = obs.mission.data_workspace_id;
    let mut resp = (status, Json(obs)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn list_mission_operations(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    query: Result<
        axum::extract::Query<ListDataWorkspaceScopedQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let axum::extract::Query(q) = query.map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    let query_dws = match q.data_workspace_id {
        Some(raw) => Some(parse_canonical_uuid(&raw)?),
        None => None,
    };
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let dws_filter = merge_data_workspace_scope(query_dws, header_dws)?;
    let list = tokio::task::spawn_blocking(move || {
        service.list_mission_operations_scoped(&identity, installation_id, dws_filter, 200)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(list)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_filter);
    Ok(resp)
}

async fn get_mission_operation(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let obs = service
        .get_mission_operation(&identity, installation_id, operation_id)
        .await
        .map_err(err_response)?;
    if let Some(req_dws) = header_dws
        && obs.mission.data_workspace_id != Some(req_dws)
    {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    bind_observation_egress(&state, &obs);
    let tenant_id = obs.tenant_id;
    let dws_id = obs.mission.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(obs)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn observe_mission_admission(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, mission_raw)): Path<(String, String)>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let mission_id = parse_canonical_uuid(&mission_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let view = service
        .observe_mission_admission(&identity, installation_id, mission_id)
        .await
        .map_err(err_response)?;
    if let Some(req_dws) = header_dws
        && view.mission.data_workspace_id != Some(req_dws)
    {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    state.kill_switch().bind_mission_egress(
        &view.mission.tenant_id.to_string(),
        view.mission.mission_id,
        Some(&view.operation_id.to_string()),
        view.pod_uid.as_deref(),
        Some(&view.mission.attempt_id.to_string()),
    );
    let tenant_id = view.mission.tenant_id;
    let dws_id = view.mission.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(view)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn cancel_mission_operation(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_CANCEL_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, effective_tenant) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    request.data_workspace_id = merge_data_workspace_scope(request.data_workspace_id, header_dws)?;
    let req_id = request.request_id;
    let req_reason = request
        .reason
        .clone()
        .unwrap_or_else(|| "cancelled_by_operator".into());
    let cancel_result = service
        .cancel_mission_operation(&identity, installation_id, operation_id, request)
        .await;

    // Even if Kubernetes deletion returned a transient error (e.g. 503), `AifmStore`
    // has already durably committed the cancellation; activate the live kill-switch
    // and durable GuardPort revocation immediately so the live Pod is cut off!
    match cancel_result {
        Ok((status, obs)) => {
            bind_observation_egress(&state, &obs);
            let tenant_id = obs.tenant_id.to_string();
            let revocation_id = format!("aifm-cancel-{req_id}");
            state.kill_switch().activate(KillSwitchRecord {
                revocation_id: revocation_id.clone(),
                scope: KillSwitchScope::Mission {
                    tenant_id: tenant_id.clone(),
                    mission_id: obs.mission.mission_id,
                },
                reason: req_reason.clone(),
                actor_id: identity.credential_id.clone(),
                revoked_at_ms: chrono::Utc::now().timestamp_millis(),
            });
            guard_v1::record_durable_mission_revocation(
                &state,
                &tenant_id,
                obs.mission.mission_id,
                revocation_id,
                identity.credential_id,
                req_reason,
            )
            .await;

            Ok((status, Json(obs)).into_response())
        }
        Err(err) => {
            if let Some((mission_id, pod_uid, true)) = service
                .lookup_operation_kill_switch_target_for_tenant(operation_id, effective_tenant)
            {
                let tenant_id = effective_tenant.to_string();
                let revocation_id = format!("aifm-cancel-{req_id}");
                state.kill_switch().bind_mission_egress(
                    &tenant_id,
                    mission_id,
                    Some(&operation_id.to_string()),
                    pod_uid.as_deref(),
                    None,
                );
                state.kill_switch().activate(KillSwitchRecord {
                    revocation_id: revocation_id.clone(),
                    scope: KillSwitchScope::Mission {
                        tenant_id: tenant_id.clone(),
                        mission_id,
                    },
                    reason: req_reason.clone(),
                    actor_id: identity.credential_id.clone(),
                    revoked_at_ms: chrono::Utc::now().timestamp_millis(),
                });
                guard_v1::record_durable_mission_revocation(
                    &state,
                    &tenant_id,
                    mission_id,
                    revocation_id,
                    identity.credential_id,
                    req_reason,
                )
                .await;
            }
            Err(err_response(err))
        }
    }
}

async fn remove_mission_operation(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_REMOVE_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    request.data_workspace_id = merge_data_workspace_scope(request.data_workspace_id, header_dws)?;
    let req_id = request.request_id;
    let req_reason = request
        .reason
        .clone()
        .unwrap_or_else(|| "removed_by_operator".into());
    let (status, obs) = service
        .remove_mission_operation(&identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    state.kill_switch().activate(KillSwitchRecord {
        revocation_id: format!("aifm-remove-{req_id}"),
        scope: KillSwitchScope::WorkerEgress {
            tenant_id: obs.tenant_id.to_string(),
            session_id: obs.operation_id.to_string(),
            worker_id: obs.pod_uid.clone().unwrap_or_default(),
        },
        reason: req_reason,
        actor_id: identity.credential_id,
        revoked_at_ms: chrono::Utc::now().timestamp_millis(),
    });
    Ok((status, Json(obs)).into_response())
}

async fn suspend_mission_for_approval(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_SUSPEND_FOR_APPROVAL_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, effective_tenant) = resolve_request_tenant(&service, identity, header_tenant)?;
    // ASTRA-009/010 administrative freeze keeps `AifmService::suspend_mission_for_approval`
    // pinned to `self.tenant_id`; refuse secondary-tenant callers fail-closed here so they
    // can never mutate a primary-tenant operation.
    if effective_tenant != service.tenant_id() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut request: MissionSuspendForApprovalRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    request.data_workspace_id = merge_data_workspace_scope(request.data_workspace_id, header_dws)?;
    let req_id = request.request_id;
    let suspend_result = service
        .suspend_mission_for_approval(&identity, installation_id, operation_id, request)
        .await;

    match suspend_result {
        Ok((status, obs)) => {
            // Revoke any lingering egress permits bound to the destroyed Pod 1 (without
            // revoking `mission_id` itself, so Pod 2 can resume cleanly after approval).
            let pod1_uid = obs
                .approval_checkpoint
                .as_ref()
                .and_then(|c| c.pod1_uid.clone())
                .or_else(|| obs.pod_uid.clone())
                .unwrap_or_default();
            state.kill_switch().activate(KillSwitchRecord {
                revocation_id: format!("aifm-suspend-{req_id}"),
                scope: KillSwitchScope::WorkerEgress {
                    tenant_id: obs.tenant_id.to_string(),
                    session_id: obs.operation_id.to_string(),
                    worker_id: pod1_uid,
                },
                reason: "suspended_for_approval_pod1_destroyed".into(),
                actor_id: identity.credential_id,
                revoked_at_ms: chrono::Utc::now().timestamp_millis(),
            });

            Ok((status, Json(obs)).into_response())
        }
        Err(err) => {
            if let Some((_, pod_uid, true)) =
                service.lookup_operation_kill_switch_target(operation_id)
            {
                state.kill_switch().activate(KillSwitchRecord {
                    revocation_id: format!("aifm-suspend-{req_id}"),
                    scope: KillSwitchScope::WorkerEgress {
                        tenant_id: service.tenant_id().to_string(),
                        session_id: operation_id.to_string(),
                        worker_id: pod_uid.unwrap_or_default(),
                    },
                    reason: "suspended_for_approval_k8s_pending".into(),
                    actor_id: identity.credential_id,
                    revoked_at_ms: chrono::Utc::now().timestamp_millis(),
                });
            }
            Err(err_response(err))
        }
    }
}

async fn resume_mission_operation(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_MISSION_RESUME_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut request: MissionResumeRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    request.data_workspace_id = merge_data_workspace_scope(request.data_workspace_id, header_dws)?;
    let (status, obs) = service
        .resume_mission_operation(&identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    bind_observation_egress(&state, &obs);
    let tenant_id = obs.tenant_id;
    let dws_id = obs.mission.data_workspace_id;
    let mut resp = (status, Json(obs)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn get_warm_pool_status(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    if !identity.role.can_read_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "GET",
            AIFM_WARM_POOL_STATUS_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let snapshot =
        tokio::task::spawn_blocking(move || service.warm_pool_status(&identity, installation_id))
            .await
            .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
            .map_err(err_response)?;
    Ok((StatusCode::OK, Json(snapshot)).into_response())
}

async fn admit_warm_pool_virgin_pod(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() || identity.tenant_id != service.tenant_id() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_WARM_POOL_ADMIT_VIRGIN_PATH,
            if identity.tenant_id != service.tenant_id() {
                "primary_tenant_required"
            } else {
                "role_forbidden"
            },
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    if header_tenant.is_some_and(|t| t != service.tenant_id()) {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let candidate: VirginPodCandidateV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let pod_uid = tokio::task::spawn_blocking(move || {
        service.warm_pool_admit_virgin(&identity, installation_id, candidate)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "pod_uid": pod_uid.as_str(),
            "state": "virgin",
            "attestation_mode": "caller_declared_unobserved"
        })),
    )
        .into_response())
}

async fn claim_warm_pool_pod(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_WARM_POOL_CLAIM_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut binding: AttemptBindingV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let _ = merge_tenant_scope(Some(binding.tenant_id), header_tenant)?;
    binding.data_workspace_id = merge_data_workspace_scope(binding.data_workspace_id, header_dws)?;
    let ks = Arc::clone(state.kill_switch());
    let receipt = tokio::task::spawn_blocking(move || {
        service.warm_pool_claim(&identity, installation_id, binding, &ks)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    // Bind the newly claimed warm-pool pod into the live kill-switch coordinator so
    // any revocation of its mission immediately revokes its egress permits too.
    state.kill_switch().bind_mission_egress(
        &receipt.binding.tenant_id.to_string(),
        receipt.binding.mission_id,
        None,
        Some(receipt.pod_uid.as_str()),
        Some(&receipt.binding.attempt_id.to_string()),
    );
    let tenant_id = receipt.binding.tenant_id;
    let dws_id = receipt.binding.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(receipt)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn terminate_warm_pool_pod(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, pod_uid_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_WARM_POOL_TERMINATE_POD_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, effective_tenant) = resolve_request_tenant(&service, identity, header_tenant)?;
    let req: WarmPoolTerminateRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let tenant_id = effective_tenant.to_string();
    let actor_id = identity.credential_id.clone();
    let pod_uid_for_ks = pod_uid_raw.clone();
    let reason_code = req.reason.code().to_owned();
    let confirm_destroyed = req.confirm_destroyed;
    tokio::task::spawn_blocking(move || {
        service.warm_pool_terminate_pod(&identity, installation_id, &pod_uid_raw, req)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    // Immediately revoke any egress permits bound to the terminated pod UID.
    state.kill_switch().activate(KillSwitchRecord {
        revocation_id: format!("aifm-warmpool-term-{}", Uuid::new_v4()),
        scope: KillSwitchScope::WorkerEgress {
            tenant_id,
            session_id: String::new(),
            worker_id: pod_uid_for_ks.clone(),
        },
        reason: reason_code,
        actor_id,
        revoked_at_ms: chrono::Utc::now().timestamp_millis(),
    });
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "pod_uid": pod_uid_for_ks,
            "state": "terminated",
            "destroyed_confirmed": confirm_destroyed
        })),
    )
        .into_response())
}

async fn evaluate_browser_egress(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_evaluate_egress() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_EGRESS_BROWSER_EVALUATE_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let req: BrowserEgressEvaluateRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let _ = merge_tenant_scope(Some(req.profile.tenant_id), header_tenant)?;
    let ks = Arc::clone(state.kill_switch());
    let decision = tokio::task::spawn_blocking(move || {
        service.evaluate_browser_egress(&identity, installation_id, req, &ks)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(decision)).into_response())
}

async fn evaluate_mediated_connect(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_evaluate_egress() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_EGRESS_MEDIATED_CONNECT_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let req: crate::aifm::MediatedConnectRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let ks = Arc::clone(state.kill_switch());
    let decision = tokio::task::spawn_blocking(move || {
        service.evaluate_mediated_connect_scoped(
            &identity,
            installation_id,
            header_tenant,
            req,
            &ks,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(decision)).into_response())
}

async fn evaluate_c12_egress(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_EGRESS_C12_EVALUATE_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let req: C12EgressEvaluateRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let _ = merge_tenant_scope(Some(req.profile.tenant_id), header_tenant)?;
    let ks = Arc::clone(state.kill_switch());
    let decision = tokio::task::spawn_blocking(move || {
        service.evaluate_c12_egress(&identity, installation_id, req, &ks)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(decision)).into_response())
}

async fn issue_browser_egress_permit(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_EGRESS_BROWSER_PERMITS_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let req: IssueBrowserEgressPermitRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let ks = Arc::clone(state.kill_switch());
    let (status, permit) = tokio::task::spawn_blocking(move || {
        service.issue_browser_egress_permit_http(&identity, installation_id, req, &ks)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((status, Json(permit)).into_response())
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ListBrowserPermitsQuery {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    mission_id: Option<String>,
    #[serde(default)]
    data_workspace_id: Option<String>,
}

async fn list_browser_egress_permits(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    query: Result<
        axum::extract::Query<ListBrowserPermitsQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let axum::extract::Query(q) = query.map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    let mission_id = match q.mission_id {
        Some(raw) => Some(parse_canonical_uuid(&raw)?),
        None => None,
    };
    let query_dws = match q.data_workspace_id {
        Some(raw) => Some(parse_canonical_uuid(&raw)?),
        None => None,
    };
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let data_workspace_id = merge_data_workspace_scope(query_dws, header_dws)?;
    let list = tokio::task::spawn_blocking(move || {
        service.list_browser_egress_permits_scoped_http(
            &identity,
            installation_id,
            mission_id,
            data_workspace_id,
            q.cursor.as_deref(),
            q.limit,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(list)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, data_workspace_id);
    Ok(resp)
}

async fn get_browser_egress_permit(
    auth: AifmAuthenticated,
    Path((installation_raw, permit_id_raw)): Path<(String, String)>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let permit = tokio::task::spawn_blocking(move || {
        service.get_browser_egress_permit_http(&identity, installation_id, &permit_id_raw)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(permit)).into_response())
}

async fn revoke_browser_egress_permit(
    auth: AifmAuthenticated,
    Path((installation_raw, permit_id_raw)): Path<(String, String)>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "DELETE",
            AIFM_EGRESS_BROWSER_PERMIT_DETAIL_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let resp = tokio::task::spawn_blocking(move || {
        service.revoke_browser_egress_permit_http(&identity, installation_id, &permit_id_raw)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    Ok((StatusCode::OK, Json(resp)).into_response())
}

// -----------------------------------------------------------------------------
// Mode 2 Persistent Unleash Workspaces (Mandat 41 — aifm.persistent-workspace.v1)
// -----------------------------------------------------------------------------

async fn decode_optional_strict_json<T: DeserializeOwned + Default>(
    headers: &HeaderMap,
    body: Body,
    max_bytes: usize,
) -> AifmApiResult<T> {
    let bytes = tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, max_bytes))
        .await
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?
        .map_err(|err| {
            if is_length_limit_error(&err) {
                err_code(AifmErrorCodeV1::PayloadTooLarge)
            } else {
                err_code(AifmErrorCodeV1::InvalidRequest)
            }
        })?;
    if bytes.is_empty() {
        return Ok(T::default());
    }
    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        });
    if !content_type_ok {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    let value = crate::json::decode_unique(&bytes, 16)
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    serde_json::from_value(value).map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))
}

fn extract_optional_owner_header(headers: &HeaderMap) -> AifmApiResult<Option<String>> {
    let Some(val) = headers.get("x-aiguard-owner-principal") else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?
        .trim();
    if s.is_empty() {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
    }
    Ok(Some(s.to_owned()))
}

async fn create_persistent_workspace(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACES_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut req: CreatePersistentWorkspaceRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    req.tenant_id = merge_tenant_scope(req.tenant_id, header_tenant)?;
    req.data_workspace_id = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let record = tokio::task::spawn_blocking(move || {
        service.create_persistent_workspace(&identity, installation_id, req)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let tenant_id = record.tenant_id;
    let dws_id = record.data_workspace_id;
    let mut resp = (StatusCode::CREATED, Json(record)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn list_persistent_workspaces(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    query: Result<
        axum::extract::Query<ListDataWorkspaceScopedQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let axum::extract::Query(q) = query.map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    let query_dws = match q.data_workspace_id {
        Some(raw) => Some(parse_canonical_uuid(&raw)?),
        None => None,
    };
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let owner_filter = extract_optional_owner_header(&headers)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let dws_filter = merge_data_workspace_scope(query_dws, header_dws)?;
    let list = tokio::task::spawn_blocking(move || {
        service.list_persistent_workspaces_scoped(
            &identity,
            installation_id,
            owner_filter.as_deref(),
            dws_filter,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(list)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_filter);
    Ok(resp)
}

async fn get_persistent_workspace(
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let owner_scope = extract_optional_owner_header(&headers)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let record = tokio::task::spawn_blocking(move || {
        service.get_persistent_workspace_scoped(
            &identity,
            installation_id,
            workspace_id,
            owner_scope.as_deref(),
            header_dws,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let tenant_id = record.tenant_id;
    let dws_id = record.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(record)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn start_persistent_workspace(
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACE_START_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut req: PersistentWorkspaceActionRequestV1 =
        decode_optional_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    req.data_workspace_id = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let record = tokio::task::spawn_blocking(move || {
        service.start_persistent_workspace(&identity, installation_id, workspace_id, req)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let tenant_id = record.tenant_id;
    let dws_id = record.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(record)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn pause_persistent_workspace(
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACE_PAUSE_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, _) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut req: PersistentWorkspaceActionRequestV1 =
        decode_optional_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    req.data_workspace_id = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let record = tokio::task::spawn_blocking(move || {
        service.pause_persistent_workspace(&identity, installation_id, workspace_id, req)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let tenant_id = record.tenant_id;
    let dws_id = record.data_workspace_id;
    let mut resp = (StatusCode::OK, Json(record)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn checkpoint_persistent_workspace(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service: _,
        identity,
        _permit,
    } = auth;
    let service = state
        .aifm
        .as_ref()
        .cloned()
        .ok_or_else(|| err_code(AifmErrorCodeV1::NotFound))?;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACE_CHECKPOINT_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let req: PersistentWorkspaceActionRequestV1 =
        decode_optional_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let expected_dws = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let ckpt = tokio::task::spawn_blocking(move || {
        service.checkpoint_persistent_workspace_scoped(
            &identity,
            installation_id,
            workspace_id,
            expected_dws,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(ckpt)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, expected_dws);
    Ok(resp)
}

async fn issue_persistent_workspace_ui_ticket(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service,
        identity,
        _permit,
    } = auth;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACE_UI_TICKET_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut req: IssueUiTicketRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    req.data_workspace_id = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let ks = Arc::clone(state.kill_switch());
    let ticket = tokio::task::spawn_blocking(move || {
        service.issue_persistent_workspace_ui_ticket(
            &identity,
            installation_id,
            workspace_id,
            req,
            &ks,
        )
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let dws_id = ticket.data_workspace_id;
    let mut resp = (StatusCode::CREATED, Json(ticket)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn kill_persistent_workspace(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service: _,
        identity,
        _permit,
    } = auth;
    let service = state
        .aifm
        .as_ref()
        .cloned()
        .ok_or_else(|| err_code(AifmErrorCodeV1::NotFound))?;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let workspace_id = parse_canonical_uuid(&workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_PERSISTENT_WORKSPACE_KILL_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    let header_dws = extract_optional_data_workspace_header(&headers)?;
    let mut req: KillPersistentWorkspaceRequestV1 =
        decode_optional_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    req.data_workspace_id = merge_data_workspace_scope(req.data_workspace_id, header_dws)?;
    let ks = Arc::clone(state.kill_switch());
    let dws_id = req.data_workspace_id;
    let resp_body = tokio::task::spawn_blocking(move || {
        service.kill_persistent_workspace(&identity, installation_id, workspace_id, req, &ks)
    })
    .await
    .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
    .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(resp_body)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, dws_id);
    Ok(resp)
}

async fn delete_persistent_workspace(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    kill_persistent_workspace(
        State(state),
        auth,
        Path((installation_raw, workspace_raw)),
        headers,
        body,
    )
    .await
}

async fn kill_switch_data_workspace(
    State(state): State<GatewayState>,
    auth: AifmAuthenticated,
    Path((installation_raw, data_workspace_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let AifmAuthenticated {
        service: _,
        identity,
        _permit,
    } = auth;
    let service = state
        .aifm
        .as_ref()
        .cloned()
        .ok_or_else(|| err_code(AifmErrorCodeV1::NotFound))?;
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let data_workspace_id = parse_canonical_uuid(&data_workspace_raw)?;
    verify_scope_async(&service, &identity, installation_id).await?;
    if !identity.role.can_operate_mission() {
        audit_forbidden_role(
            &service,
            &identity,
            "POST",
            AIFM_DATA_WORKSPACE_KILL_SWITCH_PATH,
            "role_forbidden",
        )
        .await;
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let header_tenant = extract_optional_tenant_header(&headers)?;
    let (identity, tenant_id) = resolve_request_tenant(&service, identity, header_tenant)?;
    if let Some(hdr_dws) = extract_optional_data_workspace_header(&headers)?
        && hdr_dws != data_workspace_id
    {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let req: DataWorkspaceKillSwitchRequestV1 =
        decode_optional_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .unwrap_or("data_workspace_kill_switch")
        .to_owned();
    let revocation_id = format!("dws-ks-{}", Uuid::new_v4());
    let ks = Arc::clone(state.kill_switch());
    let report = service
        .kill_switch_revoke_data_workspace_for_tenant(
            tenant_id,
            data_workspace_id,
            &revocation_id,
            &identity.credential_id,
            &reason,
            req.remove_volumes,
            &ks,
        )
        .await
        .map_err(err_response)?;
    let mut resp = (StatusCode::OK, Json(report)).into_response();
    attach_aifm_log_meta(&mut resp, tenant_id, Some(data_workspace_id));
    Ok(resp)
}
