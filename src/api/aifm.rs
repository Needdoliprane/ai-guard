//! HTTP handlers for the Mode 2 AIFM-023 control plane under
//! `/api/v1/installations/{installation_id}/...`.
//!
//! Authentication (`AifmAuthenticated`) always runs BEFORE parsing `Path` or
//! consuming request bodies. In Mode 1 Standalone (`state.aifm == None`), all
//! routes fail closed with `404 Not Found`.
use super::GatewayState;
use crate::aifm::{
    AifmErrorCodeV1, AifmErrorEnvelopeV1, AifmMachineIdentity, AifmService, AifmServiceError,
    MissionMutationRequestV1, MissionOperationRequestV1, PolicyActivationRequestV1,
    PutPolicyRevisionRequestV1,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRequestParts, Path},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::de::DeserializeOwned;
use std::sync::Arc;
use uuid::Uuid;

const MAX_CONTROL_JSON_BYTES: usize = 64 * 1024;
const MAX_POLICY_REVISION_BYTES: usize = 2 * 1024 * 1024;

pub(super) const AIFM_POLICY_REVISION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-revisions/{revision}";
pub(super) const AIFM_POLICY_ACTIVATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations";
pub(super) const AIFM_POLICY_ACTIVATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-activations/{operation_id}";
pub(super) const AIFM_POLICY_OBSERVATION_PATH: &str =
    "/api/v1/installations/{installation_id}/policy-observation";
pub(super) const AIFM_MISSION_OPERATIONS_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations";
pub(super) const AIFM_MISSION_OPERATION_DETAIL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}";
pub(super) const AIFM_MISSION_ADMISSION_PATH: &str =
    "/api/v1/installations/{installation_id}/missions/{mission_id}/admission";
pub(super) const AIFM_MISSION_CANCEL_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel";
pub(super) const AIFM_MISSION_REMOVE_PATH: &str =
    "/api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove";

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
            post(submit_mission_operation),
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
}

pub(super) fn route_gate_allows(
    method: &axum::http::Method,
    template: &str,
    has_query: bool,
) -> bool {
    if has_query {
        return false;
    }
    matches!(
        (method.as_str(), template),
        ("PUT" | "GET", AIFM_POLICY_REVISION_PATH)
            | ("POST", AIFM_POLICY_ACTIVATIONS_PATH)
            | ("GET", AIFM_POLICY_ACTIVATION_DETAIL_PATH)
            | ("GET", AIFM_POLICY_OBSERVATION_PATH)
            | ("POST", AIFM_MISSION_OPERATIONS_PATH)
            | ("GET", AIFM_MISSION_OPERATION_DETAIL_PATH)
            | ("GET", AIFM_MISSION_ADMISSION_PATH)
            | ("POST", AIFM_MISSION_CANCEL_PATH)
            | ("POST", AIFM_MISSION_REMOVE_PATH)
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
        let identity = service
            .authenticator()
            .authenticate_headers(&parts.headers)
            .map_err(|_| err_code(AifmErrorCodeV1::Unauthorized))?;
        if parts.uri.query().is_some() {
            return Err(err_code(AifmErrorCodeV1::InvalidRequest));
        }
        Ok(Self { service, identity })
    }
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
        .filter(|v| *v >= 1 && *v <= i64::MAX as u64)
        .ok_or_else(|| err_code(AifmErrorCodeV1::InvalidRequest))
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
    let bytes = axum::body::to_bytes(body, max_bytes)
        .await
        .map_err(|_| err_code(AifmErrorCodeV1::InvalidRequest))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(err_code(AifmErrorCodeV1::InvalidRequest));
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
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    auth.service
        .verify_installation_scope(&auth.identity, installation_id)
        .map_err(err_response)?;
    if !auth.identity.role.can_write_policy() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PutPolicyRevisionRequestV1 =
        decode_strict_json(&headers, body, MAX_POLICY_REVISION_BYTES).await?;
    let service = auth.service;
    let identity = auth.identity;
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
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let revision = parse_positive_revision(&revision_raw)?;
    let service = auth.service;
    let identity = auth.identity;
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
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    auth.service
        .verify_installation_scope(&auth.identity, installation_id)
        .map_err(err_response)?;
    if !auth.identity.role.can_write_policy() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: PolicyActivationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let service = auth.service;
    let identity = auth.identity;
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
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    let service = auth.service;
    let identity = auth.identity;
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
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let service = auth.service;
    let identity = auth.identity;
    let obs =
        tokio::task::spawn_blocking(move || service.observe_policy(&identity, installation_id))
            .await
            .map_err(|_| err_code(AifmErrorCodeV1::ServiceUnavailable))?
            .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn submit_mission_operation(
    auth: AifmAuthenticated,
    Path(installation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    auth.service
        .verify_installation_scope(&auth.identity, installation_id)
        .map_err(err_response)?;
    if !auth.identity.role.can_operate_mission() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionOperationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = auth
        .service
        .submit_mission_operation(&auth.identity, installation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn get_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    let obs = auth
        .service
        .get_mission_operation(&auth.identity, installation_id, operation_id)
        .await
        .map_err(err_response)?;
    Ok((StatusCode::OK, Json(obs)).into_response())
}

async fn observe_mission_admission(
    auth: AifmAuthenticated,
    Path((installation_raw, mission_raw)): Path<(String, String)>,
) -> AifmApiResult<Response> {
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let mission_id = parse_canonical_uuid(&mission_raw)?;
    let view = auth
        .service
        .observe_mission_admission(&auth.identity, installation_id, mission_id)
        .await
        .map_err(err_response)?;
    Ok((StatusCode::OK, Json(view)).into_response())
}

async fn cancel_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    auth.service
        .verify_installation_scope(&auth.identity, installation_id)
        .map_err(err_response)?;
    if !auth.identity.role.can_operate_mission() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = auth
        .service
        .cancel_mission_operation(&auth.identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}

async fn remove_mission_operation(
    auth: AifmAuthenticated,
    Path((installation_raw, operation_raw)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> AifmApiResult<Response> {
    let installation_id = parse_canonical_uuid(&installation_raw)?;
    let operation_id = parse_canonical_uuid(&operation_raw)?;
    auth.service
        .verify_installation_scope(&auth.identity, installation_id)
        .map_err(err_response)?;
    if !auth.identity.role.can_operate_mission() {
        return Err(err_code(AifmErrorCodeV1::Forbidden));
    }
    let request: MissionMutationRequestV1 =
        decode_strict_json(&headers, body, MAX_CONTROL_JSON_BYTES).await?;
    let (status, obs) = auth
        .service
        .remove_mission_operation(&auth.identity, installation_id, operation_id, request)
        .await
        .map_err(err_response)?;
    Ok((status, Json(obs)).into_response())
}
