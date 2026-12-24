//! Authenticated human dashboard routes for Mode 2 Persistent Unleash Workspaces (Mandat 41):
//! - `GET  /api/v1/human/persistent-workspaces`
//! - `POST /api/v1/human/persistent-workspaces/{workspace_id}/pause`
//! - `POST /api/v1/human/persistent-workspaces/{workspace_id}/kill`
//!
//! Security guarantees:
//! - Tenant, principal, and capabilities come strictly from verified Rust human auth +
//!   `X-AI-Guard-Context` (never headers, query parameters, or JSON bodies).
//! - Standard users only see and act on workspaces where `owner_principal_id` matches
//!   their canonical principal; `Administration` mode extends both to the whole tenant.
//!   Pause and kill require `StopSession` in every mode.
//! - Re-verifies active human context (`verify_still_active`) BEFORE executing any
//!   mutating action (PNC-G4), and forwards Kill-Switch revocations directly to
//!   `KillSwitchCoordinator` so live WebSockets/SSE drop immediately.

use super::*;
use crate::aifm::{
    DataWorkspaceKillSwitchRequestV1, DataWorkspaceKillSwitchResponseV1,
    persistent_workspaces::{
        KillPersistentWorkspaceRequestV1, PERSISTENT_WORKSPACE_SCHEMA_V1,
        PersistentWorkspaceActionRequestV1,
    },
};
use uuid::Uuid;

pub(crate) const PERSISTENT_WORKSPACES_ROUTE: &str = "/human/persistent-workspaces";
pub(crate) const PERSISTENT_WORKSPACE_PAUSE_ROUTE: &str =
    "/human/persistent-workspaces/{workspace_id}/pause";
pub(crate) const PERSISTENT_WORKSPACE_KILL_ROUTE: &str =
    "/human/persistent-workspaces/{workspace_id}/kill";
pub(crate) const PERSISTENT_WORKSPACE_UI_TICKET_ROUTE: &str =
    "/human/persistent-workspaces/{workspace_id}/ui-ticket";
pub(crate) const DATA_WORKSPACE_KILL_SWITCH_ROUTE: &str =
    "/human/data-workspaces/{data_workspace_id}/kill-switch";

const CONTROL_BODY_MAX_BYTES: usize = 4 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(in crate::api) fn is_persistent_workspace_human_template(template: &str) -> bool {
    matches!(
        template.strip_prefix(super::super::API_PREFIX),
        Some(
            PERSISTENT_WORKSPACES_ROUTE
                | PERSISTENT_WORKSPACE_PAUSE_ROUTE
                | PERSISTENT_WORKSPACE_KILL_ROUTE
                | PERSISTENT_WORKSPACE_UI_TICKET_ROUTE
                | DATA_WORKSPACE_KILL_SWITCH_ROUTE
        )
    )
}

pub(in crate::api) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(PERSISTENT_WORKSPACES_ROUTE, get(list_workspaces))
        .route(
            PERSISTENT_WORKSPACE_PAUSE_ROUTE,
            post(pause_workspace)
                .layer(axum::extract::DefaultBodyLimit::max(CONTROL_BODY_MAX_BYTES)),
        )
        .route(
            PERSISTENT_WORKSPACE_KILL_ROUTE,
            post(kill_workspace)
                .layer(axum::extract::DefaultBodyLimit::max(CONTROL_BODY_MAX_BYTES)),
        )
        .route(
            PERSISTENT_WORKSPACE_UI_TICKET_ROUTE,
            post(issue_ui_ticket)
                .layer(axum::extract::DefaultBodyLimit::max(CONTROL_BODY_MAX_BYTES)),
        )
        .route(
            DATA_WORKSPACE_KILL_SWITCH_ROUTE,
            post(kill_data_workspace)
                .layer(axum::extract::DefaultBodyLimit::max(CONTROL_BODY_MAX_BYTES)),
        )
}

struct HumanWorkspaceCaller {
    tenant_id: String,
    principal_id: String,
    is_admin: bool,
    can_stop: bool,
}

fn canonical_human_principal_id(principal: &PrincipalRefV1) -> ApiResult<String> {
    match principal {
        PrincipalRefV1::HumanLocal {
            installation_id,
            account_id,
        } => Ok(format!("local:{installation_id}:{account_id}")),
        PrincipalRefV1::HumanOidc { issuer, subject } => {
            let issuer_hash = hex::encode(&Sha256::digest(issuer.as_bytes())[..16]);
            let subject_hash = hex::encode(&Sha256::digest(subject.as_bytes())[..16]);
            Ok(format!("oidc:{issuer_hash}:{subject_hash}"))
        }
        PrincipalRefV1::LegacyControl { .. } | PrincipalRefV1::TrustedControl { .. } => {
            Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "Persistent workspace dashboard routes require a nominative human identity.",
                "review_permissions",
            ))
        }
    }
}

fn parse_workspace_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw)
        .ok_or_else(|| {
            failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Check the persistent workspace identifier, then try again.",
                "retry",
            )
        })
}

async fn resolve_caller(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    require_stop: bool,
) -> ApiResult<(Arc<RegisteredContext>, HumanWorkspaceCaller)> {
    let headers_owned = headers.clone();
    let selected = headers.clone();
    let resolve = move |state: GatewayState, proof: VerifiedHuman| {
        let (context, tenant, scope) = if require_stop {
            selected_context_for_writer(&state, &proof, &headers_owned)?
        } else {
            selected_context(&state, &proof, &headers_owned)?
        };
        let principal_id = canonical_human_principal_id(scope.principal())?;
        let is_admin = scope.mode() == ContextModeV1::Administration;
        let can_stop = scope.has_capability(HumanCapabilityV1::StopSession);
        if require_stop && !can_stop {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This context does not hold permission to control persistent workspaces.",
                "review_permissions",
            ));
        }
        Ok((
            context,
            HumanWorkspaceCaller {
                tenant_id: tenant.tenant_id.clone(),
                principal_id,
                is_admin,
                can_stop,
            },
        ))
    };
    if require_stop {
        run_human_writer(state, proof, Some(&selected), resolve).await
    } else {
        run_human(state, proof, Some(&selected), resolve).await
    }
}

async fn verify_still_active(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    expected: &RegisteredContext,
) -> ApiResult<()> {
    let headers_owned = headers.clone();
    let selected = headers.clone();
    let expected_id = expected.id.clone();
    let expected_ver = expected.authorization_version.clone();
    run_human_writer(state, proof, Some(&selected), move |state, proof| {
        reauthenticate_for_writer(&state, &proof)?;
        let (current, _, _) = selected_context_for_writer(&state, &proof, &headers_owned)?;
        if current.id != expected_id || current.authorization_version != expected_ver {
            return Err(context_failure("context_revoked"));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(())
    })
    .await
}

async fn read_optional_json<T: DeserializeOwned + Default>(body: Body) -> ApiResult<T> {
    let bytes = tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, CONTROL_BODY_MAX_BYTES),
    )
    .await
    .map_err(|_| {
        failure(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "Request body timed out.",
            "retry",
        )
    })?
    .map_err(|_| {
        failure(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds maximum allowed size.",
            "retry",
        )
    })?;
    if bytes.is_empty() {
        return Ok(T::default());
    }
    let val = crate::json::decode_unique(&bytes, 16).map_err(|_| {
        failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Check the request JSON payload, then try again.",
            "retry",
        )
    })?;
    serde_json::from_value(val).map_err(|_| {
        failure(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Check the request fields, then try again.",
            "retry",
        )
    })
}

fn map_aifm_error(err: crate::aifm::AifmServiceError) -> (StatusCode, Json<Value>) {
    let status = err.status_code();
    let (code, message) = match status {
        StatusCode::NOT_FOUND => ("not_found", "Persistent workspace was not found."),
        StatusCode::FORBIDDEN => ("permission_denied", "Access to this workspace is denied."),
        StatusCode::CONFLICT => (
            "conflict",
            "This workspace cannot transition from its current state.",
        ),
        StatusCode::BAD_REQUEST => ("invalid_request", "Check the workspace request fields."),
        _ => (
            "service_unavailable",
            "Persistent workspace service is currently unavailable.",
        ),
    };
    failure(status, code, message, "retry")
}

#[derive(serde::Serialize)]
struct HumanPersistentWorkspaceItemV1 {
    #[serde(flatten)]
    record: crate::aifm::PersistentWorkspaceRecordV1,
    /// OPUS-033: absolute workspace UI origin (`https://w-<uuid>.<suffix>` or fixed dedicated origin).
    #[serde(skip_serializing_if = "Option::is_none")]
    ui_origin: Option<String>,
}

#[derive(serde::Serialize)]
struct HumanPersistentWorkspaceListResponseV1 {
    schema_version: String,
    items: Vec<HumanPersistentWorkspaceItemV1>,
}

async fn list_workspaces(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanPersistentWorkspaceListResponseV1>> {
    let requested_dws = parse_optional_data_workspace_query(&request_uri)?;
    if let (Some(req_dws), Some(allowed)) = (requested_dws, proof.authorized_data_workspaces())
        && !allowed.allows_workspace_id(req_dws)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to inspect persistent workspaces for this workspace.",
            "review_permissions",
        ));
    }
    let (_context, caller) = resolve_caller(&state, &proof, &headers, false).await?;
    let _ = caller.can_stop;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Ok(Json(HumanPersistentWorkspaceListResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            items: Vec::new(),
        }));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Ok(Json(HumanPersistentWorkspaceListResponseV1 {
            schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.to_owned(),
            items: Vec::new(),
        }));
    };
    let owner_filter = if caller.is_admin {
        None
    } else {
        Some(caller.principal_id)
    };
    let service_for_list = std::sync::Arc::clone(&service);
    let mut resp = tokio::task::spawn_blocking(move || {
        service_for_list.list_persistent_workspaces_for_human_scoped(
            tenant_uuid,
            owner_filter.as_deref(),
            requested_dws,
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Persistent workspace service unavailable.",
            "retry",
        )
    })?
    .map_err(map_aifm_error)?;
    if let Some(allowed) = proof.authorized_data_workspaces() {
        resp.items.retain(|item| {
            allowed.allows(item.data_workspace_id, item.data_workspace_slug.as_deref())
        });
    }
    let items = resp
        .items
        .into_iter()
        .map(|record| {
            let ui_origin = service.ui_proxy_origin_for(record.workspace_id);
            HumanPersistentWorkspaceItemV1 { record, ui_origin }
        })
        .collect();
    Ok(Json(HumanPersistentWorkspaceListResponseV1 {
        schema_version: resp.schema_version,
        items,
    }))
}

async fn pause_workspace(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    Path(workspace_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<crate::aifm::PersistentWorkspaceRecordV1>> {
    let workspace_id = parse_workspace_id(&workspace_raw)?;
    let (context, caller) = resolve_caller(&state, &proof, &headers, true).await?;
    let req: PersistentWorkspaceActionRequestV1 = read_optional_json(body).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Persistent workspaces are not active on this gateway.",
            "none",
        ));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this persistent workspace installation.",
            "review_permissions",
        ));
    };
    // PNC-G4: verify active human context BEFORE mutating.
    verify_still_active(&state, &proof, &headers, &context).await?;
    let required_owner = if caller.is_admin {
        None
    } else {
        Some(caller.principal_id.clone())
    };
    let actor_id = caller.principal_id;
    let reason = req.reason.unwrap_or_else(|| "dashboard_pause".to_owned());
    let allowed = proof.authorized_data_workspaces().cloned();
    let record = tokio::task::spawn_blocking(move || {
        service.pause_persistent_workspace_for_human(
            tenant_uuid,
            workspace_id,
            &actor_id,
            required_owner.as_deref(),
            &reason,
            &|id, slug| allowed.as_ref().is_none_or(|a| a.allows(id, slug)),
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Persistent workspace service unavailable.",
            "retry",
        )
    })?
    .map_err(map_aifm_error)?;
    Ok(Json(record))
}

async fn kill_workspace(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    Path(workspace_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<crate::aifm::PersistentWorkspaceDeleteResponseV1>> {
    let workspace_id = parse_workspace_id(&workspace_raw)?;
    let (context, caller) = resolve_caller(&state, &proof, &headers, true).await?;
    let req: KillPersistentWorkspaceRequestV1 = read_optional_json(body).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Persistent workspaces are not active on this gateway.",
            "none",
        ));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this persistent workspace installation.",
            "review_permissions",
        ));
    };
    // PNC-G4: verify active human context BEFORE mutating.
    verify_still_active(&state, &proof, &headers, &context).await?;
    let required_owner = if caller.is_admin {
        None
    } else {
        Some(caller.principal_id.clone())
    };
    let actor_id = caller.principal_id;
    let reason = req
        .reason
        .unwrap_or_else(|| "dashboard_kill_switch".to_owned());
    let ks = Arc::clone(state.kill_switch());
    let allowed = proof.authorized_data_workspaces().cloned();
    let resp = tokio::task::spawn_blocking(move || {
        service.kill_persistent_workspace_for_human(
            tenant_uuid,
            workspace_id,
            &actor_id,
            required_owner.as_deref(),
            &reason,
            req.remove_volume,
            &ks,
            &|id, slug| allowed.as_ref().is_none_or(|a| a.allows(id, slug)),
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Persistent workspace service unavailable.",
            "retry",
        )
    })?
    .map_err(map_aifm_error)?;
    Ok(Json(resp))
}

async fn issue_ui_ticket(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    Path(workspace_raw): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::aifm::UiTicketResponseV1>> {
    let workspace_id = parse_workspace_id(&workspace_raw)?;
    let (context, caller) = resolve_caller(&state, &proof, &headers, false).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Persistent workspaces are not active on this gateway.",
            "none",
        ));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this persistent workspace installation.",
            "review_permissions",
        ));
    };
    verify_still_active(&state, &proof, &headers, &context).await?;
    let required_owner = if caller.is_admin {
        None
    } else {
        Some(caller.principal_id.clone())
    };
    let actor_id = caller.principal_id;
    let ks = Arc::clone(state.kill_switch());
    let allowed = proof.authorized_data_workspaces().cloned();
    let resp = tokio::task::spawn_blocking(move || {
        service.issue_persistent_workspace_ui_ticket_for_human(
            tenant_uuid,
            workspace_id,
            &actor_id,
            None,
            required_owner.as_deref(),
            &ks,
            &|id, slug| allowed.as_ref().is_none_or(|a| a.allows(id, slug)),
        )
    })
    .await
    .map_err(|_| {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Persistent workspace service unavailable.",
            "retry",
        )
    })?
    .map_err(map_aifm_error)?;
    Ok(Json(resp))
}

async fn kill_data_workspace(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    Path(data_workspace_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<DataWorkspaceKillSwitchResponseV1>> {
    let data_workspace_id = parse_workspace_id(&data_workspace_raw)?;
    let (context, caller) = resolve_caller(&state, &proof, &headers, true).await?;
    if !caller.is_admin {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "An Administration context with StopSession is required to trigger a workspace Kill-Switch.",
            "review_permissions",
        ));
    }
    if let Some(allowed) = proof.authorized_data_workspaces()
        && !allowed.allows_workspace_id(data_workspace_id)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to trigger Kill-Switch for this workspace.",
            "review_permissions",
        ));
    }
    let req: DataWorkspaceKillSwitchRequestV1 = read_optional_json(body).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Mode 2 workspaces are not active on this gateway.",
            "none",
        ));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this workspace installation.",
            "review_permissions",
        ));
    };
    if !service.is_allowed_tenant(tenant_uuid) {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this workspace installation.",
            "review_permissions",
        ));
    }
    // PNC-G4: verify active human context BEFORE mutating.
    verify_still_active(&state, &proof, &headers, &context).await?;
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .unwrap_or("dashboard_data_workspace_kill_switch")
        .to_owned();
    let revocation_id = format!("human-dws-ks-{}", Uuid::new_v4());
    let ks = Arc::clone(state.kill_switch());
    let report = service
        .kill_switch_revoke_data_workspace_for_tenant(
            tenant_uuid,
            data_workspace_id,
            &revocation_id,
            &caller.principal_id,
            &reason,
            req.remove_volumes,
            &ks,
        )
        .await
        .map_err(map_aifm_error)?;
    Ok(Json(report))
}

#[cfg(test)]
mod opus_121_owner_contract_tests {
    use super::*;

    // Shared contract vector with ovpt-aifm (`aifm_v1_common::persistent_workspaces`, OPUS-121).
    const ISS: &str = "https://sso.example.test/realms/ovpt";
    const SUB: &str = "5f2c1a8e-3b7d-4c19-9e0a-6d4b2f8c7a15";
    const OWNER: &str = "oidc:ae43034d85fec6cf9687c02932e08f41:b9f6ede26c4f17784aad08b7bde806f5";

    fn canonical(issuer: &str, subject: &str) -> String {
        let p = PrincipalRefV1::HumanOidc {
            issuer: issuer.into(),
            subject: subject.into(),
        };
        canonical_human_principal_id(&p).expect("OIDC human must map")
    }

    #[test]
    fn opus_121_oidc_owner_matches_shared_aifm_contract_vector() {
        assert_eq!(canonical(ISS, SUB), OWNER);
        assert_eq!(
            canonical(ISS, "auth0|abc"),
            "oidc:ae43034d85fec6cf9687c02932e08f41:c5d09a77163332e87cd67f4fdec08160"
        );
        // The canonical value is accepted verbatim by the Mode 2 creation endpoint.
        assert!(crate::aifm::persistent_workspaces::validate_principal_id(OWNER).is_ok());
        // Byte-exact comparison: a trailing slash on the issuer produces a distinct owner id.
        assert_ne!(canonical(&format!("{ISS}/"), SUB), OWNER);
    }
}
