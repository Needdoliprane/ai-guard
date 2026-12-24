//! Authenticated human dashboard routes for Mode 2 Ephemeral Sandboxes & Isolation Proofs:
//! - `GET  /api/v1/human/ephemeral-sandboxes`
//! - `POST /api/v1/human/ephemeral-sandboxes/{operation_id}/kill`
//!
//! Security guarantees:
//! - Tenant, principal, and capabilities come strictly from verified Rust human auth +
//!   `X-AI-Guard-Context` (never headers, query parameters, or JSON bodies).
//! - A mission carries no human owner: only an `Administration` context holding
//!   `StopSession` may kill one (the tenant-wide rule of persistent sessions).
//! - Re-verifies active human context (`verify_still_active`) BEFORE executing any
//!   emergency stop (PNC-G4), and forwards revocations directly to `KillSwitchCoordinator`.

use super::super::oidc::AuthorizedDataWorkspacesV1;
use super::*;
use crate::aifm::{
    EPHEMERAL_SANDBOX_LIST_V1, EphemeralSandboxListResponseV1, EphemeralSandboxViewV1,
    KillEphemeralSandboxRequestV1,
};
use uuid::Uuid;

pub(crate) const EPHEMERAL_SANDBOXES_ROUTE: &str = "/human/ephemeral-sandboxes";
pub(crate) const EPHEMERAL_SANDBOX_KILL_ROUTE: &str =
    "/human/ephemeral-sandboxes/{operation_id}/kill";

const CONTROL_BODY_MAX_BYTES: usize = 4 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(in crate::api) fn is_ephemeral_sandbox_human_template(template: &str) -> bool {
    matches!(
        template.strip_prefix(super::super::API_PREFIX),
        Some(EPHEMERAL_SANDBOXES_ROUTE | EPHEMERAL_SANDBOX_KILL_ROUTE)
    )
}

pub(in crate::api) fn routes() -> Router<GatewayState> {
    Router::new()
        .route(EPHEMERAL_SANDBOXES_ROUTE, get(list_sandboxes))
        .route(
            EPHEMERAL_SANDBOX_KILL_ROUTE,
            post(kill_sandbox).layer(axum::extract::DefaultBodyLimit::max(CONTROL_BODY_MAX_BYTES)),
        )
}

struct HumanSandboxCaller {
    tenant_id: String,
    principal_id: String,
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
                "Ephemeral sandbox dashboard routes require a nominative human identity.",
                "review_permissions",
            ))
        }
    }
}

fn parse_operation_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw)
        .ok_or_else(|| {
            failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Check the ephemeral sandbox identifier, then try again.",
                "retry",
            )
        })
}

async fn resolve_caller(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    require_stop: bool,
) -> ApiResult<(Arc<RegisteredContext>, HumanSandboxCaller)> {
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
        if require_stop {
            if !is_admin || !scope.has_capability(HumanCapabilityV1::StopSession) {
                return Err(failure(
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    "This context does not hold permission to stop ephemeral sandboxes.",
                    "review_permissions",
                ));
            }
        } else if !is_admin || !scope.has_capability(HumanCapabilityV1::ReadTenantMetadata) {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This context does not hold permission to inspect tenant ephemeral sandboxes.",
                "review_permissions",
            ));
        }
        Ok((
            context,
            HumanSandboxCaller {
                tenant_id: tenant.tenant_id.clone(),
                principal_id,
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
        StatusCode::NOT_FOUND => ("not_found", "Ephemeral sandbox was not found."),
        StatusCode::FORBIDDEN => ("permission_denied", "Access to this sandbox is denied."),
        StatusCode::CONFLICT => (
            "conflict",
            "This ephemeral sandbox cannot transition from its current state.",
        ),
        StatusCode::BAD_REQUEST => ("invalid_request", "Check the sandbox request fields."),
        _ => (
            "service_unavailable",
            "Ephemeral sandbox service is currently unavailable.",
        ),
    };
    failure(status, code, message, "retry")
}

fn empty_disabled_response() -> EphemeralSandboxListResponseV1 {
    EphemeralSandboxListResponseV1 {
        schema_version: EPHEMERAL_SANDBOX_LIST_V1.to_owned(),
        enabled: false,
        active_count: 0,
        awaiting_approval_count: 0,
        destroyed_count: 0,
        residual_pods_total: 0,
        items: Vec::new(),
    }
}

async fn list_sandboxes(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<EphemeralSandboxListResponseV1>> {
    let requested_dws = parse_optional_data_workspace_query(&request_uri)?;
    if let (Some(req_dws), Some(allowed)) = (requested_dws, proof.authorized_data_workspaces())
        && !allowed.allows_workspace_id(req_dws)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to inspect sandboxes for this workspace.",
            "review_permissions",
        ));
    }
    let (_context, caller) = resolve_caller(&state, &proof, &headers, false).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Ok(Json(empty_disabled_response()));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Ok(Json(empty_disabled_response()));
    };
    let mut resp = service
        .list_ephemeral_sandboxes_for_human_scoped(tenant_uuid, requested_dws)
        .await
        .map_err(map_aifm_error)?;
    if let Some(allowed) = proof.authorized_data_workspaces() {
        filter_sandboxes_for_workspaces(&mut resp, allowed);
        resp.awaiting_approval_count = resp
            .items
            .iter()
            .filter(|i| i.display_status == "AWAITING_APPROVAL")
            .count();
        resp.destroyed_count = resp
            .items
            .iter()
            .filter(|i| i.display_status == "DESTROYED")
            .count();
        resp.residual_pods_total = resp.items.iter().map(|i| i.residual_pods).sum();
    }
    Ok(Json(resp))
}

fn filter_sandboxes_for_workspaces(
    resp: &mut EphemeralSandboxListResponseV1,
    allowed: &AuthorizedDataWorkspacesV1,
) {
    resp.items
        .retain(|item| allowed.allows(item.data_workspace_id, item.data_workspace_slug.as_deref()));
    resp.active_count = resp.items.iter().filter(|item| item.is_active()).count();
}

async fn kill_sandbox(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    Path(operation_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<EphemeralSandboxViewV1>> {
    let operation_id = parse_operation_id(&operation_raw)?;
    let (context, caller) = resolve_caller(&state, &proof, &headers, true).await?;
    let req: KillEphemeralSandboxRequestV1 = read_optional_json(body).await?;
    let Some(service) = state.aifm.as_ref().cloned() else {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "not_found",
            "Ephemeral sandboxes are not active on this gateway.",
            "none",
        ));
    };
    let Some(tenant_uuid) = service.resolve_human_tenant_uuid(&caller.tenant_id) else {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Tenant is not bound to this ephemeral sandbox installation.",
            "review_permissions",
        ));
    };
    verify_still_active(&state, &proof, &headers, &context).await?;
    let reason = req
        .reason
        .unwrap_or_else(|| "dashboard_emergency_kill".to_owned());
    let ks = Arc::clone(state.kill_switch());
    let allowed = proof.authorized_data_workspaces().cloned();
    let view = service
        .kill_ephemeral_sandbox_for_human(
            tenant_uuid,
            operation_id,
            &caller.principal_id,
            &reason,
            &ks,
            &|id, slug| allowed.as_ref().is_none_or(|a| a.allows(id, slug)),
        )
        .await
        .map_err(map_aifm_error)?;
    let revocation_id = format!("human-eph-kill-{}", Uuid::new_v4());
    if caller.tenant_id != tenant_uuid.to_string() {
        state
            .kill_switch()
            .activate(crate::guard_v1::kill_switch::KillSwitchRecord {
                revocation_id: revocation_id.clone(),
                scope: crate::guard_v1::kill_switch::KillSwitchScope::Mission {
                    tenant_id: caller.tenant_id.clone(),
                    mission_id: view.mission_id,
                },
                reason: reason.clone(),
                actor_id: caller.principal_id.clone(),
                revoked_at_ms: chrono::Utc::now().timestamp_millis(),
            });
    }
    crate::api::guard_v1::record_durable_mission_revocation(
        &state,
        &caller.tenant_id,
        view.mission_id,
        revocation_id,
        caller.principal_id,
        reason,
    )
    .await;
    Ok(Json(view))
}

#[cfg(test)]
mod workspace_count_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn permitted_sandbox_counts_active_until_destruction_is_confirmed() {
        let workspace_id = Uuid::from_u128(1);
        let allowed = AuthorizedDataWorkspacesV1 {
            allowed_ids: [workspace_id].into(),
            allowed_slugs: Default::default(),
            matched_claim_paths: vec!["groups".into()],
        };
        let sandbox = |status: &str, data_workspace_id: Uuid| -> EphemeralSandboxViewV1 {
            let destroyed = status == "DESTROYED";
            serde_json::from_value(json!({
                "operation_id": Uuid::new_v4(),
                "mission_id": Uuid::new_v4(),
                "workflow": "lifecycle",
                "profile": "readiness-probe",
                "display_status": status,
                "raw_state": "cancelled",
                "generation": 1,
                "policy_generation": 1,
                "isolation": {
                    "egress_blocked": true,
                    "egress_policy": "deny-all",
                    "zero_secret_c14_relay": true,
                    "non_root_readonly_rootfs": true,
                    "namespace": "synthetic",
                    "cluster_id": "synthetic"
                },
                "residual_pods": u32::from(!destroyed),
                "terminal": true,
                "cleanup_confirmed": destroyed,
                "resources_absent": destroyed,
                "quota_held": !destroyed,
                "created_at": 1,
                "observed_at": 2,
                "expires_at": 3,
                "job_name": "sandbox",
                "data_workspace_id": data_workspace_id
            }))
            .unwrap()
        };
        for (status, active) in [("DESTROYING", 1), ("DESTROYED", 0)] {
            let mut response = EphemeralSandboxListResponseV1 {
                schema_version: EPHEMERAL_SANDBOX_LIST_V1.into(),
                enabled: true,
                active_count: 2,
                awaiting_approval_count: 0,
                destroyed_count: 0,
                residual_pods_total: 2,
                items: vec![
                    sandbox(status, workspace_id),
                    sandbox("DESTROYING", Uuid::from_u128(2)),
                ],
            };

            filter_sandboxes_for_workspaces(&mut response, &allowed);

            assert_eq!(response.items.len(), 1);
            assert_eq!(response.items[0].data_workspace_id, Some(workspace_id));
            assert_eq!(
                response.active_count, active,
                "permitted sandbox is {status}"
            );
        }
    }
}
