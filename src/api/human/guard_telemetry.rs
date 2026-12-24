//! Human API routes for UI 2026 Gaps 1–3 & Egress 7-view suite:
//! - `GET /api/v1/human/guard/telemetry?window=1h|6h|24h|7d`
//! - `GET /api/v1/human/approvals`
//! - `POST /api/v1/human/approvals/{approval_id}/decide`
//! - `GET /api/v1/human/egress/policies`
//! - `GET /api/v1/human/egress/attempts`
//! - `GET /api/v1/human/egress/grants`
//! - `GET /api/v1/human/egress/coverage`
//! - `GET /api/v1/human/egress/summary`
//! - `POST /api/v1/human/egress/simulate`

use super::*;
use crate::audit::human::{
    guard_telemetry::{
        GuardKillSwitchItemV1, GuardTelemetryResponseV1, HumanApprovalsResponseV1,
        HumanEgressAttemptsQueryV1, HumanEgressAttemptsResponseV1, HumanEgressCoverageResponseV1,
        HumanEgressGrantsQueryV1, HumanEgressGrantsResponseV1, HumanEgressPoliciesResponseV1,
        HumanEgressSimulateInputV1, HumanEgressSimulateResponseV1, HumanEgressSummaryResponseV1,
    },
    trends::TrendWindow,
};
use chrono::Utc;

pub(crate) const APPROVAL_DECIDE_BODY_MAX_BYTES: usize = 8 * 1024;
pub(crate) const EGRESS_SIMULATE_BODY_MAX_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GuardTelemetryQuery {
    #[serde(default)]
    window: Option<TrendWindow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HumanApprovalDecideRequestV1 {
    version: u8,
    operation_id: String,
    decision: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
pub(super) struct HumanApprovalDecideResponseV1 {
    version: u8,
    approval_id: String,
    decision: String,
    decided_at: String,
    audit_event_id: String,
    audit_hash: String,
}

pub(in crate::api) fn valid_approval_id(raw: &str) -> bool {
    crate::guard_v1::policy::is_valid_guard_evaluation_id(raw)
}

/// AUD-GUARD-007: Validate a raw URL path segment (which may percent-encode `:` as `%3A`)
/// before proxying `POST /api/v1/human/approvals/{approval_id}/decide` from the dashboard.
pub(in crate::api) fn valid_approval_id_path_segment(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 384 {
        return false;
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return false;
            };
            let byte = ((hi << 4) | lo) as u8;
            if byte == 0 || byte == b'/' || byte == b'\\' {
                return false;
            }
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    std::str::from_utf8(&decoded).is_ok_and(valid_approval_id)
}

pub(in crate::api) fn invalid_approval_decide_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Check the approval decision fields, then try again.",
        "retry",
    )
}

pub(super) async fn guard_telemetry(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<GuardTelemetryQuery>, QueryRejection>,
) -> ApiResult<Json<GuardTelemetryResponseV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let window = query.window.unwrap_or(TrendWindow::Day);
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let live_ks = state
            .guard_v1
            .kill_switch()
            .active_records(Some(&tenant.tenant_id));
        // CLD-047: kill-switches of other data workspaces, missions and subjects
        // (UUID, reason, actor) stay hidden from a workspace-scoped admin; filtered
        // before the counters and the `recent` window.
        let allowed = proof.authorized_data_workspaces();
        let ks_visible = |k: &GuardKillSwitchItemV1| {
            k.subject_kind == "tenant"
                || (k.subject_kind == "data_workspace"
                    && allowed.is_some_and(|a| {
                        a.allows_str(k.subject_key.strip_prefix("data_workspace:"), None)
                    }))
        };
        let ks_filter = allowed.map(|_| &ks_visible as &dyn Fn(&GuardKillSwitchItemV1) -> bool);
        // M138: apply the same M54 data-workspace perimeter to egress telemetry
        // (`recent_blocks`, `blocked_count`, `allowed_count`, `active_grants`).
        let egress_visible = |dws_id: Option<&str>, dws_slug: Option<&str>| {
            allowed.is_some_and(|a| a.allows_str(dws_id, dws_slug))
        };
        let egress_filter = allowed.map(|_| {
            &egress_visible as crate::audit::human::guard_telemetry::DataWorkspaceScopePredicate<'_>
        });
        let (body, redactor) = match tenant.store.sqlite_api() {
            Ok(store) => {
                let body = owned.guard_telemetry(
                    index,
                    store,
                    &scope,
                    window,
                    &live_ks,
                    ks_filter,
                    egress_filter,
                    &proof.redactor,
                )?;
                (body, store.redactor_union(&proof.redactor))
            }
            Err(err) => {
                #[cfg(feature = "mysql-storage")]
                {
                    let _ = err;
                    use crate::audit::human::guard_telemetry::{
                        GuardEgressSummaryV1, GuardKillSwitchesSummaryV1, GuardLatencySummaryV1,
                        GuardVerdictTotalsV1,
                    };
                    let frame = crate::audit::HumanSummaryFrameV1::new(
                        &context.id,
                        &context.authorization_version,
                    )
                    .map_err(store_failure)?;
                    let summary = owned.summary_tenant(
                        index,
                        &tenant.store,
                        &scope,
                        &frame,
                        crate::identity::SummaryWindowV1::Day,
                        &tenant.worker_quota,
                        &proof.redactor,
                    )?;
                    let body = GuardTelemetryResponseV1 {
                        version: 1,
                        window,
                        evaluated_at: summary.evaluated_at,
                        verdicts: GuardVerdictTotalsV1 {
                            allow: 0,
                            deny: 0,
                            require_approval: 0,
                        },
                        latency_ms: GuardLatencySummaryV1 {
                            p50: None,
                            p95: None,
                            samples: 0,
                        },
                        buckets: Vec::new(),
                        kill_switches: GuardKillSwitchesSummaryV1 {
                            active_count: 0,
                            total_count: 0,
                            recent: Vec::new(),
                        },
                        egress: GuardEgressSummaryV1 {
                            blocked_count: 0,
                            allowed_count: 0,
                            active_grants: 0,
                            recent_blocks: Vec::new(),
                        },
                        read_receipt: summary.read_receipt,
                    };
                    (body, proof.redactor.clone())
                }
                #[cfg(not(feature = "mysql-storage"))]
                {
                    return Err(err);
                }
            }
        };
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if redactor.value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "guard telemetry requires redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn approvals_list(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanApprovalsResponseV1>> {
    let requested_dws = parse_optional_data_workspace_query(&request_uri)?;
    if let (Some(req_dws), Some(allowed)) = (requested_dws, proof.authorized_data_workspaces())
        && !allowed.allows_workspace_id(req_dws)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to inspect approvals for this workspace.",
            "review_permissions",
        ));
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let mut body = owned.human_approvals(index, store, &scope, &proof.redactor)?;
        if let Some(allowed) = proof.authorized_data_workspaces() {
            body.items.retain(|item| {
                allowed.allows_str(
                    item.data_workspace_id.as_deref(),
                    item.data_workspace_slug.as_deref(),
                )
            });
        }
        if let Some(req_dws) = requested_dws {
            let req_str = req_dws.to_string();
            body.items
                .retain(|item| item.data_workspace_id.as_deref() == Some(req_str.as_str()));
        }
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human approvals require redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn approval_decide(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HumanApprovalDecideResponseV1>> {
    let (mut parts, body) = request.into_parts();
    if parts.uri.query().is_some() {
        return Err(invalid_approval_decide_request());
    }
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();

    // Pre-body authorization check: unauthenticated (401) and unauthorized (403)
    // callers fail closed before reading/deserializing the request body.
    let preflight_selected = headers.clone();
    let preflight_headers = headers.clone();
    run_human_writer(
        &state,
        &proof,
        Some(&preflight_selected),
        move |state, proof| {
            let (_, tenant, scope) =
                selected_context_for_writer(&state, &proof, &preflight_headers)?;
            if scope.mode() != crate::identity::ContextModeV1::Administration
                || !scope.has_capability(HumanCapabilityV1::ApproveLaunch)
            {
                return Err(failure(
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    "This administration context does not hold ApproveLaunch.",
                    "review_permissions",
                ));
            }
            let _ = tenant.store.sqlite_api()?;
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(human_sources::unavailable)?;
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.verify_business_writer_generation(source, tenant.store.sqlite_api()?)?;
            Ok(())
        },
    )
    .await?;

    let Path(approval_id) = path.map_err(|_| invalid_approval_decide_request())?;
    if !valid_approval_id(&approval_id) {
        return Err(invalid_approval_decide_request());
    }

    let (_, req) = delegated_change_body::<HumanApprovalDecideRequestV1>(
        Request::from_parts(parts, body),
        APPROVAL_DECIDE_BODY_MAX_BYTES,
        invalid_approval_decide_request,
    )
    .await?;

    if req.version != 1
        || crate::control::session_control::canonical_uuid(&req.operation_id)
            .ok()
            .is_none_or(|id| id.is_nil())
        || !matches!(req.decision.as_str(), "approve" | "deny")
    {
        return Err(invalid_approval_decide_request());
    }
    let clean_reason = match req.reason {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 512
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || crate::guard_v1::wire::is_forbidden_bidi_char(c))
            {
                return Err(invalid_approval_decide_request());
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &headers)?;
        if scope.mode() != crate::identity::ContextModeV1::Administration
            || !scope.has_capability(HumanCapabilityV1::ApproveLaunch)
        {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This administration context does not hold ApproveLaunch.",
                "review_permissions",
            ));
        }
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let actor_display_name = owned
            .profile_snapshot_display_name(index, store, scope.principal(), &proof.redactor)
            .unwrap_or_else(|| "Operator".to_owned());
        let now_ms = Utc::now().timestamp_millis();
        let redacted_reason = clean_reason
            .as_deref()
            .map(|r| store.redactor_union(&proof.redactor).text(r));
        let stored = owned.record_human_approval_decision(
            index,
            store,
            &scope,
            |id, slug| {
                proof
                    .authorized_data_workspaces()
                    .is_none_or(|allowed| allowed.allows_str(id, slug))
            },
            &approval_id,
            &req.operation_id,
            &req.decision,
            redacted_reason.as_deref(),
            &actor_display_name,
            now_ms,
            || session_still_authorized(&state, &proof, &context),
        )?;
        reauthenticate_for_writer(&state, &proof)?;
        context.ensure_valid().map_err(state_failure)?;
        let response = HumanApprovalDecideResponseV1 {
            version: 1,
            approval_id: stored.record.approval_id,
            decision: stored.record.decision,
            decided_at: stored.record.decided_at,
            audit_event_id: stored.audit_event_id,
            audit_hash: stored.audit_hash,
        };
        let value =
            serde_json::to_value(&response).map_err(|_| invalid_approval_decide_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "approval decision receipt requires redaction"
            )));
        }
        Ok(Json(response))
    })
    .await
}

pub(super) async fn egress_policies_list(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanEgressPoliciesResponseV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let allowed = proof.authorized_data_workspaces();
        let egress_visible = |dws_id: Option<&str>, dws_slug: Option<&str>| {
            allowed.is_some_and(|a| a.allows_str(dws_id, dws_slug))
        };
        let egress_filter =
            allowed.map(|_| &egress_visible as &dyn Fn(Option<&str>, Option<&str>) -> bool);
        let body =
            owned.human_egress_policies(index, store, &scope, egress_filter, &proof.redactor)?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress policies require redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EgressAttemptsQuery {
    #[serde(default)]
    limit: Option<u16>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EgressGrantsQuery {
    #[serde(default)]
    limit: Option<u16>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HumanEgressSimulateRequestV1 {
    version: u8,
    host: String,
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

pub(super) async fn egress_attempts_list(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<EgressAttemptsQuery>, QueryRejection>,
) -> ApiResult<Json<HumanEgressAttemptsResponseV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let limit = match query.limit {
        Some(0) | Some(101..) => return Err(invalid_request()),
        Some(n) => usize::from(n),
        None => 50,
    };
    let cursor_seq = match query.cursor {
        Some(raw) => {
            let parsed = raw
                .parse::<i64>()
                .ok()
                .filter(|v| *v > 0 && v.to_string() == raw)
                .ok_or_else(invalid_request)?;
            Some(parsed)
        }
        None => None,
    };
    let outcome = match query.outcome {
        Some(raw) if matches!(raw.as_str(), "allow" | "deny" | "review" | "direct_drop") => {
            Some(raw)
        }
        Some(_) => return Err(invalid_request()),
        None => None,
    };
    let session_id = match query.session_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control())
            {
                return Err(invalid_request());
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let host = match query.host {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control())
            {
                return Err(invalid_request());
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let parsed_query = HumanEgressAttemptsQueryV1 {
        limit,
        cursor_seq,
        outcome,
        session_id,
        host,
    };
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let allowed = proof.authorized_data_workspaces();
        let egress_visible = |dws_id: Option<&str>, dws_slug: Option<&str>| {
            allowed.is_some_and(|a| a.allows_str(dws_id, dws_slug))
        };
        let egress_filter =
            allowed.map(|_| &egress_visible as &dyn Fn(Option<&str>, Option<&str>) -> bool);
        let body = owned.human_egress_attempts(
            index,
            store,
            &scope,
            &parsed_query,
            egress_filter,
            &proof.redactor,
        )?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress attempts require redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn egress_grants_list(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<EgressGrantsQuery>, QueryRejection>,
) -> ApiResult<Json<HumanEgressGrantsResponseV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let limit = match query.limit {
        Some(0) | Some(101..) => return Err(invalid_request()),
        Some(n) => usize::from(n),
        None => 50,
    };
    let status = match query.status {
        Some(raw)
            if matches!(
                raw.as_str(),
                "active" | "pending" | "expired" | "revoked" | "revoke_requested"
            ) =>
        {
            Some(raw)
        }
        Some(_) => return Err(invalid_request()),
        None => None,
    };
    let parsed_query = HumanEgressGrantsQueryV1 { limit, status };
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let allowed = proof.authorized_data_workspaces();
        let egress_visible = |dws_id: Option<&str>, dws_slug: Option<&str>| {
            allowed.is_some_and(|a| a.allows_str(dws_id, dws_slug))
        };
        let egress_filter =
            allowed.map(|_| &egress_visible as &dyn Fn(Option<&str>, Option<&str>) -> bool);
        let body = owned.human_egress_grants(
            index,
            store,
            &scope,
            &parsed_query,
            egress_filter,
            &proof.redactor,
        )?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress grants require redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn egress_coverage_get(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanEgressCoverageResponseV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let mediator_configured = state
            .aifm
            .as_ref()
            .is_some_and(|svc| svc.web_egress_mediator_configured());
        let body = owned.human_egress_coverage(
            index,
            store,
            &scope,
            mediator_configured,
            &proof.redactor,
        )?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress coverage requires redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn egress_summary_get(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanEgressSummaryResponseV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let live_ks = state
            .guard_v1
            .kill_switch()
            .active_records(Some(&tenant.tenant_id));
        let allowed = proof.authorized_data_workspaces();
        let egress_visible = |dws_id: Option<&str>, dws_slug: Option<&str>| {
            allowed.is_some_and(|a| a.allows_str(dws_id, dws_slug))
        };
        let egress_filter =
            allowed.map(|_| &egress_visible as &dyn Fn(Option<&str>, Option<&str>) -> bool);
        let body = owned.human_egress_summary(
            index,
            store,
            &scope,
            &live_ks,
            egress_filter,
            &proof.redactor,
        )?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress summary requires redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn egress_simulate_post(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HumanEgressSimulateResponseV1>> {
    let (mut parts, body) = request.into_parts();
    if parts.uri.query().is_some() {
        return Err(invalid_request());
    }
    let proof = VerifiedHuman::from_request_parts(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    let (_, req) = delegated_change_body::<HumanEgressSimulateRequestV1>(
        Request::from_parts(parts, body),
        EGRESS_SIMULATE_BODY_MAX_BYTES,
        invalid_request,
    )
    .await?;
    // AUD-P5-AIGUARD-023: Reject control/BiDi/XSS/shell-separator characters and
    // syntactically invalid targets fail-closed with 400 `invalid_target` BEFORE
    // SSRF classification so hostile inputs are never echoed as `200 ssrf_blocked`.
    let trimmed_host = req.host.trim();
    let has_unsafe_host_char = trimmed_host.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || crate::guard_v1::wire::is_forbidden_bidi_char(c)
            || matches!(c, '<' | '>' | '\'' | '"' | '`' | ';' | '\\' | '/')
    });
    let host_syntax_ok = if trimmed_host.is_empty()
        || trimmed_host.len() > 253
        || !trimmed_host.is_ascii()
        || has_unsafe_host_char
    {
        false
    } else {
        let bare = trimmed_host.trim_matches(['[', ']']);
        if bare.parse::<std::net::IpAddr>().is_ok() {
            true
        } else {
            let no_dot = trimmed_host.trim_end_matches('.');
            !no_dot.is_empty()
                && no_dot.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
    };
    if req.version != 1 || req.port == 0 || !host_syntax_ok {
        return Err(failure(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "Check the destination host and port syntax, then try again.",
            "retry",
        ));
    }
    let protocol = match req.protocol.as_deref() {
        None | Some("tcp") => "tcp".to_owned(),
        Some("https") => "https".to_owned(),
        Some("http") => "http".to_owned(),
        Some(_) => return Err(invalid_request()),
    };
    let session_id = match req.session_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control()) {
                return Err(invalid_request());
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };
    let input = HumanEgressSimulateInputV1 {
        host: req.host,
        port: req.port,
        protocol,
        session_id,
    };
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let live_ks = state
            .guard_v1
            .kill_switch()
            .active_records(Some(&tenant.tenant_id));
        let body =
            owned.human_egress_simulate(index, store, &scope, &input, &live_ks, &proof.redactor)?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "human egress simulate requires redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HumanEgressKeepDeniedRequestV1 {
    version: u8,
    operation_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
pub(super) struct HumanEgressKeepDeniedResponseV1 {
    version: u8,
    attempt_id: String,
    decision: String,
    decided_at: String,
    audit_event_id: String,
    audit_hash: String,
}

pub(super) async fn egress_attempt_keep_denied(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HumanEgressKeepDeniedResponseV1>> {
    let (mut parts, body) = request.into_parts();
    if parts.uri.query().is_some() {
        return Err(invalid_request());
    }
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path: Result<Path<String>, _> = Path::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();

    let preflight_selected = headers.clone();
    let preflight_headers = headers.clone();
    run_human_writer(
        &state,
        &proof,
        Some(&preflight_selected),
        move |state, proof| {
            let (_, tenant, scope) =
                selected_context_for_writer(&state, &proof, &preflight_headers)?;
            if scope.mode() != crate::identity::ContextModeV1::Administration
                || !scope.has_capability(HumanCapabilityV1::ApproveEgress)
            {
                return Err(failure(
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    "This administration context does not hold ApproveEgress.",
                    "review_permissions",
                ));
            }
            let store = tenant.store.sqlite_api()?;
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(human_sources::unavailable)?;
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.verify_business_writer_generation(source, store)?;
            Ok(())
        },
    )
    .await?;

    let Path(attempt_id) = path.map_err(|_| invalid_request())?;
    if !valid_approval_id(&attempt_id) {
        return Err(invalid_request());
    }

    let (_, req) = delegated_change_body::<HumanEgressKeepDeniedRequestV1>(
        Request::from_parts(parts, body),
        APPROVAL_DECIDE_BODY_MAX_BYTES,
        invalid_request,
    )
    .await?;
    if req.version != 1
        || crate::control::session_control::canonical_uuid(&req.operation_id)
            .ok()
            .is_none_or(|id| id.is_nil())
    {
        return Err(invalid_request());
    }
    let clean_reason = match req.reason {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 512
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || crate::guard_v1::wire::is_forbidden_bidi_char(c))
            {
                return Err(invalid_request());
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &headers)?;
        if scope.mode() != crate::identity::ContextModeV1::Administration
            || !scope.has_capability(HumanCapabilityV1::ApproveEgress)
        {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This administration context does not hold ApproveEgress.",
                "review_permissions",
            ));
        }
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let actor_display_name = owned
            .profile_snapshot_display_name(index, store, scope.principal(), &proof.redactor)
            .unwrap_or_else(|| "Operator".to_owned());
        let redacted_reason = clean_reason
            .as_deref()
            .map(|r| store.redactor_union(&proof.redactor).text(r));
        let stored = owned.record_human_egress_keep_denied(
            index,
            store,
            &scope,
            |id, slug| {
                proof
                    .authorized_data_workspaces()
                    .is_none_or(|allowed| allowed.allows_str(id, slug))
            },
            &attempt_id,
            &req.operation_id,
            redacted_reason.as_deref(),
            &actor_display_name,
            || session_still_authorized(&state, &proof, &context),
        )?;
        reauthenticate_for_writer(&state, &proof)?;
        context.ensure_valid().map_err(state_failure)?;
        let response = HumanEgressKeepDeniedResponseV1 {
            version: 1,
            attempt_id: stored.record.attempt_id,
            decision: stored.record.decision,
            decided_at: stored.record.decided_at,
            audit_event_id: stored.audit_event_id,
            audit_hash: stored.audit_hash,
        };
        let value = serde_json::to_value(&response).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "egress keep-denied receipt requires redaction"
            )));
        }
        Ok(Json(response))
    })
    .await
}
