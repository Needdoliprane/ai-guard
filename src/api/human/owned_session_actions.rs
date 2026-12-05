//! Native session actions of a nominative human on an owned gateway
//! (decisions H1/T7 of 29 November 2026). Each action revalidates the
//! personal context, the session grant and the mandatory audit inside its
//! Store transaction; the browser names only the session and an operation.
use super::*;
use crate::control::session_stop::{SessionStopReceiptV1, SessionStopRequestV1};

/// Bound of the STOP body: a version and one operation identifier.
pub(in crate::api) const SESSION_STOP_BODY_MAX_BYTES: usize = 1_024;

pub(in crate::api) fn invalid_session_stop_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "The session STOP request is invalid. Name one canonical session and send a version 1 request with a non-nil operation identifier.",
        "retry",
    )
}

/// Failures of a STOP. A session the caller may not stop answers exactly as
/// an absent one, so no session is revealed; the audit being unavailable is
/// `audit_unavailable`, and nothing was requested.
pub(in crate::api) fn session_stop_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    match error.downcast_ref::<IdentityFailureV1>() {
        Some(IdentityFailureV1::PermissionDenied) => failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "This context does not permit stopping a session.",
            "review_permissions",
        ),
        Some(IdentityFailureV1::InvalidRequest) => invalid_session_stop_request(),
        _ => store_failure(error),
    }
}

/// `POST /api/v1/human/owned/sessions/{session_id}/stop`: durably request the
/// one STOP of a session for its initiator, or for a `stop_session` holder
/// with a `metadata` share on its grant, in the same tenant and organization.
/// The receipt is returned once the audit event that carries the STOP is
/// committed; the designated broker reads it through its StopInbox. A later
/// request returns the committed STOP to a still-authorized caller.
pub(super) async fn session_stop(
    State(state): State<GatewayState>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> ApiResult<Json<SessionStopReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(crate::api::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::verify_request(&mut parts, &state, HumanWork::Stop).await?;
    let Path(session) = path.map_err(|_| invalid_session_stop_request())?;
    let session_id = crate::control::session_control::canonical_uuid(&session)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(invalid_session_stop_request)?;
    let headers = parts.headers.clone();
    let (_, stop) = delegated_change_body::<SessionStopRequestV1>(
        Request::from_parts(parts, body),
        SESSION_STOP_BODY_MAX_BYTES,
        invalid_session_stop_request,
    )
    .await?;
    stop.validate()
        .map_err(|_| invalid_session_stop_request())?;
    let selected = headers.clone();
    run_human_work(
        &state,
        &proof,
        Some(&headers),
        HumanWork::Stop,
        move |state, proof| {
            let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &selected)?;
            let store = tenant.store.sqlite_api()?;
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(crate::api::human_sources::unavailable)?;
            let source = owned_context_source(&state, &proof, &tenant)?;
            let receipt = owned.session_stop(source, store, &scope, session_id, &stop, &|| {
                session_still_authorized(&state, &proof, &context)
            })?;
            Ok(Json(receipt))
        },
    )
    .await
}
