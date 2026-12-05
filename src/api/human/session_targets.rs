//! Bounded discovery of the authenticated user's active native launch targets.
use super::*;
use crate::audit::session_prepare::targets::LaunchChoice;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TargetQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Serialize)]
pub(super) struct TargetPage {
    version: u32,
    context_id: String,
    authorization_version: String,
    evaluated_at: String,
    count_scope: &'static str,
    items: Vec<LaunchChoice>,
    has_more: bool,
    next_cursor: Option<String>,
    read_receipt: HumanReadReceiptV1,
}

pub(super) async fn list(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<TargetQuery>, QueryRejection>,
) -> ApiResult<Json<TargetPage>> {
    let owned = state
        .owned_human
        .clone()
        .ok_or_else(super::super::human_sources::unavailable)?;
    let Query(query) = query.map_err(|_| invalid_request())?;
    let limit = query.limit.unwrap_or(25);
    if !(1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit) {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&headers), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &selected)?;
        let key = ("session_launch_targets_v1", limit);
        let mut cursor = context
            .start(&key, query.cursor.as_deref())
            .map_err(state_failure)?;
        let source = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let page = owned.session_targets(
            source,
            store,
            &scope,
            cursor.after_event,
            limit,
            &proof.redactor,
        )?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &selected)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let mut body = TargetPage {
            version: 1,
            context_id: context.id.clone(),
            authorization_version: context.authorization_version.clone(),
            evaluated_at: page.evaluated_at,
            count_scope: "page",
            items: page.items,
            has_more: page.has_more,
            next_cursor: page.has_more.then(|| "0".repeat(CURSOR_HEX_BYTES)),
            read_receipt: page.receipt,
        };
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| invalid_request())?
            .len();
        if bytes > HUMAN_MAX_PAGE_BYTES {
            return Err(invalid_request());
        }
        cursor.after_event = page.after;
        cursor = advance_budget(&context, cursor, bytes)?;
        if body.has_more {
            body.next_cursor = Some(context.seal(&key, &cursor).map_err(state_failure)?);
        }
        let public = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&public) != public {
            return Err(store_failure(anyhow::anyhow!(
                "launch choice page requires redaction"
            )));
        }
        context.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}
