//! `GET /human/events/recent`: the newest authorized events first.
//! The first page seals the stream start strictly after its snapshot bound.
//!
//! Additive read. It reuses the context, authorization, redaction, byte
//! bounds and traversal budget of the other human pages, and the existing
//! `events` audit action: no new audit kind, schema or dependency.
use super::*;

/// Cursor binding of this traversal. It can never be confused with the
/// cursor of `/human/events`, `/human/export` or `/human/stream`.
#[derive(Serialize)]
struct RecentKey {
    route: &'static str,
    limit: usize,
    view: HumanReadViewV1,
    resource: Option<ResourceRefV1>,
}

#[derive(Serialize)]
pub(super) struct HumanRecentEventPageV1 {
    version: u32,
    context_id: String,
    authorization_version: String,
    view: HumanReadViewV1,
    order: &'static str,
    coverage: &'static str,
    items: Vec<HumanEventItemV1>,
    /// Older authorized events exist below this page.
    has_more: bool,
    next_cursor: Option<String>,
    /// First page only: accepted by `/human/stream` with exactly the same
    /// `limit`, `view` and resource; the stream starts strictly after the
    /// snapshot bound of this page. The owned stream carries metadata only.
    /// Content reads and resource exports have their own pagination.
    live_cursor: Option<String>,
    read_receipt: HumanReadReceiptV1,
}

pub(super) async fn recent(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> ApiResult<Json<HumanRecentEventPageV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        recent_sync(&proof, &state, &headers, &query)
    })
    .await
}

fn recent_sync(
    proof: &VerifiedHuman,
    state: &GatewayState,
    headers: &HeaderMap,
    query: &PageQuery,
) -> ApiResult<Json<HumanRecentEventPageV1>> {
    let requested_dws = query.parsed_data_workspace_id()?;
    let (context, tenant, scope) = selected_context(state, proof, headers)?;
    if let (Some(req_dws), Some(allowed)) = (requested_dws, proof.authorized_data_workspaces())
        && !allowed.allows_workspace_id(req_dws)
    {
        return Err(failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "You are not authorized to inspect events for this workspace.",
            "review_permissions",
        ));
    }
    // The live position is bound to the stream query of the same selection.
    let stream_key = query.key(Traversal::Stream)?;
    let key = RecentKey {
        route: "human_events_recent_v1",
        limit: stream_key.limit,
        view: stream_key.view,
        resource: stream_key.resource.clone(),
    };
    let first = query.cursor.is_none();
    let mut cursor = context
        .start(&key, query.cursor.as_deref())
        .map_err(state_failure)?;
    // A sealed older-page cursor always carries its bound; a first page never does.
    if first != cursor.upper_event.is_none() {
        return Err(invalid_cursor());
    }
    let filter = HumanEventFilterV1 {
        view: key.view,
        resource: key.resource.clone(),
        event_id: None,
        export: false,
        stream: false,
    };
    let owned_profile = state.owned_human.is_some();
    let page = if let Some(owned) = &state.owned_human {
        let source = owned_context_source(state, proof, &tenant)?;
        if let Ok(store) = tenant.store.sqlite_api() {
            owned.recent(
                source,
                store,
                &scope,
                &filter,
                cursor.upper_event,
                key.limit,
                &proof.redactor,
            )?
        } else {
            let poll = owned.events_tenant(
                source,
                &tenant.store,
                &scope,
                &filter,
                0,
                cursor.upper_event,
                key.limit,
                &proof.redactor,
            )?;
            let mut page = poll
                .page
                .ok_or_else(|| store_failure(anyhow::anyhow!("owned events page unavailable")))?;
            page.items.reverse();
            page
        }
    } else {
        tenant
            .store
            .sqlite_api()?
            .human_events_recent(
                &scope,
                &filter,
                cursor.upper_event,
                key.limit,
                &proof.redactor,
            )
            .map_err(store_failure)?
    };
    // The real read and its receipt committed, and OwnedHumanGateway::read
    // released its epoch. Accepted usage/I/O permits still belong to run_human.
    #[cfg(test)]
    if owned_profile {
        super::event_read_test_hook::pause(&state.human)?;
    }
    reauthenticate(state, proof)?;
    if owned_profile {
        selected_context(state, proof, headers)?;
    }
    let live = if first {
        let mut live = context.start(&stream_key, None).map_err(state_failure)?;
        live.after_event = page.upper_event;
        live.upper_event = None;
        Some(live)
    } else {
        None
    };
    let mut items = page.items;
    if let Some(allowed) = proof.authorized_data_workspaces() {
        items.retain(|item| {
            allowed.allows_str(
                item.metadata.data_workspace_id.as_deref(),
                item.metadata.data_workspace_slug.as_deref(),
            )
        });
    }
    if let Some(req_dws) = requested_dws {
        let req_str = req_dws.to_string();
        items.retain(|item| item.metadata.data_workspace_id.as_deref() == Some(req_str.as_str()));
    }
    let placeholder = || Some("0".repeat(CURSOR_HEX_BYTES));
    let mut body = HumanRecentEventPageV1 {
        version: 1,
        context_id: context.id.clone(),
        authorization_version: context.authorization_version.clone(),
        view: key.view,
        order: "newest_first",
        coverage: "authorized_selection",
        items,
        has_more: page.has_more,
        // Fixed-size placeholders, never published: the complete envelope is
        // counted against the traversal budget before any cursor is sealed.
        next_cursor: page.has_more.then(placeholder).flatten(),
        live_cursor: live.as_ref().and_then(|_| placeholder()),
        read_receipt: page.receipt,
    };
    let size = serde_json::to_vec(&body)
        .map_err(|_| invalid_request())?
        .len();
    if size > HUMAN_MAX_PAGE_BYTES {
        return Err(invalid_request());
    }
    cursor = advance_budget(&context, cursor, size)?;
    context.ensure_valid().map_err(state_failure)?;
    if body.has_more {
        // The next older page reads strictly below the oldest item returned.
        cursor.upper_event = Some(page.after_event.saturating_sub(1));
        body.next_cursor = Some(context.seal(&key, &cursor).map_err(state_failure)?);
    }
    if let Some(live) = live {
        body.live_cursor = Some(context.seal(&stream_key, &live).map_err(state_failure)?);
    }
    if serde_json::to_vec(&body)
        .map_err(|_| invalid_request())?
        .len()
        > HUMAN_MAX_PAGE_BYTES
    {
        return Err(invalid_request());
    }
    Ok(Json(body))
}
