//! Per-context Journal trends on the retained owned SQLite source.
use super::*;
use crate::audit::human::trends::{JournalTrends, TrendWindow};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TrendQuery {
    window: TrendWindow,
}

#[derive(Serialize)]
pub(super) struct TrendsResponse {
    version: u8,
    context_id: String,
    authorization_version: String,
    #[serde(flatten)]
    trends: JournalTrends,
}

pub(super) async fn trends(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<TrendQuery>, QueryRejection>,
) -> ApiResult<Json<TrendsResponse>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(human_sources::unavailable)?;
        let index = owned_context_source(&state, &proof, &tenant)?;
        let store = tenant.store.sqlite_api()?;
        let trends = owned.journal_trends(index, store, &scope, query.window, &proof.redactor)?;
        reauthenticate(&state, &proof)?;
        let (current, _, _) = selected_context(&state, &proof, &headers)?;
        if current.id != context.id
            || current.authorization_version != context.authorization_version
        {
            return Err(context_failure("context_revoked"));
        }
        let body = TrendsResponse {
            version: 1,
            context_id: current.id.clone(),
            authorization_version: current.authorization_version.clone(),
            trends,
        };
        let value = serde_json::to_value(&body).map_err(|_| invalid_request())?;
        if store.redactor_union(&proof.redactor).value(&value) != value {
            return Err(store_failure(anyhow::anyhow!(
                "journal trends require redaction"
            )));
        }
        current.ensure_valid().map_err(state_failure)?;
        Ok(Json(body))
    })
    .await
}
