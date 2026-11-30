//! Nominative egress policy metadata inspection. Authentication and context
//! validation precede request body extraction.
use super::*;
use crate::control::egress_policy::{
    EgressPolicyInspectionRequestV1, EgressPolicyInspectionV1, REQUEST_BYTES,
};

pub(super) fn router() -> Router<GatewayState> {
    Router::new().route(
        "/egress/policies/inspect",
        post(inspect).layer(DefaultBodyLimit::max(REQUEST_BYTES)),
    )
}

fn response(observation: EgressPolicyInspectionV1) -> ApiResult<Response> {
    let bytes = observation
        .canonical_bytes()
        .map_err(|_| failure(E::Unavailable))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

async fn inspect(
    State(state): State<GatewayState>,
    operator: NominativePolicyOperator<false>,
    body: Result<Bytes, BytesRejection>,
) -> ApiResult<Response> {
    let body = body.map_err(body_rejection)?;
    let request = EgressPolicyInspectionRequestV1::from_json(&body).map_err(failure)?;
    let observation = run_policy_operation(
        &state,
        operator,
        store_io::Lane::Read,
        move |owned, source, store, scope, redactor| {
            let observation = owned.egress_inspect_policy(source, store, scope, &request)?;
            let value = serde_json::to_value(&observation).map_err(|_| E::Unavailable)?;
            if redactor.value(&value) != value {
                return Err(E::Unavailable);
            }
            Ok(observation)
        },
    )
    .await?;
    response(observation)
}
