//! Four control-only exchanges on the v2 conversation profile. The route and
//! worker identity come from the retained transport proof. Broker content
//! never enters a human response on this path.
use super::*;
use super::{
    auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork,
    control_transport::OwnedExecutionRoute,
    owned_executions::{json_content, published_bounded, refusal_for, with_oidc_admits},
};
use crate::{
    broker_registry::owned_execution::{
        OwnedExecutionChecked, OwnedExecutionErrorCodeV1 as Code,
        conversation::{ConversationMember as Member, ExecutionTarget},
    },
    control::owned_conversation::{OwnedConversationRequestV2 as Input, PROFILE},
};

pub(super) fn routes() -> Router<GatewayState> {
    Member::ALL
        .into_iter()
        .fold(Router::new(), |router, member| {
            router.route(
                &member.router_path(),
                post(move |request| serve(member, request)),
            )
        })
}

async fn serve(member: Member, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let marker = parts
        .extensions
        .get::<OwnedExecutionRoute>()
        .map(|route| route.target());
    let Some(ExecutionTarget::Conversation {
        member: classified,
        worker,
    }) = marker
    else {
        return super::human_sources::unavailable().into_response();
    };
    let Some(work) = parts.extensions.get::<Arc<OwnedBrokerExecutionWork>>() else {
        return super::human_sources::unavailable().into_response();
    };
    if member != classified
        || Some(work.target()) != marker
        || parts.method != "POST"
        || parts.uri.query().is_some()
    {
        return super::human_sources::unavailable().into_response();
    }
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return refusal_for(Code::Forbidden, PROFILE).into_response();
    }
    if !json_content(&parts.headers) {
        return refusal_for(Code::InvalidRequest, PROFILE).into_response();
    }
    match operate(member, worker, Arc::clone(work), body).await {
        Ok(response) => response,
        Err(code) => refusal_for(code, PROFILE).into_response(),
    }
}

async fn operate(
    member: Member,
    worker: uuid::Uuid,
    work: Arc<OwnedBrokerExecutionWork>,
    body: Body,
) -> OwnedExecutionChecked<Response> {
    let bytes = axum::body::to_bytes(body, member.request_limit())
        .await
        .map_err(|_| Code::InvalidRequest)?;
    // Reject arrays: serde's derived structs otherwise accept positional
    // sequences. Decode the original bytes so duplicate keys are refused.
    if bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Code::InvalidRequest);
    }
    let input = match member {
        Member::Open => serde_json::from_slice(&bytes).map(Input::Open),
        Member::Reserve => serde_json::from_slice(&bytes).map(Input::Reserve),
        Member::Observe => serde_json::from_slice(&bytes).map(Input::Observe),
        Member::State => serde_json::from_slice(&bytes).map(Input::State),
    }
    .map_err(|_| Code::InvalidRequest)?;
    input.validate().map_err(|_| Code::InvalidRequest)?;
    if !work.screens(&input) {
        return Err(Code::InvalidRequest);
    }
    let is_read = matches!(&input, Input::State(state) if state.close.is_none());
    if !is_read {
        work.charge_write_quota()?;
    }
    let oidc = work.state().oidc.clone();
    let worker_id = worker.to_string();
    let max = work.target().response_limit();
    let call = move |store: &crate::audit::Store,
                     access: &crate::audit::HumanSourceAccess<'_>,
                     window: &crate::audit::OwnedBrokerWindow<'_>,
                     facts: &crate::audit::OwnedRetainedSourceFacts,
                     broker: &crate::broker_registry::BrokerIdentityV1| {
        with_oidc_admits(oidc.as_deref(), |check| {
            store.owned_conversation(access, window, facts, broker, &worker_id, &input, check)
        })
    };
    let reply = if is_read {
        work.run_read(call).await?
    } else {
        work.run(call).await?
    };
    published_bounded(max, &reply)
}
