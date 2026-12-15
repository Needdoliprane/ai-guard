//! Owned broker-execution routes of the `broker_execution_owned_v1` profile.
//!
//! Only the closed members of `OwnedBrokerExecutionOperationV1` exist. The
//! operation and the identifiers it acts on are chosen by the exact server
//! route, never by a request field. A handler serves a request only with the
//! private route marker and the retained work that the control transport gate
//! attached after authenticating the owned broker proof for this exact
//! target. Without them it refuses before any body, Store or audit work, like
//! every other owned target the public router does not admit.
//!
//! Refusals are the closed execution envelope only. Every member revalidates
//! broker identity, source format (`Format15 | Format16`), live attribution,
//! `session_stopped`, and live OIDC initiator session admission inside its
//! checked Store transaction.
use super::*;
use super::{
    auth::owned_broker_supervision::execution::OwnedBrokerExecutionWork,
    control_transport::OwnedExecutionRoute,
};
use crate::{
    audit::OwnedInitialDecisionPlan,
    broker_registry::{
        owned_execution::{
            OWNED_EXECUTION_PROFILE_V1, OwnedBrokerExecutionOperationV1 as Operation,
            OwnedExecutionChecked, OwnedExecutionErrorCodeV1 as Code,
            conversation::ExecutionTarget,
        },
        owned_reservation::{
            OwnedReservationRefusalV1 as Refusal, OwnedSettlementRequestV1,
            OwnedSupervisedReservationRequestV1,
        },
    },
    control::{
        ArmV1, ArmedStartClaimV1, ExportRequestV1, HelperCleanupV1, HelperObservationV1,
        HelperStartClaimV1, WorkerMutationV1,
        egress_decision::{
            EgressChannelOpeningRequestV1, EgressConnectPermitRequestV1, EgressDecideRequestV1,
            EgressObserveRequestV1, EgressRenewRequestV1, deserialize_object,
        },
        session_execution::{
            OwnedExecutionEventRequestV1, OwnedInitialDecisionRequestV1, OwnedLaunchInboxRequestV1,
        },
    },
    provider_activity::wire::OwnedProviderActivityRequestV1,
    relay::{RelayGrantV1, RelayPruneV1, RelayRevokeV1},
};

/// Invoke `call` with the gateway's pure in-memory OIDC initiator admission
/// check when OIDC is configured, or `None` (fail-closed for OIDC initiators)
/// otherwise.
pub(super) fn with_oidc_admits<R>(
    oidc: Option<&super::oidc::OidcGateway>,
    call: impl FnOnce(Option<crate::audit::OidcInitiatorAdmits<'_>>) -> R,
) -> R {
    match oidc {
        Some(gateway) => {
            let check = |principal: &crate::identity::PrincipalRefV1,
                         session: &crate::control::session_control::OidcInitiatorSessionV1,
                         cap: crate::identity::HumanCapabilityV1| {
                gateway.initiator_session_admits(principal, session, cap)
            };
            call(Some(&check))
        }
        None => call(None),
    }
}

/// Map a closed reservation/execution-step refusal into the closed execution
/// profile error code.
fn reservation_refusal(refusal: Refusal) -> Code {
    match refusal {
        Refusal::IdentityMismatch => Code::IdentityMismatch,
        Refusal::OperationConflict => Code::OperationConflict,
        Refusal::StateConflict => Code::StateConflict,
        Refusal::LaunchClosed => Code::LaunchClosed,
        Refusal::Forbidden => Code::Forbidden,
        Refusal::SupervisionInactive => Code::SupervisionInactive,
        Refusal::FormatNotAdmitted => Code::FormatNotAdmitted,
        Refusal::CapabilityUnavailable => Code::OperationNotAvailable,
        Refusal::InvalidRequest => Code::InvalidRequest,
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct EgressOpeningJson(
    #[serde(deserialize_with = "deserialize_object")] EgressChannelOpeningRequestV1,
);

#[derive(Deserialize)]
#[serde(transparent)]
struct EgressConnectPermitJson(
    #[serde(deserialize_with = "deserialize_object")] EgressConnectPermitRequestV1,
);

pub(super) fn routes() -> Router<GatewayState> {
    Operation::ALL
        .into_iter()
        .fold(Router::new(), |router, operation| {
            let handler = move |request: Request| serve(operation, request);
            let method = if operation.method() == "GET" {
                get(handler)
            } else {
                post(handler)
            };
            router.route(&operation.router_path(), method)
        })
}

/// Closed execution refusal: the code fixes its HTTP status, stable wire code,
/// fixed prose and retry class together. No request value or secret is used.
pub(super) fn refusal(code: Code) -> (StatusCode, Json<Value>) {
    refusal_for(code, OWNED_EXECUTION_PROFILE_V1)
}

pub(super) fn refusal_for(code: Code, profile: &'static str) -> (StatusCode, Json<Value>) {
    match StatusCode::from_u16(code.status()) {
        Ok(status) => (status, Json(code.body_for(profile))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(Code::ExecutionUnavailable.body_for(profile)),
        ),
    }
}

async fn serve(route: Operation, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // A request without the gate's marker and work for this exact target
    // (public router, non-owned gateway, other method or query) is refused
    // like any other unadopted owned target, before body, Store or audit work.
    let Some(work) = admitted(route, &parts) else {
        return super::human_sources::unavailable().into_response();
    };
    // Ambiguous browser-origin headers are refused, as for the presence
    // profile; the outer gateway policy still applies to the first.
    if parts.headers.get_all(header::ORIGIN).iter().count() > 1
        || parts.headers.get_all("sec-fetch-site").iter().count() > 1
    {
        return refusal(Code::Forbidden).into_response();
    }
    let json_body = json_content(&parts.headers);
    let mut accept = parts.headers.get_all(header::ACCEPT).iter();
    let conversation_offered = matches!((accept.next(), accept.next()), (Some(value), None)
        if value.as_bytes() == crate::control::owned_conversation::INBOX_ACCEPT.as_bytes());
    match operate(route, work, body, json_body, conversation_offered).await {
        Ok(response) => response,
        Err(code) => refusal(code).into_response(),
    }
}

/// Exactly one `Content-Type: application/json`, as the broker transport
/// sends; a wired member that reads a body refuses anything else.
pub(super) fn json_content(headers: &axum::http::HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == b"application/json"
    )
}

/// Dispatch of every closed member of `OwnedBrokerExecutionOperationV1`.
async fn operate(
    route: Operation,
    work: Arc<OwnedBrokerExecutionWork>,
    body: Body,
    json_body: bool,
    conversation_offered: bool,
) -> OwnedExecutionChecked<Response> {
    let ExecutionTarget::V1(target) = work.target() else {
        return Err(Code::ProtocolMismatch);
    };
    // The gate already buffered the bounded body; a GET admits zero bytes.
    let bytes = axum::body::to_bytes(body, route.request_limit())
        .await
        .map_err(|_| Code::InvalidRequest)?;
    let oidc = work.state().oidc.clone();
    match route {
        Operation::LaunchInbox => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let request: OwnedLaunchInboxRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            let page = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store.owned_launch_inbox(
                            access,
                            window,
                            facts,
                            broker,
                            &request,
                            check,
                            conversation_offered,
                        )
                    })
                })
                .await?;
            published(route, &page)
        }
        Operation::StopInbox => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let request: crate::control::session_stop::OwnedStopInboxRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            let page = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_stop_inbox(access, window, facts, broker, &request)
                })
                .await?;
            published(route, &page)
        }
        Operation::LaunchMaterial => {
            let launch = target.launch_operation_id().ok_or(Code::InvalidRequest)?;
            let material = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store.owned_launch_material(access, window, facts, broker, launch, check)
                    })
                })
                .await?;
            published(route, &material)
        }
        Operation::InitialDecision => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let launch = target.launch_operation_id().ok_or(Code::InvalidRequest)?;
            let request: OwnedInitialDecisionRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            request.validate().map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            let phase1_req = request.clone();
            let phase1_oidc = oidc.clone();
            // Phase 1 is a pure read/replay lookup; run on the Read lane so a
            // failure before evaluation is never withheld as a possible commit.
            let plan = Arc::clone(&work)
                .run_read(move |store, access, window, facts, broker| {
                    with_oidc_admits(phase1_oidc.as_deref(), |check| {
                        store.owned_prepare_initial_decision(
                            access,
                            window,
                            facts,
                            broker,
                            launch,
                            &phase1_req,
                            check,
                        )
                    })
                })
                .await?;
            let result = match plan {
                OwnedInitialDecisionPlan::Replayed(replayed) => replayed,
                OwnedInitialDecisionPlan::Evaluate {
                    request: decision_request,
                    request_hash,
                    ..
                } => {
                    work.charge_write_quota()?;
                    let (decision, jev) =
                        super::fresh_policy(work.state(), &decision_request).await;
                    work.run(move |store, access, window, facts, broker| {
                        with_oidc_admits(oidc.as_deref(), |check| {
                            store.owned_commit_initial_decision(
                                access,
                                window,
                                facts,
                                broker,
                                launch,
                                &request,
                                &request_hash,
                                decision.clone(),
                                jev.clone(),
                                check,
                            )
                        })
                    })
                    .await?
                }
            };
            published(route, &result)
        }
        Operation::SupervisedReservation => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let request: OwnedSupervisedReservationRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            request.validate().map_err(Code::from_supervision)?;
            // Over HTTP, a supervised reservation MUST explicitly commit to a
            // launch operation and its material hash.
            if request.launch_operation_id.is_none() || request.launch_material_hash.is_none() {
                return Err(Code::InvalidRequest);
            }
            if !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let screen = work.redactor().clone();
            let policy = work.state().policy.load_full();
            let quota = work.worker_quota().clone();
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_supervised_reservation(
                                access,
                                window,
                                facts,
                                broker,
                                &request,
                                &screen,
                                &policy.policy,
                                &quota,
                                check,
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::WorkerTransition => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let mutation: WorkerMutationV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if mutation.worker_id != worker_id || !work.screens(&mutation) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_mutate_worker(access, window, facts, broker, &mutation, check)
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::Arm => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: ArmV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_arm_execution(access, window, facts, broker, &request, check)
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::ArmRead => {
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let arm_id = target.arm_id().ok_or(Code::InvalidRequest)?.to_string();
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_execution_arm(access, window, facts, broker, &worker_id, &arm_id)
                        .map(|inner| match inner {
                            Ok(Some(arm)) => Ok(arm),
                            Ok(None) => Err(Code::NotFound),
                            Err(refusal) => Err(reservation_refusal(refusal)),
                        })
                })
                .await?;
            published(route, &result)
        }
        Operation::WorkerClaim => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: ArmedStartClaimV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.worker_id != worker_id
                || request.arm_receipt.worker_id != worker_id
                || !work.screens(&request)
            {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_claim_armed_start(access, window, facts, broker, &request, check)
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::HelperClaim => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: HelperStartClaimV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.arm_receipt.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_claim_helper_start(
                                access, window, facts, broker, &request, check,
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::HelperObservation => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: HelperObservationV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.arm_receipt.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_observe_helper(access, window, facts, broker, &request)
                        .map(|inner| inner.map_err(reservation_refusal))
                })
                .await?;
            published(route, &result)
        }
        Operation::HelperCleanup => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: HelperCleanupV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.arm_receipt.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_record_helper_cleanup(access, window, facts, broker, &request)
                        .map(|inner| inner.map_err(reservation_refusal))
                })
                .await?;
            published(route, &result)
        }
        Operation::ExportRequest => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: ExportRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_request_export(access, window, facts, broker, &request, check)
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::ExecutionEvents => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: OwnedExecutionEventRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            request
                .validate(&worker_id)
                .map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_ingestion(1)?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_execution_event(access, window, facts, broker, &worker_id, &request)
                        .map(|inner| inner.map_err(reservation_refusal))
                })
                .await?;
            published(route, &result)
        }
        Operation::ProviderActivity => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: OwnedProviderActivityRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            // Pure validation for the routed worker, then the request screen
            // and the tenant ingestion budget, all before any Store work.
            request
                .validate(&worker_id)
                .map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_ingestion(request.events.len())?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_provider_activity(
                            access, window, facts, broker, &worker_id, &request,
                        )
                        .map(Ok)
                })
                .await?;
            published(route, &result)
        }
        Operation::AbandonBeforeStart => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: OwnedSettlementRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            request.validate().map_err(Code::from_supervision)?;
            if request.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_settle_unclaimed(access, window, facts, broker, &request)
                        .map(|inner| inner.map_err(reservation_refusal))
                })
                .await?;
            published(route, &result)
        }
        Operation::EgressChannelOpen => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let EgressOpeningJson(request) =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.binding.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            if work.state().kill_switch().is_egress_revoked(
                work.tenant_id(),
                &request.binding.session_id,
                &request.binding.worker_id,
                Some(&request.binding.attempt_id),
            ) {
                return Err(Code::Forbidden);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_open_egress_channel(
                                access,
                                window,
                                facts,
                                broker,
                                crate::audit::OwnedEgressChannelOpen {
                                    worker_id: &worker_id,
                                    request: &request,
                                    oidc: check,
                                },
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::EgressDecide => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: EgressDecideRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.binding.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            if work.state().kill_switch().is_egress_revoked(
                work.tenant_id(),
                &request.binding.session_id,
                &request.binding.worker_id,
                Some(&request.binding.attempt_id),
            ) {
                return Err(Code::Forbidden);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_egress_decide(
                                access,
                                window,
                                facts,
                                broker,
                                crate::audit::OwnedEgressDecide {
                                    worker_id: &worker_id,
                                    request: &request,
                                    oidc: check,
                                },
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::EgressConnectPermit => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let EgressConnectPermitJson(request) =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.binding.worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            if work.state().kill_switch().is_egress_revoked(
                work.tenant_id(),
                &request.binding.session_id,
                &request.binding.worker_id,
                Some(&request.binding.attempt_id),
            ) {
                return Err(Code::Forbidden);
            }
            work.charge_write_quota()?;
            let binding_for_track = request.binding.clone();
            let decision_id_for_track = request.decision_id.as_str().to_owned();
            let result = Arc::clone(&work)
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_egress_issue_connect_permit(
                                access,
                                window,
                                facts,
                                broker,
                                crate::audit::OwnedEgressConnectPermit {
                                    worker_id: &worker_id,
                                    request: &request,
                                    oidc: check,
                                },
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            if work
                .state()
                .kill_switch()
                .track_active_egress_permit_checked(
                    work.tenant_id(),
                    &binding_for_track,
                    result.permit_id.as_str(),
                    &decision_id_for_track,
                )
            {
                return Err(Code::Forbidden);
            }
            published(route, &result)
        }
        Operation::EgressObserve => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: EgressObserveRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.observation.binding().worker_id != worker_id || !work.screens(&request) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store
                        .owned_egress_observe(
                            access,
                            window,
                            facts,
                            broker,
                            crate::audit::OwnedEgressObserve {
                                worker_id: &worker_id,
                                request: &request,
                            },
                        )
                        .map(|inner| inner.map_err(reservation_refusal))
                })
                .await?;
            published(route, &result)
        }
        Operation::EgressRenew => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let worker_id = target.worker_id().ok_or(Code::InvalidRequest)?.to_string();
            let request: EgressRenewRequestV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if request.version != 1
                || request.decisions.len() > 16
                || request.binding.worker_id != worker_id
                || !work.screens(&request)
            {
                return Err(Code::InvalidRequest);
            }
            if work.state().kill_switch().is_egress_revoked(
                work.tenant_id(),
                &request.binding.session_id,
                &request.binding.worker_id,
                Some(&request.binding.attempt_id),
            ) {
                let mut seen = HashSet::new();
                let revoked_ids = request
                    .decisions
                    .into_iter()
                    .filter(|id| seen.insert(id.clone()))
                    .collect();
                let revoked = crate::control::egress_decision::EgressRenewResponseV1 {
                    version: 1,
                    revoked: revoked_ids,
                    expired: Vec::new(),
                };
                return published(route, &revoked);
            }
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store
                            .owned_egress_renew(
                                access,
                                window,
                                facts,
                                broker,
                                crate::audit::OwnedEgressRenew {
                                    worker_id: &worker_id,
                                    request: &request,
                                    oidc: check,
                                },
                            )
                            .map(|inner| inner.map_err(reservation_refusal))
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::RelayGrant => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let input: RelayGrantV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&input) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    with_oidc_admits(oidc.as_deref(), |check| {
                        store.owned_relay_grant(access, window, facts, broker, &input, check)
                    })
                })
                .await?;
            published(route, &result)
        }
        Operation::RelayRevoke => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let input: RelayRevokeV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&input) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_relay_revoke(access, window, facts, broker, &input)
                })
                .await?;
            published(route, &result)
        }
        Operation::RelayPrune => {
            if !json_body {
                return Err(Code::InvalidRequest);
            }
            let input: RelayPruneV1 =
                serde_json::from_slice(&bytes).map_err(|_| Code::InvalidRequest)?;
            if !work.screens(&input) {
                return Err(Code::InvalidRequest);
            }
            work.charge_write_quota()?;
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_relay_prune(access, window, facts, broker, &input)
                })
                .await?;
            published(route, &result)
        }
        Operation::RelayRetention => {
            let result = work
                .run(move |store, access, window, facts, broker| {
                    store.owned_relay_retention(access, window, facts, broker, 32)
                })
                .await?;
            published(route, &result)
        }
    }
}

/// Bounded JSON publication of a committed, screened positive DTO, exactly as
/// produced; an unpublishable value is refused, never truncated or masked.
fn published<T: serde::Serialize>(route: Operation, value: &T) -> OwnedExecutionChecked<Response> {
    published_bounded(route.response_limit(), value)
}

pub(super) fn published_bounded<T: serde::Serialize>(
    limit: usize,
    value: &T,
) -> OwnedExecutionChecked<Response> {
    let unpublishable = Code::ResponseUnpublishable;
    let bytes = serde_json::to_vec(value).map_err(|_| unpublishable)?;
    if bytes.len() > limit {
        return Err(unpublishable);
    }
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

/// The private route marker and the retained work attached by the transport
/// gate, both for this handler's operation and the same target, with its
/// exact method and no query. Neither can be produced by a client header or
/// wire field.
fn admitted(
    route: Operation,
    parts: &axum::http::request::Parts,
) -> Option<Arc<OwnedBrokerExecutionWork>> {
    let marker = parts.extensions.get::<OwnedExecutionRoute>().copied()?;
    let work = parts
        .extensions
        .get::<Arc<OwnedBrokerExecutionWork>>()
        .cloned()?;
    (matches!(marker.target(), ExecutionTarget::V1(target) if target.operation() == route)
        && work.target() == marker.target()
        && parts.method.as_str() == route.method()
        && parts.uri.query().is_none())
    .then_some(work)
}

#[cfg(test)]
#[path = "owned_executions_fixture.rs"]
pub(super) mod fixture;
#[cfg(all(test, unix))]
#[path = "owned_session_stop_tests.rs"]
mod stop_tests;
#[cfg(test)]
#[path = "owned_executions_tests.rs"]
pub(super) mod tests;
