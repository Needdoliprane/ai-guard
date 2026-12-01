//! G11 T3, ledger tranche: one attempt through the owned Kubernetes session
//! port over real HTTP, on the shared owned gateway fixture of
//! `test_support::owned_gateway`. The effect requests
//! carry the digests of the runtime builders. Kubernetes is not contacted
//! here: the driver tranche, with Pod creation, gate release, attach and its
//! start frame against a peer, is `runtime::kubernetes::session_driver`'s
//! owned tests.
use crate::{
    audit::kubernetes_session::owned_tests::{self as fixture, TOKEN},
    broker::held_create_client::sessions::SessionControlErrorV2,
    control::kubernetes_session::effects::{
        KubernetesSessionDeadlineArmV2, KubernetesSessionEffectActionV2 as Action,
        KubernetesSessionEffectDispositionV2, KubernetesSessionEffectRequestV2,
        KubernetesSessionEffectSubjectV2 as Subject, KubernetesSessionPodEndV2,
        KubernetesSessionSettlementV2, KubernetesSessionTerminalV2,
    },
    runtime::kubernetes::{
        session_claim::KubernetesSessionClaimRequestV2,
        session_pod::{SessionPodPurposeV2, effectful_request_bytes, session_pod_name},
        session_requests::{release_finalizer_request, release_gate_request},
    },
    test_support::owned_gateway::{
        CLAIM_UID, Chain, POD_UID, STAMP, TENANT, durable, serve, storage,
    },
};
use uuid::Uuid;

/// The owned handlers run inside the real `/api/v1` nest, which strips its
/// prefix from the URI. Through the control nest the gate's classification
/// reaches them: the protocol answers and an unknown canonical reservation is
/// the Store's `404`, not a handler refusal. The same targets on the public
/// mount carry no gate marker and are refused `503` before any Store work.
#[tokio::test]
async fn nested_owned_routes_take_their_target_from_the_gate_and_refuse_without_it()
-> anyhow::Result<()> {
    use crate::control::kubernetes_session::owned::{
        OWNED_PREFIX, OwnedKubernetesSessionOperationV2 as Operation,
    };
    let served = serve().await?;
    let http = reqwest::Client::builder().no_proxy().build()?;
    let send = |method: &str, path: &str| {
        let request = http
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).expect("method"),
                format!("{}{}", served.gateway, path.trim_start_matches('/')),
            )
            .bearer_auth(TOKEN)
            .header(reqwest::header::ACCEPT, "application/json");
        let request = if method == "POST" {
            request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body("{}")
        } else {
            request
        };
        async move {
            let response = request.send().await?;
            let status = response.status();
            let body: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
            anyhow::Ok((status, body))
        }
    };
    let unknown = Uuid::new_v4().to_string();
    let protocol = served.client.protocol().await?;
    assert_eq!(protocol.identity.tenant_id, TENANT);
    let (status, body) = send(
        "GET",
        &format!("/control{OWNED_PREFIX}/session-reservations/{unknown}"),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "session_lifecycle_not_found");

    let before = durable(&served.database)?;
    for operation in Operation::ALL {
        let path = operation.matched_path().replace("{id}", &unknown);
        let (status, body) = send(operation.method(), &path).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "{operation:?} {body}"
        );
        assert_eq!(
            body["error"]["code"], "identity_unavailable",
            "{operation:?}"
        );
    }
    assert_eq!(durable(&served.database)?, before, "no Store trace");
    Ok(())
}

#[tokio::test]
async fn owned_port_holds_quota_after_declared_exit_and_settles_one_attempt_exactly_once()
-> anyhow::Result<()> {
    let served = serve().await?;
    let client = &served.client;
    let intent = &served.intent;
    let reserved = client.reserve(intent).await?;
    assert!(!reserved.replayed && reserved.snapshot.state.quota_held);
    client.confirm(intent).await?;
    assert_eq!(durable(&served.database).unwrap().1, 1);

    let mut chain = Chain {
        served: &served,
        step: 0,
    };
    let claim_digest = KubernetesSessionClaimRequestV2::render(intent, &storage())
        .unwrap()
        .target()
        .request_sha256()
        .to_owned();
    let workspace = KubernetesSessionEffectRequestV2 {
        storage: Some(storage()),
        ..chain
            .request(Subject::WorkspaceClaim, Action::Create, claim_digest)
            .unwrap()
    };
    chain.applied(workspace, CLAIM_UID).await.unwrap();
    let (_, pod_digest) = effectful_request_bytes(intent, SessionPodPurposeV2::Session).unwrap();
    let create = chain
        .request(Subject::SessionPod, Action::Create, pod_digest)
        .unwrap();
    let create = chain.applied(create, POD_UID).await.unwrap();
    let pod_name = session_pod_name(intent.ids().unwrap().attempt_id);
    let release_digest = release_gate_request(intent.authority(), &pod_name, POD_UID, "44")
        .unwrap()
        .request_sha256;
    let release = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        object_resource_version: Some("44".into()),
        deadline: Some(KubernetesSessionDeadlineArmV2 {
            version: 1,
            arm_id: Uuid::new_v4().to_string(),
            deadline_at: "2026-11-21T19:10:00.000Z".into(),
            enforcer_receipt_sha256: "c".repeat(64),
        }),
        ..chain
            .request(Subject::SessionPod, Action::ReleaseGate, release_digest)
            .unwrap()
    };
    chain.applied(release, POD_UID).await.unwrap();
    let attach = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        ..chain
            .request(Subject::SessionPod, Action::Attach, "d".repeat(64))
            .unwrap()
    };
    chain.applied(attach, POD_UID).await.unwrap();

    // The worker declared its exit; the Pod is not observed terminal yet, so
    // the settlement is refused and the quota stays held.
    let settlement = |expected_last_step| KubernetesSessionSettlementV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent.reservation_id().into(),
        reservation_input_hash: intent.input_hash(TENANT).unwrap(),
        expected_last_step,
    };
    let state = client.effect_state(intent.reservation_id()).await.unwrap();
    assert!(!state.session_terminal && !state.settled);
    let before = durable(&served.database).unwrap();
    assert_eq!(
        client.settle(&settlement(chain.step)).await.unwrap_err(),
        SessionControlErrorV2::Conflict
    );
    assert_eq!(
        durable(&served.database).unwrap(),
        before,
        "quota held, no trace"
    );

    // The terminal of the same Pod UID, then the finalizer and the single
    // settlement, which releases the quota.
    let state = client
        .record_terminal(&KubernetesSessionTerminalV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            subject: Subject::SessionPod,
            pod_uid: POD_UID.into(),
            end: KubernetesSessionPodEndV2::Terminated {
                container_id: "containerd://0123".into(),
                exit_code: Some(0),
                oom_killed: Some(false),
                started_at: Some(STAMP.into()),
                finished_at: Some("2026-11-21T19:05:00.000Z".into()),
            },
            observed_at: "2026-11-21T19:05:01.000Z".into(),
            declared_exit_code: Some(0),
        })
        .await
        .unwrap();
    assert!(state.session_terminal);
    assert_eq!(durable(&served.database).unwrap().1, 1);
    let finalizer_digest = release_finalizer_request(intent.authority(), &pod_name, POD_UID)
        .unwrap()
        .request_sha256;
    let finalizer = KubernetesSessionEffectRequestV2 {
        object_uid: Some(POD_UID.into()),
        ..chain
            .request(
                Subject::SessionPod,
                Action::ReleaseFinalizer,
                finalizer_digest,
            )
            .unwrap()
    };
    chain.applied(finalizer, POD_UID).await.unwrap();
    let settle = settlement(chain.step);
    let settled = client.settle(&settle).await.unwrap();
    assert!(settled.settled);
    let after = durable(&served.database).unwrap();
    assert_eq!(after.1, 0, "the settlement released the quota");

    // Replays keep the same receipt and state: no second settlement, release
    // or start, and no new event.
    assert_eq!(client.settle(&settle).await.unwrap(), settled);
    let replay = client.claim_effect(&create).await.unwrap();
    assert_eq!(
        replay.disposition,
        KubernetesSessionEffectDispositionV2::ObserveOnly
    );
    assert_eq!(durable(&served.database).unwrap(), after);
    let fresh = chain
        .request(Subject::SessionPod, Action::Create, "e".repeat(64))
        .unwrap();
    assert_eq!(
        client.claim_effect(&fresh).await.unwrap_err(),
        SessionControlErrorV2::Conflict,
        "no new start"
    );

    // An unbound bearer is refused before any Store work, without trace.
    assert_eq!(
        served
            .intruder
            .effect_state(intent.reservation_id())
            .await
            .unwrap_err(),
        SessionControlErrorV2::Authentication
    );
    assert_eq!(
        served
            .intruder
            .settle(&settlement(chain.step))
            .await
            .unwrap_err(),
        SessionControlErrorV2::Authentication
    );
    assert_eq!(durable(&served.database).unwrap(), after);

    // The enrolled broker asking for an authority outside its grant and the
    // tenant policy is forbidden, without trace.
    let foreign = fixture::Broker {
        broker_id: served.broker.broker_id,
        incarnation_id: served.broker.incarnation_id,
        credential_id: served.broker.credential_id.clone(),
        authority: fixture::authority("https://127.0.0.1:6443", &"a".repeat(64)).unwrap(),
    };
    let (outside, _) = fixture::intent(served.installation, served.namespace, &foreign).unwrap();
    assert_eq!(
        client.reserve(&outside).await.unwrap_err(),
        SessionControlErrorV2::Forbidden
    );
    assert_eq!(durable(&served.database).unwrap(), after);
    Ok(())
}

/// C12 K4 HTTP acceptance: exercises both newly wired owned HTTP endpoints
/// (`POST .../abandonments` and `POST .../uncertain-resolutions`) end-to-end
/// through the real `/control` gate and owned Store transactions.
#[tokio::test]
async fn owned_http_routes_close_before_effect_and_resolve_uncertain_create() -> anyhow::Result<()>
{
    use crate::control::kubernetes_session::{
        KubernetesSessionReservationCloseReasonV2, KubernetesSessionReservationCloseV2,
        KubernetesSessionReservationStateV2,
        effects::{
            KubernetesSessionEffectOutcomeV2, KubernetesSessionEffectResultV2,
            KubernetesSessionUncertainResolutionKindV2, KubernetesSessionUncertainResolutionV2,
        },
    };
    let served = serve().await?;
    let client = &served.client;

    // Case 1: 0-step owned reservation abandoned before effect releases quota.
    let (intent1, _) = fixture::intent(served.installation, served.namespace, &served.broker)?;
    client.reserve(&intent1).await.unwrap();
    assert_eq!(durable(&served.database)?.1, 1);
    let close = KubernetesSessionReservationCloseV2 {
        version: 2,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent1.reservation_id().into(),
        reservation_input_hash: intent1.input_hash(TENANT)?,
        expected_revision: 1,
        reason: KubernetesSessionReservationCloseReasonV2::PreparationAbandoned,
    };
    let closed = client.abandon(&intent1, &close).await.unwrap();
    assert_eq!(
        closed.snapshot.state.state,
        KubernetesSessionReservationStateV2::ClosedBeforeEffect
    );
    assert!(!closed.snapshot.state.quota_held);
    assert_eq!(durable(&served.database)?.1, 0, "abandon released quota");
    // Exact replay returns the same receipt.
    let replayed_close = client.abandon(&intent1, &close).await.unwrap();
    assert_eq!(
        serde_json::to_value(&replayed_close.receipt)?,
        serde_json::to_value(&closed.receipt)?
    );

    // Case 2: Uncertain Create step cannot settle until resolved via POST .../uncertain-resolutions.
    let intent2 = &served.intent;
    client.reserve(intent2).await.unwrap();
    client.confirm(intent2).await.unwrap();
    let mut chain = Chain {
        served: &served,
        step: 0,
    };
    let claim_digest = KubernetesSessionClaimRequestV2::render(intent2, &storage())?
        .target()
        .request_sha256()
        .to_owned();
    let claim_req = KubernetesSessionEffectRequestV2 {
        storage: Some(storage()),
        ..chain.request(Subject::WorkspaceClaim, Action::Create, claim_digest)?
    };
    chain.applied(claim_req, CLAIM_UID).await?;

    let (_, pod_digest) = effectful_request_bytes(intent2, SessionPodPurposeV2::Session)?;
    let create_req = chain.request(Subject::SessionPod, Action::Create, pod_digest)?;
    let create_ack = client.claim_effect(&create_req).await.unwrap();
    assert_eq!(
        create_ack.disposition,
        KubernetesSessionEffectDispositionV2::EmitOnce
    );
    let uncertain_op_id = Uuid::new_v4().to_string();
    let after_uncertain = client
        .record_effect_result(&KubernetesSessionEffectResultV2 {
            version: 1,
            operation_id: uncertain_op_id.clone(),
            reservation_id: intent2.reservation_id().into(),
            step: create_req.step,
            claim_operation_id: create_req.operation_id.clone(),
            request_sha256: create_req.request_sha256.clone(),
            outcome: KubernetesSessionEffectOutcomeV2::Uncertain {
                http_status: Some(504),
            },
            observed_at: STAMP.into(),
        })
        .await
        .unwrap();
    assert_eq!(after_uncertain.unresolved_uncertain_steps, 1);

    // Abandon after effects exist must fail closed with Conflict.
    let late_close = KubernetesSessionReservationCloseV2 {
        version: 2,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent2.reservation_id().into(),
        reservation_input_hash: intent2.input_hash(TENANT)?,
        expected_revision: 1,
        reason: KubernetesSessionReservationCloseReasonV2::PreparationAbandoned,
    };
    assert_eq!(
        client.abandon(intent2, &late_close).await.unwrap_err(),
        SessionControlErrorV2::Conflict
    );

    // Resolve uncertain Create over HTTP, then settle and verify quota returns to 0.
    let resolution = KubernetesSessionUncertainResolutionV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent2.reservation_id().into(),
        step: create_req.step,
        uncertain_result_operation_id: uncertain_op_id,
        resolution: KubernetesSessionUncertainResolutionKindV2::ObservedAbsent,
        observed_at: "2026-11-21T19:01:00.000Z".into(),
    };
    let resolved = client.resolve_uncertain(&resolution).await.unwrap();
    assert_eq!(resolved.unresolved_uncertain_steps, 0);
    // Replay is idempotent.
    assert_eq!(
        client.resolve_uncertain(&resolution).await.unwrap(),
        resolved
    );

    let settle = KubernetesSessionSettlementV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: intent2.reservation_id().into(),
        reservation_input_hash: intent2.input_hash(TENANT)?,
        expected_last_step: create_req.step,
    };
    let settled = client.settle(&settle).await.unwrap();
    assert!(settled.settled);
    assert_eq!(
        durable(&served.database)?.1,
        0,
        "resolved uncertain create settled and released quota"
    );
    Ok(())
}
