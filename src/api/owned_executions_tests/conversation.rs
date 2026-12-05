//! Exercise the private proof, public preparation and distinct audit receipts
//! on a real native Store. The worker observations here are fixture data;
//! the separate engine test observes the container and its pipes.
use super::super::{
    fixture::{Catalogue, FollowUp, LocalHuman, NativeBrokerFixture, TENANT_A},
    stop_tests::call,
};
use super::*;
use crate::{
    broker_registry::owned_supervision::{OwnedBrokerSelfViewV2, OwnedHeartbeatPendingV2},
    control::{
        owned_conversation::*,
        session_control::{SessionLaunchReceiptV1, SessionPrepareReceiptV1},
        session_execution::SessionExecutionTargetV1,
    },
    identity::HumanCapabilityV1::{LaunchSession, ReadMetadata, SendSessionMessage},
};
use uuid::Uuid;

async fn provision_target(
    selection: &ConversationSelectionV2,
) -> anyhow::Result<(NativeBrokerFixture, LocalHuman, Uuid)> {
    let fixture = NativeBrokerFixture::with_activated(FollowUp::LocalSessions)?;
    let principal = fixture.local.as_ref().unwrap().a_launcher.principal.clone();
    let target = Uuid::new_v4();
    let broker_id = fixture.broker_a.broker_id;
    let mut launcher = None;
    let mut fixture = fixture
        .reopen_after_maintenance(|bundle| {
            let seed = Catalogue {
                bundle,
                tenant: TENANT_A,
                principal,
            };
            let human = seed.provision_local(
                "conversation",
                &[LaunchSession, ReadMetadata, SendSessionMessage],
            )?;
            let owner = Catalogue {
                bundle,
                tenant: TENANT_A,
                principal: human.principal.clone(),
            };
            let mut template = super::super::fixture::fixture_template();
            template.command.argv = vec![PEER_PROGRAM.into()];
            template.conversation = Some(selection.clone());
            owner.provision(
                target,
                1,
                Some(SessionExecutionTargetV1 {
                    version: 1,
                    broker_id,
                    broker_profile_id: "local-a".into(),
                    source_identity_hash: "b".repeat(64),
                    template,
                }),
            )?;
            launcher = Some(human);
            Ok(())
        })
        .await?;
    let mut policy = fixture.state.policy.current_policy();
    policy.allowed_argv.push(vec![PEER_PROGRAM.into()]);
    fixture.state.policy = crate::policy::LivePolicyHandle::static_from(policy, None);
    Ok((fixture, launcher.unwrap(), target))
}

async fn advertise(control: &Router, bearer: &str) -> anyhow::Result<Uuid> {
    let (status, view) = exchange(control, "GET", "/api/v1/owned/brokers/self", bearer, None).await;
    assert_eq!(status, StatusCode::OK);
    let view: OwnedBrokerSelfViewV2 = serde_json::from_value(view)?;
    let pending = OwnedHeartbeatPendingV2::prepare(&view, Uuid::new_v4().to_string())?;
    let (status, _) = exchange(
        control,
        "POST",
        "/api/v1/owned/brokers/heartbeats",
        bearer,
        Some(serde_json::to_value(pending.request())?),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inbox = axum::http::Request::post(inbox_path())
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::ACCEPT, INBOX_ACCEPT)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"version":1,"after_seq":null,"limit":1}"#))?;
    assert_eq!(
        control.clone().oneshot(inbox).await?.status(),
        StatusCode::OK
    );
    Ok(Uuid::parse_str(&view.identity.subject.incarnation_id)?)
}

#[tokio::test]
async fn negotiated_conversation_receipts_are_idempotent_private_and_return_conflict_over_http()
-> anyhow::Result<()> {
    let selection = ConversationSelectionV2 {
        profile: PROFILE.into(),
        protocol: ConversationProtocolV2::DeterministicPeerV1,
        client_revision: "1".into(),
    };
    let (fixture, launcher, target) = provision_target(&selection).await?;
    let public = gateway_router(fixture.state.clone());
    let control = super::super::super::control_transport::router(fixture.state.clone());
    let broker = &fixture.broker_a.bearer;
    let context = human_context_for(&public, &launcher.bearer, "personal").await?;
    let prepare = json!({"version":1, "conversation":selection, "operation_id":Uuid::new_v4(), "launch_target_id":target,
        "expected_target_revision":1,"expires_at":(chrono::Utc::now()+chrono::Duration::minutes(10)).to_rfc3339()});
    for (field, value) in [
        ("client_revision", "2"),
        ("protocol", "future_peer_protocol"),
        ("profile", "broker_execution_owned_v3"),
    ] {
        let mut incompatible = prepare.clone();
        incompatible["conversation"][field] = json!(value);
        let (status, refused) = call(
            &public,
            "POST",
            "/api/v1/human/owned/sessions/prepare",
            &launcher.bearer,
            Some(&context),
            Some(incompatible),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(refused["error"]["code"], "conversation_incompatible");
    }
    let (status, absence) = call(
        &public,
        "POST",
        "/api/v1/human/owned/sessions/prepare",
        &launcher.bearer,
        Some(&context),
        Some(prepare.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(absence["error"]["code"], "conversation_unavailable");
    let incarnation = advertise(&control, broker).await?;
    let (status, body) = call(
        &public,
        "POST",
        "/api/v1/human/owned/sessions/prepare",
        &launcher.bearer,
        Some(&context),
        Some(prepare),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "prepare refused: {}",
        body["error"]["code"]
    );
    let receipt: SessionPrepareReceiptV1 = serde_json::from_value(body)?;
    assert_eq!(receipt.conversation.as_ref(), Some(&selection));
    let launch = Uuid::new_v4();
    let (status, body) = call(&public,"POST","/api/v1/human/owned/sessions/launch",&launcher.bearer,Some(&context), Some(json!({
        "version":1,"operation_id":launch,"launch_target_id":target,"expected_target_revision":1,"preparation_operation_id":receipt.operation_id,"preparation_input_hash":receipt.input_hash
    }))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "launch refused: {}",
        body["error"]["code"]
    );
    let session: SessionLaunchReceiptV1 = serde_json::from_value(body)?;
    // The production broker keeps both heartbeat and capability fresh while it
    // collects an authorization. Change the offer between the decision and the
    // reservation to exercise the exact last pre-start check without sleeping.
    advertise(&control, broker).await?;
    let request = prepare_reservation_via_http(&control, broker, launch).await?;
    let (status, _) = exchange(
        &control,
        "POST",
        &inbox_path(),
        broker,
        Some(json!({"version":1,"after_seq":null,"limit":1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let path = Target::broker(Operation::SupervisedReservation)
        .unwrap()
        .path();
    let heads = fixture.audit_heads()?;
    let (status, refusal) = exchange(
        &control,
        "POST",
        &path,
        broker,
        Some(serde_json::to_value(&request)?),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal["error"]["code"], Code::OperationNotAvailable.code());
    assert_eq!(fixture.audit_heads()?, heads);
    assert_eq!(advertise(&control, broker).await?, incarnation);
    let reserved = submit_reservation_via_http(&control, broker, &request).await?;
    let worker =
        advance_to_running_via_http(&control, broker, &reserved, &request.admission.intent_hash)
            .await?;
    let worker_id = Uuid::parse_str(&worker.worker_id)?;
    let path = |member| {
        ExecutionTarget::Conversation {
            member,
            worker: worker_id,
        }
        .path()
    };
    use crate::broker_registry::owned_execution::conversation::{
        ConversationMember as Member, ExecutionTarget,
    };
    let opening = ConversationOpenV2 {
        operation_id: Uuid::new_v4(),
        session_id: Uuid::parse_str(&session.session_id)?,
        launch_operation_id: launch,
        attempt_id: Uuid::parse_str(&worker.attempt.attempt_id)?,
        incarnation_id: incarnation,
        runtime_instance: worker.attempt.container_id.clone().unwrap(),
        expected_input_epoch: 0,
        selection,
        handshake_hash: "b".repeat(64),
    };
    let open = serde_json::to_value(&opening)?;
    let (status, foreign) = exchange(
        &control,
        "POST",
        &path(Member::Open),
        &fixture.broker_b.bearer,
        Some(open.clone()),
    )
    .await;
    assert!(matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
    ));
    assert_ne!(foreign["error"]["code"], Code::InvalidRequest.code());
    let (status, reply) = exchange(
        &control,
        "POST",
        &path(Member::Open),
        broker,
        Some(open.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "open refused: {}",
        reply["error"]["code"]
    );
    let (status, replay) = exchange(
        &control,
        "POST",
        &path(Member::Open),
        broker,
        Some(open.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply, replay);
    let mut different = open;
    different["handshake_hash"] = json!("c".repeat(64));
    let (status, conflict) = exchange(
        &control,
        "POST",
        &path(Member::Open),
        broker,
        Some(different),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["profile"], PROFILE);
    assert_eq!(conflict["error"]["code"], Code::OperationConflict.code());

    let opened: OwnedConversationReplyV2 = serde_json::from_value(reply)?;
    let link = opened.receipt.link;
    for protected in [&launcher.bearer, &fixture.broker_a.bearer] {
        let operation = Uuid::new_v4();
        let before = fixture.audit_heads()?;
        let (status, refusal) = call(
            &public,
            "POST",
            "/api/v1/human/owned/sessions/messages",
            &launcher.bearer,
            Some(&context),
            Some(json!({
                "version":1,"operation_id":operation,"session_id":session.session_id,
                "expected_input_epoch":link.input_epoch,"content":format!("Keep {}", protected)
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(refusal["error"]["code"], "content_requires_redaction");
        assert!(!refusal.to_string().contains(protected));
        assert_eq!(fixture.audit_heads()?, before);
    }
    let message = Uuid::new_v4();
    let body = "Une instruction privée.";
    let (status, queued)=call(&public,"POST","/api/v1/human/owned/sessions/messages",&launcher.bearer,Some(&context),Some(json!({
        "version":1,"operation_id":message,"session_id":session.session_id,"expected_input_epoch":link.input_epoch,"content":body
    }))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "enqueue refused: {}",
        queued["error"]["code"]
    );
    assert!(!queued.to_string().contains(body));

    let reserve = ConversationReserveV2 {
        operation_id: Uuid::new_v4(),
        link: link.clone(),
    };
    let (status, wire) = exchange(
        &control,
        "POST",
        &path(Member::Reserve),
        broker,
        Some(serde_json::to_value(&reserve)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "reserve refused: {}",
        wire["error"]["code"]
    );
    assert!(!wire["receipt"].to_string().contains(body));
    let issued: OwnedConversationReplyV2 = serde_json::from_value(wire)?;
    assert_eq!(issued.content.as_deref(), Some(body));
    let (status, replay) = exchange(
        &control,
        "POST",
        &path(Member::Reserve),
        broker,
        Some(serde_json::to_value(reserve)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(replay.get("content").is_none());
    assert_eq!(replay["receipt"], serde_json::to_value(&issued.receipt)?);

    use sha2::{Digest, Sha256};
    let intent = issued.receipt.intent_id.unwrap();
    let frame = crate::control::session_message::peer::turn(message, intent, 1, body)?;
    let mut observed = ConversationObserveV2 {
        operation_id: Uuid::new_v4(),
        link,
        message_operation_id: message,
        intent_id: intent,
        observation: ConversationObservationV2::FrameWritten {
            rpc_id: 1,
            frame_hash: hex::encode(Sha256::digest(frame.as_bytes())),
        },
    };
    let (status, frame) = exchange(
        &control,
        "POST",
        &path(Member::Observe),
        broker,
        Some(serde_json::to_value(&observed)?),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "frame refused: {}",
        frame["error"]["code"]
    );
    let (status, frame_replay) = exchange(
        &control,
        "POST",
        &path(Member::Observe),
        broker,
        Some(serde_json::to_value(&observed)?),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(frame, frame_replay);
    observed.observation = ConversationObservationV2::FrameWritten {
        rpc_id: 2,
        frame_hash: "e".repeat(64),
    };
    let (status, conflict) = exchange(
        &control,
        "POST",
        &path(Member::Observe),
        broker,
        Some(serde_json::to_value(observed)?),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], Code::OperationConflict.code());
    Ok(())
}
