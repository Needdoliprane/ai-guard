//! Exercise negotiation through the same Store operations as the authenticated
//! broker poll and the nominative prepare/launch endpoints.
use super::*;
use crate::{
    audit::conversation_capability::ConversationNegotiationError,
    broker_registry::owned_supervision::OwnedHeartbeatPendingV2,
    control::{
        NetworkV1, RestartPolicyV1, RuntimeKindV1,
        owned_conversation::{
            ConversationProtocolV2, ConversationSelectionV2, PEER_PROGRAM, PROFILE,
        },
        session_control::{
            ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchRequestV1,
            SessionLaunchTargetRecordV1,
        },
        session_execution::{
            OwnedLaunchInboxRequestV1, SessionExecutionTargetV1, SessionLaunchTemplateV1,
        },
    },
    identity::ContextModeV1,
};

/// Use the actual authenticated poll and a current heartbeat, including all
/// source, incarnation, binding, grant and window checks.
pub(super) fn poll(native: &NativeOwnedForTest, broker: &Broker, compatible: bool) {
    let source = native.source("A");
    let store = native.store("A");
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let generation = store.modern_discovery_generation(&access).unwrap();
    let window = OwnedBrokerWindow::new(generation, broker.token);
    let id = store
        .owned_window_authenticate(&access, &window, &facts)
        .unwrap();
    let view = store
        .owned_broker_self_view(&access, &window, &facts, &id)
        .unwrap();
    let heartbeat = OwnedHeartbeatPendingV2::prepare(&view, Uuid::new_v4().to_string()).unwrap();
    store
        .owned_broker_heartbeat(&access, &window, &facts, &id, &heartbeat.request())
        .unwrap();
    store
        .owned_launch_inbox(
            &access,
            &window,
            &facts,
            &id,
            &OwnedLaunchInboxRequestV1 {
                version: 1,
                after_seq: None,
                limit: 1,
            },
            None,
            compatible,
        )
        .unwrap()
        .unwrap();
}

/// Run the production lookup under a current broker proof, evaluating the
/// retained launch at a precise control time without a wall-clock sleep.
fn material_refusal_at(
    native: &NativeOwnedForTest,
    broker: &Broker,
    launch: Uuid,
    at: chrono::DateTime<chrono::Utc>,
) -> crate::broker_registry::owned_execution::OwnedExecutionErrorCodeV1 {
    use crate::audit::broker_registry::owned_supervision::OwnedProof;
    let source = native.source("A");
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let (generation, identity) = authenticated(native, "A", broker.token).unwrap();
    let epoch = native.bundle().owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    let window = OwnedBrokerWindow::new(generation, broker.token);
    let store = native.store("A");
    store
        .owned_business(
            &access,
            &OwnedProof::Windowed(&window, &identity),
            false,
            |tx, _| {
                let clock = crate::audit::workload::control_time_at(tx, at).unwrap();
                store.owned_launch_material_in(tx, &clock, &facts, &identity, launch, None)
            },
        )
        .unwrap()
        .unwrap_err()
}

#[test]
fn conversation_prepare_and_launch_require_the_designated_brokers_current_offer() {
    let native = NativeOwnedForTest::new();
    native.activate();
    native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SendSessionMessage,
        ],
    );
    let broker = enroll(
        &native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        BEARER,
    );
    let other = enroll(
        &native,
        "A",
        grant(&Uuid::new_v4().to_string(), BrokerRuntimeKindV1::Docker),
        OTHER_BEARER,
    );
    let store = native.store("A");
    let source = native.source("A");
    let target = Uuid::new_v4();
    let selection = ConversationSelectionV2 {
        profile: PROFILE.into(),
        protocol: ConversationProtocolV2::DeterministicPeerV1,
        client_revision: "1".into(),
    };
    let template = SessionLaunchTemplateV1 {
        version: 1,
        conversation: Some(selection.clone()),
        command: crate::model::CommandSpec {
            argv: vec![PEER_PROGRAM.into()],
            cwd: "/workspace".into(),
        },
        profile: "strict".into(),
        runtime_kind: RuntimeKindV1::Docker,
        image_ref: "local/peer:fixture".into(),
        image_id: format!("sha256:{}", "a".repeat(64)),
        network: NetworkV1::None,
        cpu_millis: 2000,
        memory_bytes: 1_073_741_824,
        pids_limit: 256,
        timeout_seconds: 60,
        security_preset: SecurityPresetV1::FixedSandboxV2,
        restart_policy: RestartPolicyV1::No,
        workspace_import_policy_version: 1,
        provider: "generic".into(),
        capture_output: false,
        egress: None,
        provider_resolution: None,
    };
    {
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store
            .provision_session_launch_target_scoped(
                &epoch,
                &source,
                &ProvisionSessionLaunchTargetV1 {
                    version: 1,
                    expected_revision: 0,
                    operation_id: Uuid::new_v4(),
                    target: SessionLaunchTargetRecordV1 {
                        version: 2,
                        launch_target_id: target,
                        revision: 1,
                        tenant_id: "A".into(),
                        organization_scope: ORGANIZATION.into(),
                        active: true,
                        display_name: None,
                        launchers: vec![native.initiator.clone()],
                        execution: Some(SessionExecutionTargetV1 {
                            version: 1,
                            broker_id: Uuid::parse_str(&broker.grant.broker_id).unwrap(),
                            broker_profile_id: "local-a".into(),
                            source_identity_hash: "b".repeat(64),
                            template,
                        }),
                    },
                },
            )
            .unwrap();
    }
    let scope_and_generation = || {
        let epoch = native.bundle().owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &source).unwrap();
        (
            store
                .authorize_human_context_scoped(
                    &access,
                    &native.initiator,
                    &native.membership_id,
                    2,
                    ContextModeV1::Personal,
                )
                .unwrap(),
            store.modern_discovery_generation(&access).unwrap(),
        )
    };
    let prepare_request = SessionLaunchPrepareRequestV1 {
        version: 1,
        conversation: Some(selection),
        operation_id: Uuid::new_v4(),
        launch_target_id: target,
        expected_target_revision: 1,
        expires_at: (chrono::Utc::now() + chrono::Duration::minutes(5))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let prepare = || {
        let (scope, generation) = scope_and_generation();
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store.modern_session_launch_prepare(&epoch, &source, &scope, &prepare_request, generation)
    };
    poll(&native, &other, true);
    poll(&native, &broker, false);
    assert!(
        prepare()
            .err()
            .expect("unavailable target at preparation")
            .is::<ConversationNegotiationError>()
    );
    poll(&native, &broker, true);
    let receipt = prepare().unwrap().0;
    let launch_request = SessionLaunchRequestV1 {
        version: 1,
        operation_id: Uuid::new_v4(),
        launch_target_id: target,
        expected_target_revision: 1,
        preparation_operation_id: receipt.operation_id,
        preparation_input_hash: receipt.input_hash,
    };
    let launch = || {
        let (scope, generation) = scope_and_generation();
        let epoch = native.bundle().owner.try_write_epoch().unwrap();
        store.modern_session_launch(&epoch, &source, &scope, &launch_request, generation)
    };
    poll(&native, &broker, false);
    assert!(
        launch()
            .err()
            .expect("withdrawn offer at launch")
            .is::<ConversationNegotiationError>()
    );
    poll(&native, &broker, true);
    assert_eq!(
        launch().unwrap().0.operation_id,
        launch_request.operation_id
    );
    use crate::broker_registry::owned_execution::OwnedExecutionErrorCodeV1 as Code;
    poll(&native, &broker, false);
    let operation = launch_request.operation_id;
    let deadline = chrono::DateTime::parse_from_rfc3339(&prepare_request.expires_at)
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(
        material_refusal_at(&native, &broker, operation, chrono::Utc::now()),
        Code::OperationNotAvailable
    );
    assert_eq!(
        material_refusal_at(&native, &broker, operation, deadline),
        Code::LaunchClosed
    );
    assert_eq!(
        material_refusal_at(&native, &other, operation, deadline),
        Code::NotFound
    );
}
