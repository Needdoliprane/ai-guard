use super::*;

const AUTHORITY: &str = "5e6f7081-92a3-4b4c-8d5e-6f708192a3b4";
const BROKER: &str = "6f708192-a3b4-4c5d-9e6f-708192a3b4c5";
const LAUNCH: &str = "708192a3-b4c5-4d6e-8f70-8192a3b4c5d6";
const SESSION: &str = "8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7";
const TARGET: &str = "92a3b4c5-d6e7-4f80-8192-a3b4c5d6e7f8";
const NAMESPACE: &str = "a3b4c5d6-e7f8-4091-92a3-b4c5d6e7f809";

fn id(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

fn template() -> SessionLaunchTemplateV1 {
    SessionLaunchTemplateV1 {
        conversation: None,
        version: 1,
        command: CommandSpec {
            argv: vec!["/bin/true".into()],
            cwd: "/workspace".into(),
        },
        profile: "strict".into(),
        runtime_kind: RuntimeKindV1::Docker,
        image_ref: "ai-guard/worker:test".into(),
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
    }
}

fn execution() -> SessionExecutionTargetV1 {
    SessionExecutionTargetV1 {
        version: 1,
        broker_id: id(BROKER),
        broker_profile_id: "local-a".into(),
        source_identity_hash: "b".repeat(64),
        template: template(),
    }
}

fn material() -> OwnedLaunchMaterialV1 {
    OwnedLaunchMaterialV1 {
        version: 1,
        launch_operation_id: id(LAUNCH),
        launch_id: crate::model::bound_event_id(b"fixture-launch", id(LAUNCH)),
        session_id: id(SESSION),
        launch_target_id: id(TARGET),
        target_revision: 3,
        control_namespace_uuid: id(NAMESPACE),
        launch_audit_seq: 42,
        launch_audit_hash: "c".repeat(64),
        expires_at: "2026-11-30T12:00:00.000Z".into(),
        execution: execution(),
    }
}

#[test]
fn a_template_produces_exactly_one_launch_per_session_and_workspace_digest() {
    let template = template();
    template.validate().unwrap();
    let digest = "d".repeat(64);
    let spec = template
        .launch_spec(id(SESSION), id(AUTHORITY), &digest)
        .unwrap();
    assert_eq!(spec.session_id, SESSION);
    assert_eq!(spec.authority_id, AUTHORITY);
    assert_eq!(spec.workspace_manifest_digest, digest);
    assert!(spec.credential_binding_id.is_none());
    assert!(spec.provider_resolution.is_none());
    assert!(spec.egress.is_none());
    assert!(template.admits(&spec).unwrap());
    // The broker fills only the session and the digest; every templated value
    // stays committed.
    let other_digest = template
        .launch_spec(id(LAUNCH), id(TARGET), &"e".repeat(64))
        .unwrap();
    assert!(template.admits(&other_digest).unwrap());
    let mut changed = spec.clone();
    changed.command.argv.push("--more".into());
    assert!(!template.admits(&changed).unwrap());
    let mut changed = spec.clone();
    changed.image_id = format!("sha256:{}", "f".repeat(64));
    assert!(!template.admits(&changed).unwrap());
    let mut changed = spec.clone();
    changed.timeout_seconds = 61;
    assert!(!template.admits(&changed).unwrap());
    let mut changed = spec;
    changed.egress = Some(crate::control::EgressLaunchV1::broker_proxy(3128).unwrap());
    assert!(!template.admits(&changed).unwrap());
    assert!(
        template
            .launch_spec(Uuid::nil(), id(AUTHORITY), &digest)
            .is_err()
    );
    assert!(
        template
            .launch_spec(id(SESSION), Uuid::nil(), &digest)
            .is_err()
    );
    assert!(
        template
            .launch_spec(id(SESSION), id(AUTHORITY), "not-a-digest")
            .is_err()
    );
    assert_eq!(
        template.template_hash().unwrap(),
        template.clone().template_hash().unwrap()
    );
}

#[test]
fn the_first_native_slice_admits_only_the_derivable_batch_subset() {
    let mut cases: Vec<(&str, SessionLaunchTemplateV1)> = Vec::new();
    let mut case = |name, change: fn(&mut SessionLaunchTemplateV1)| {
        let mut template = template();
        change(&mut template);
        cases.push((name, template));
    };
    case("provider", |t| t.provider = "codex".into());
    case("network", |t| t.network = NetworkV1::Bridge);
    case("interactive", |t| {
        t.security_preset = SecurityPresetV1::FixedSandboxInteractiveV3
    });
    case("engine logs", |t| {
        t.security_preset = SecurityPresetV1::FixedSandboxV1
    });
    case("observe profile", |t| t.profile = "observe".into());
    case("empty argv", |t| t.command.argv.clear());
    case("nul argument", |t| t.command.argv = vec!["a\0b".into()]);
    case("version", |t| t.version = 2);
    case("limits", |t| t.cpu_millis = 4000);
    case("timeout", |t| t.timeout_seconds = 0);
    case("image", |t| t.image_id = "latest".into());
    case("argv total", |t| {
        t.command.argv = vec!["a".repeat(4096); 17]
    });
    for (name, template) in cases {
        assert!(template.validate().is_err(), "{name}");
    }
}

#[test]
fn execution_targets_name_one_broker_profile_and_an_opaque_source() {
    execution().validate().unwrap();
    let mut target = execution();
    target.broker_id = Uuid::nil();
    assert!(target.validate().is_err());
    let long = "p".repeat(129);
    for profile in ["", "../other", "a/b", "é", long.as_str()] {
        let mut target = execution();
        target.broker_profile_id = profile.into();
        assert!(target.validate().is_err(), "{profile:?}");
    }
    let mut target = execution();
    target.source_identity_hash = "/home/user/project".into();
    assert!(target.validate().is_err());
    let mut value = serde_json::to_value(execution()).unwrap();
    value["path"] = "/home/user/project".into();
    assert!(serde_json::from_value::<SessionExecutionTargetV1>(value).is_err());
}

#[test]
fn the_initial_decision_request_is_derived_from_the_material_only() {
    let material = material();
    material.validate().unwrap();
    let request = material.decision_request().unwrap();
    assert_eq!(request.session_id.as_deref(), Some(SESSION));
    assert_eq!(request.correlation_id.as_deref(), Some(LAUNCH));
    assert_eq!(request.profile, "strict");
    assert_eq!(request.command, template().command);
    assert!(!request.human_approved);
    assert!(request.approval_hash.is_none());
    assert!(request.provider_resolution.is_none());
    // Derived labels, not declared by any agent: the gateway names the
    // project after the target, the sandbox after the session, and the agent
    // after the template provider and the session.
    assert_eq!(
        request.project_id.as_deref(),
        Some(format!("target-{TARGET}").as_str())
    );
    assert_eq!(request.sandbox_id.as_deref(), Some(SESSION));
    assert_eq!(
        request.agent_id.as_deref(),
        Some(format!("generic-{SESSION}").as_str())
    );
    assert!(request.trace_id.is_none() && request.execution_mode.is_none());
    assert_eq!(
        request.request_id,
        material.decision_request().unwrap().request_id,
        "a replay derives the same request identity"
    );
    let mut other = material.clone();
    other.launch_operation_id = id(TARGET);
    assert_ne!(
        other.decision_request().unwrap().request_id,
        request.request_id
    );
    assert_eq!(
        material.material_hash().unwrap(),
        material.clone().material_hash().unwrap()
    );
    assert_ne!(
        material.material_hash().unwrap(),
        other.material_hash().unwrap()
    );
}

#[test]
fn invalid_material_never_derives_a_request() {
    let mut cases: Vec<OwnedLaunchMaterialV1> = Vec::new();
    for change in [
        (|m: &mut OwnedLaunchMaterialV1| m.launch_id = "not-a-uuid".into())
            as fn(&mut OwnedLaunchMaterialV1),
        |m| m.expires_at = "tomorrow".into(),
        |m| m.target_revision = 0,
        |m| m.launch_audit_seq = 0,
        |m| m.session_id = Uuid::nil(),
        |m| m.launch_audit_hash = "short".into(),
        |m| m.execution.template.provider = "claude".into(),
    ] {
        let mut material = material();
        change(&mut material);
        cases.push(material);
    }
    for material in cases {
        assert!(material.decision_request().is_err());
        assert!(material.material_hash().is_err());
    }
}

#[test]
fn inbox_pages_are_bounded_and_cursor_by_audit_sequence() {
    let request = |after_seq, limit| OwnedLaunchInboxRequestV1 {
        version: 1,
        after_seq,
        limit,
    };
    request(None, 1).validate().unwrap();
    request(Some(7), MAX_LAUNCH_INBOX_PAGE).validate().unwrap();
    assert!(request(None, 0).validate().is_err());
    assert!(request(None, MAX_LAUNCH_INBOX_PAGE + 1).validate().is_err());
    assert!(request(Some(0), 1).validate().is_err());
    assert!(
        serde_json::from_value::<OwnedLaunchInboxRequestV1>(
            serde_json::json!({"version":1,"after_seq":null,"limit":1,"tenant_id":"other"})
        )
        .is_err()
    );
}

/// A version 1 catalogue record keeps its exact bytes and its provisioning
/// input hash: the optional execution section of version 2 is never written
/// for it, so a record committed before that section still replays.
#[test]
fn a_version_1_target_record_keeps_its_exact_bytes_and_input_hash() {
    use crate::control::session_control::{
        ProvisionSessionLaunchTargetV1, SessionLaunchTargetRecordV1,
    };
    const RECORD: &str = concat!(
        r#"{"version":1,"launch_target_id":"22222222-2222-4222-8222-222222222222","#,
        r#""revision":1,"tenant_id":"tenant-pin","organization_scope":"org-pin","#,
        r#""active":true,"launchers":[{"kind":"human_local","#,
        r#""installation_id":"33333333-3333-4333-8333-333333333333","#,
        r#""account_id":"44444444-4444-4444-8444-444444444444"}]}"#
    );
    let record: SessionLaunchTargetRecordV1 = serde_json::from_str(RECORD).unwrap();
    record.validate().unwrap();
    assert!(record.execution.is_none());
    assert_eq!(serde_json::to_string(&record).unwrap(), RECORD);
    let command = ProvisionSessionLaunchTargetV1 {
        version: 1,
        operation_id: id("11111111-1111-4111-8111-111111111111"),
        expected_revision: 0,
        target: record,
    };
    assert_eq!(
        serde_json::to_string(&command).unwrap(),
        format!(
            r#"{{"version":1,"operation_id":"11111111-1111-4111-8111-111111111111","expected_revision":0,"target":{RECORD}}}"#
        )
    );
    assert_eq!(
        command.input_hash().unwrap(),
        "febb9a2864b6929307d8ab0fd419bece2ac2d01206ea7534b5e303655a0bea9c"
    );
    // A version 1 record carrying an execution section is not version 1.
    let mut with_execution = command.target.clone();
    with_execution.execution = Some(execution());
    assert!(with_execution.validate().is_err());
}

#[test]
fn launch_template_with_broker_proxy_egress_validates_observe_and_enforces_admits() {
    let mut t = template();
    t.profile = "observe".into();
    t.egress = Some(crate::control::EgressLaunchV1::broker_proxy(8443).unwrap());
    t.validate().unwrap();
    let spec = t
        .launch_spec(id(SESSION), id(TARGET), &"b".repeat(64))
        .unwrap();
    assert_eq!(spec.egress, t.egress);
    assert_eq!(spec.profile, "observe");
    assert!(t.admits(&spec).unwrap());

    // Any egress drift, removal, port change, or profile mismatch fails closed.
    let mut no_egress = spec.clone();
    no_egress.egress = None;
    assert!(!t.admits(&no_egress).unwrap());

    let mut wrong_port = spec.clone();
    wrong_port.egress = Some(crate::control::EgressLaunchV1::broker_proxy(9443).unwrap());
    assert!(!t.admits(&wrong_port).unwrap());

    let mut wrong_profile = spec.clone();
    wrong_profile.profile = "strict".into();
    assert!(!t.admits(&wrong_profile).unwrap());

    // Conversely, a template without egress never admits a launch requesting egress.
    assert!(!template().admits(&spec).unwrap());

    // Mediated egress requires profile="observe" and NetworkV1::None.
    let mut bad_profile = t.clone();
    bad_profile.profile = "strict".into();
    assert!(bad_profile.validate().is_err());
    let mut bad_net = t.clone();
    bad_net.network = NetworkV1::Bridge;
    assert!(bad_net.validate().is_err());
}

#[test]
fn explicit_conversation_is_pinned_before_execution_and_unknown_clients_are_refused() {
    use crate::control::owned_conversation::{
        ConversationProtocolV2, ConversationSelectionV2, PEER_PROGRAM, PROFILE,
    };
    let mut batch = template();
    batch.command.argv = vec![PEER_PROGRAM.into()];
    let batch_json = serde_json::to_value(&batch).unwrap();
    assert!(batch_json.get("conversation").is_none());
    let old: SessionLaunchTemplateV1 = serde_json::from_value(batch_json).unwrap();
    assert_eq!(batch.template_hash().unwrap(), old.template_hash().unwrap());
    let mut conversation = batch.clone();
    conversation.conversation = Some(ConversationSelectionV2 {
        profile: PROFILE.into(),
        protocol: ConversationProtocolV2::DeterministicPeerV1,
        client_revision: "1".into(),
    });
    let spec = conversation
        .launch_spec(id(SESSION), id(AUTHORITY), &"c".repeat(64))
        .unwrap();
    assert_eq!(spec.conversation, conversation.conversation);
    assert!(!batch.admits(&spec).unwrap());
    assert!(conversation.admits(&spec).unwrap());
    assert_ne!(
        conversation.template_hash().unwrap(),
        batch.template_hash().unwrap()
    );

    for change in [
        (
            crate::broker_registry::owned_execution::OWNED_EXECUTION_PROFILE_V1,
            ConversationProtocolV2::DeterministicPeerV1,
            "1",
        ),
        (PROFILE, ConversationProtocolV2::DeterministicPeerV1, "2"),
        (PROFILE, ConversationProtocolV2::CodexAppServerV2, "1"),
        (PROFILE, ConversationProtocolV2::ClaudeStreamJson, "1"),
    ] {
        let mut incompatible = conversation.clone();
        incompatible.conversation = Some(ConversationSelectionV2 {
            profile: change.0.into(),
            protocol: change.1,
            client_revision: change.2.into(),
        });
        assert!(incompatible.validate().is_err());
    }
    let incompatible_settings: [fn(&mut SessionLaunchTemplateV1); 3] = [
        |template| template.command.argv.push("--unexpected".into()),
        |template| template.capture_output = true,
        |template| {
            template.profile = "observe".into();
            template.network = NetworkV1::Bridge;
        },
    ];
    for change in incompatible_settings {
        let mut incompatible = conversation.clone();
        change(&mut incompatible);
        assert!(incompatible.validate().is_err());
    }
    // M80: Podman + mediated broker_proxy_v1 on network=none + observe is admitted.
    let mut podman_egress = conversation.clone();
    podman_egress.runtime_kind = RuntimeKindV1::Podman;
    podman_egress.profile = "observe".into();
    podman_egress.egress = Some(crate::control::EgressLaunchV1::broker_proxy(3128).unwrap());
    assert!(podman_egress.validate().is_ok());
}
