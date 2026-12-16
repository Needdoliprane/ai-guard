//! Native launch preparation: the operator profile reproduces the launch
//! template, and the intent then carries exactly the decision request derived
//! from the launch material, in the session the launch assigned. No provider,
//! credential, egress or runtime is reached.

use super::*;
use crate::control::session_execution::{OwnedLaunchMaterialV1, test_material};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const IMAGE: &str = "ai-guard/worker:test";

struct Paths {
    _directory: tempfile::TempDir,
    project: std::path::PathBuf,
    config: std::path::PathBuf,
}

fn paths() -> Paths {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let base = directory.path().canonicalize().unwrap();
    let project = base.join("project");
    let config = base.join("config");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(&config).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
    Paths {
        _directory: directory,
        project,
        config,
    }
}

/// The run options an owned execution profile derives for one launch.
fn options(paths: &Paths, argv: &[&str], profile: &str) -> RunOptions {
    serde_json::from_value(json!({
        "project": paths.project,
        "config_dir": paths.config,
        "gateway": "http://127.0.0.1:18787",
        "runtime": "docker",
        "runtime_program": "/usr/bin/false",
        "runtime_endpoint": "unix:///never-used",
        "image": IMAGE,
        "profile": profile,
        "network": "none",
        "allow_rootful_runtime": false,
        "timeout": 60,
        "provider": "generic",
        "client": null,
        "auth_mode": null,
        "client_profile": null,
        "providers_file": null,
        "prompt": null,
        "model": null,
        "approve_hash": null,
        "capture_output": false,
        "interactive": false,
        "secret_env_file": null,
        "argv": argv,
    }))
    .unwrap()
}

#[test]
fn a_native_launch_intent_carries_only_the_material_decision_request() {
    let paths = paths();
    let launch = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let material = test_material(launch, Uuid::new_v4(), "owned-local", IMAGE);
    let prepared = prepare_native_launch_submission(
        options(&paths, &["/bin/true"], "strict"),
        operation,
        &material,
        &[],
    )
    .unwrap();
    let intent = prepared.intent();
    assert_eq!(intent.version(), 3);
    assert_eq!(intent.operation_id(), operation);
    assert_eq!(intent.session(), material.session_id);
    let expected_commitment = crate::broker::intent::OwnedLaunchCommitmentV1 {
        conversation: None,
        launch_operation_id: launch,
        material_hash: material.material_hash().unwrap(),
    };
    assert_eq!(intent.native_launch(), Some(&expected_commitment));
    let roundtrip =
        crate::broker::intent::ExecutionIntentV1::from_bytes(&intent.canonical_bytes().unwrap())
            .unwrap();
    assert_eq!(roundtrip.native_launch(), Some(&expected_commitment));
    assert_eq!(
        roundtrip.intent_hash().unwrap(),
        intent.intent_hash().unwrap()
    );
    assert_eq!(
        serde_json::to_value(intent.request_data()).unwrap(),
        serde_json::to_value(material.decision_request().unwrap()).unwrap(),
        "the broker supplies no request of its own"
    );
    assert!(intent.request_data().provider_resolution.is_none());
    assert!(prepared.launch.is_none());
    assert!(matches!(prepared.binding, PreparedBinding::None));
}

#[test]
fn a_profile_that_does_not_reproduce_the_template_prepares_nothing() {
    let paths = paths();
    let material = test_material(Uuid::new_v4(), Uuid::new_v4(), "owned-local", IMAGE);
    let operation = Uuid::new_v4();
    let refusal = |options, operation, material: &OwnedLaunchMaterialV1| {
        let error = prepare_native_launch_submission(options, operation, material, &[])
            .expect_err("the native launch was prepared");
        format!("{error:#}")
    };
    const TEMPLATE: &str = "the broker profile does not reproduce the native launch template";
    const SUBSET: &str = "native launch preparation requires the closed batch subset";
    // Another command than the launch template.
    let error = refusal(
        options(&paths, &["/bin/false"], "strict"),
        operation,
        &material,
    );
    assert!(error.contains(TEMPLATE), "{error}");
    // Another policy profile than the launch template.
    let error = refusal(
        options(&paths, &["/bin/true"], "review"),
        operation,
        &material,
    );
    assert!(error.contains(TEMPLATE), "{error}");
    // The closed batch subset: no interactive run, approval or credential.
    let mut interactive = options(&paths, &["/bin/true"], "strict");
    interactive.interactive = true;
    let mut approval = options(&paths, &["/bin/true"], "strict");
    approval.approve_hash = Some("a".repeat(64));
    let mut credential = options(&paths, &["/bin/true"], "strict");
    credential.secret_env_file = Some(paths.config.join("credential.env"));
    for options in [interactive, approval, credential] {
        let error = refusal(options, operation, &material);
        assert!(error.contains(SUBSET), "{error}");
    }
    let error = refusal(
        options(&paths, &["/bin/true"], "strict"),
        Uuid::nil(),
        &material,
    );
    assert!(error.contains(SUBSET), "{error}");
    // An invalid material derives no decision request: the same refusal.
    let mut invalid = material;
    invalid.execution.template.provider = "codex".into();
    let expected = format!(
        "{:#}",
        invalid
            .decision_request()
            .expect_err("an invalid material derives a decision request")
    );
    assert_eq!(
        refusal(
            options(&paths, &["/bin/true"], "strict"),
            operation,
            &invalid
        ),
        expected
    );
}

#[test]
fn managed_provider_mediated_egress_native_launch_prepares_api_and_subscription_and_repeats_without_collision()
 {
    use crate::{
        control::{EgressLaunchV1, NetworkV1},
        provider::{AuthMode, AuthPreference, ClientKind, ClientTransport, ProviderResolutionV1},
    };
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let paths = paths();
    let write_0600 = |path: &std::path::Path, bytes: &[u8]| {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    };
    let api_env = paths.config.join("api.env");
    write_0600(
        &api_env,
        b"OPENAI_API_KEY=sk-synthetic-codex-test-0123456789\nANTHROPIC_API_KEY=sk-ant-synthetic-claude-0123456789\n",
    );
    let codex_auth = paths.config.join("codex-auth.json");
    write_0600(
        &codex_auth,
        br#"{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"chatgpt-synthetic-access-token-0123456789"}}"#,
    );
    let claude_oauth = paths.config.join("claude-oauth.env");
    write_0600(
        &claude_oauth,
        b"CLAUDE_CODE_OAUTH_TOKEN=claude-synthetic-oauth-token-0123456789\n",
    );
    let providers_file = paths.config.join("providers.json");
    write_0600(
        &providers_file,
        &serde_json::to_vec(&json!({
            "version": 1,
            "profiles": [
                {
                    "id": "codex-api",
                    "revision": 1,
                    "client": "codex",
                    "auth_mode": "api",
                    "model": "gpt-6-luna",
                    "credential": {"kind": "api_env_file", "path": api_env, "key": "OPENAI_API_KEY"}
                },
                {
                    "id": "claude-api",
                    "revision": 1,
                    "client": "claude_code",
                    "auth_mode": "api",
                    "model": "claude-haiku-5-5",
                    "credential": {"kind": "api_env_file", "path": api_env, "key": "ANTHROPIC_API_KEY"}
                },
                {
                    "id": "codex-sub",
                    "revision": 1,
                    "client": "codex",
                    "auth_mode": "subscription",
                    "model": "gpt-6-luna",
                    "credential": {"kind": "codex_auth_file", "path": codex_auth}
                },
                {
                    "id": "claude-sub",
                    "revision": 1,
                    "client": "claude_code",
                    "auth_mode": "subscription",
                    "model": "claude-haiku-5-5",
                    "credential": {"kind": "claude_oauth_env_file", "path": claude_oauth}
                }
            ]
        }))
        .unwrap(),
    );

    let egress = EgressLaunchV1::broker_proxy(3128).unwrap();
    let cases = [
        (
            "codex-api",
            ClientKind::Codex,
            AuthMode::Api,
            "codex",
            "codex",
            "gpt-6-luna",
        ),
        (
            "claude-api",
            ClientKind::ClaudeCode,
            AuthMode::Api,
            "claude-code",
            "claude",
            "claude-haiku-5-5",
        ),
        (
            "codex-sub",
            ClientKind::Codex,
            AuthMode::Subscription,
            "codex",
            "codex",
            "gpt-6-luna",
        ),
        (
            "claude-sub",
            ClientKind::ClaudeCode,
            AuthMode::Subscription,
            "claude-code",
            "claude",
            "claude-haiku-5-5",
        ),
    ];

    for (profile_id, client_kind, auth_mode, cli_client, provider_name, model) in cases {
        let binding_id = Uuid::new_v4();
        let resolution = ProviderResolutionV1 {
            version: 1,
            client: client_kind,
            auth_mode,
            transport: ClientTransport::Batch,
            profile_id: profile_id.into(),
            profile_revision: 1,
            model: Some(model.into()),
            credential_binding_id: binding_id,
            credential_names: vec![crate::provider::BOOTSTRAP_ENV.into()],
            invocation_preset_version: 1,
            provenance: crate::provider::ProviderChoiceProvenanceV1 {
                client: crate::provider::ChoiceSource::Cli,
                auth_mode: crate::provider::ChoiceSource::Cli,
                profile: crate::provider::ChoiceSource::Profile,
                model: crate::provider::ChoiceSource::Cli,
            },
        };
        let mut material = test_material(Uuid::new_v4(), Uuid::new_v4(), "owned-local", IMAGE);
        material.execution.template.profile = "observe".into();
        material.execution.template.network = NetworkV1::None;
        material.execution.template.provider = provider_name.into();
        material.execution.template.egress = Some(egress.clone());
        material.execution.template.command.argv =
            crate::provider::bootstrap_argv(&resolution, Some("Reply with OK")).unwrap();
        material.execution.template.provider_resolution = Some(resolution);

        let make_opts = || {
            let mut opts = options(&paths, &[], "observe");
            opts.client = Some(cli_client.into());
            opts.auth_mode = Some(AuthPreference::from(auth_mode));
            opts.client_profile = Some(profile_id.into());
            opts.providers_file = Some(providers_file.clone());
            opts.model = Some(model.into());
            opts.prompt = Some("Reply with OK".into());
            opts
        };

        // Run TWO consecutive launches sharing the exact same template `credential_binding_id`:
        // ephemeral staging prevents EEXIST collisions across launches of the same target revision.
        for _ in 0..2 {
            let prepared =
                prepare_native_launch_submission(make_opts(), Uuid::new_v4(), &material, &[])
                    .unwrap_or_else(|e| panic!("{profile_id} failed: {e:#}"));
            assert_eq!(prepared.intent().egress(), Some(&egress));
            assert_eq!(prepared.intent().version(), 3);
            assert!(prepared.intent().native_launch().is_some());
            assert_eq!(
                serde_json::to_value(prepared.intent().request_data()).unwrap(),
                serde_json::to_value(material.decision_request().unwrap()).unwrap()
            );
            match &prepared.binding {
                PreparedBinding::Provider(file) => {
                    assert!(!file.bytes().is_empty());
                    let reference = prepared
                        .intent()
                        .provider_credential()
                        .expect("provider credential ref");
                    assert_eq!(reference.binding_id(), binding_id);
                    assert_eq!(reference.file_name(), format!("{binding_id}.json"));
                }
                _ => panic!("{profile_id}: expected PreparedBinding::Provider"),
            }
            drop(prepared);
        }
        // Ephemeral staging leaves zero lingering files in credential-bindings/.
        let bindings_dir = paths.config.join("credential-bindings");
        if bindings_dir.exists() {
            assert_eq!(
                fs::read_dir(&bindings_dir).unwrap().count(),
                0,
                "{profile_id}: ephemeral staging must leave no lingering files"
            );
        }
    }
}

#[test]
fn managed_provider_mediated_egress_refuses_silent_fallback_bridge_conversation_and_drift() {
    use crate::{
        control::{EgressLaunchV1, NetworkV1},
        provider::{AuthMode, AuthPreference, ClientKind, ClientTransport, ProviderResolutionV1},
    };
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let paths = paths();
    let api_env = paths.config.join("api.env");
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&api_env)
        .unwrap();
    f.write_all(b"OPENAI_API_KEY=sk-synthetic-codex-test-0123456789\n")
        .unwrap();
    f.sync_all().unwrap();
    let providers_file = paths.config.join("providers.json");
    let mut pf = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&providers_file)
        .unwrap();
    pf.write_all(
        &serde_json::to_vec(&json!({
            "version": 1,
            "profiles": [
                {
                    "id": "codex-api",
                    "revision": 1,
                    "client": "codex",
                    "auth_mode": "api",
                    "model": "gpt-6-luna",
                    "credential": {"kind": "api_env_file", "path": api_env, "key": "OPENAI_API_KEY"}
                },
                {
                    "id": "codex-sub",
                    "revision": 1,
                    "client": "codex",
                    "auth_mode": "subscription",
                    "model": "gpt-6-luna",
                    "credential": {"kind": "codex_auth_file", "path": paths.config.join("missing-auth.json")}
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    pf.sync_all().unwrap();

    let egress = EgressLaunchV1::broker_proxy(3128).unwrap();
    let base_material = |auth_mode: AuthMode, profile_id: &str| {
        let resolution = ProviderResolutionV1 {
            version: 1,
            client: ClientKind::Codex,
            auth_mode,
            transport: ClientTransport::Batch,
            profile_id: profile_id.into(),
            profile_revision: 1,
            model: Some("gpt-6-luna".into()),
            credential_binding_id: Uuid::new_v4(),
            credential_names: vec![crate::provider::BOOTSTRAP_ENV.into()],
            invocation_preset_version: 1,
            provenance: crate::provider::ProviderChoiceProvenanceV1 {
                client: crate::provider::ChoiceSource::Cli,
                auth_mode: crate::provider::ChoiceSource::Cli,
                profile: crate::provider::ChoiceSource::Profile,
                model: crate::provider::ChoiceSource::Cli,
            },
        };
        let mut m = test_material(Uuid::new_v4(), Uuid::new_v4(), "owned-local", IMAGE);
        m.execution.template.profile = "observe".into();
        m.execution.template.network = NetworkV1::None;
        m.execution.template.provider = "codex".into();
        m.execution.template.egress = Some(egress.clone());
        m.execution.template.command.argv =
            crate::provider::bootstrap_argv(&resolution, Some("Reply with OK")).unwrap();
        m.execution.template.provider_resolution = Some(resolution);
        m
    };
    let make_opts = |auth: AuthPreference, profile_id: &str| {
        let mut opts = options(&paths, &[], "observe");
        opts.client = Some("codex".into());
        opts.auth_mode = Some(auth);
        opts.client_profile = Some(profile_id.into());
        opts.providers_file = Some(providers_file.clone());
        opts.model = Some("gpt-6-luna".into());
        opts.prompt = Some("Reply with OK".into());
        opts
    };

    // 1. Missing subscription credential MUST fail closed (never fall back to paid API).
    let sub_mat = base_material(AuthMode::Subscription, "codex-sub");
    assert!(
        prepare_native_launch_submission(
            make_opts(AuthPreference::Subscription, "codex-sub"),
            Uuid::new_v4(),
            &sub_mat,
            &[],
        )
        .is_err()
    );
    assert!(
        prepare_native_launch_submission(
            make_opts(AuthPreference::Api, "codex-api"),
            Uuid::new_v4(),
            &sub_mat,
            &[],
        )
        .is_err()
    );

    // 2. Network bridge MUST be refused (Q2).
    let api_mat = base_material(AuthMode::Api, "codex-api");
    let mut bridge_opts = make_opts(AuthPreference::Api, "codex-api");
    bridge_opts.network = crate::runtime::NetworkMode::Bridge;
    assert!(prepare_native_launch_submission(bridge_opts, Uuid::new_v4(), &api_mat, &[]).is_err());

    // 3. Managed provider without mediated egress MUST be refused.
    let mut no_egress = api_mat.clone();
    no_egress.execution.template.egress = None;
    assert!(
        prepare_native_launch_submission(
            make_opts(AuthPreference::Api, "codex-api"),
            Uuid::new_v4(),
            &no_egress,
            &[],
        )
        .is_err()
    );

    // 4. Model drift MUST be refused.
    let mut wrong_model = make_opts(AuthPreference::Api, "codex-api");
    wrong_model.model = Some("gpt-5-other".into());
    assert!(prepare_native_launch_submission(wrong_model, Uuid::new_v4(), &api_mat, &[]).is_err());

    // 5. Profile revision drift MUST be refused.
    let mut rev_drift = api_mat.clone();
    rev_drift
        .execution
        .template
        .provider_resolution
        .as_mut()
        .unwrap()
        .profile_revision = 2;
    assert!(
        prepare_native_launch_submission(
            make_opts(AuthPreference::Api, "codex-api"),
            Uuid::new_v4(),
            &rev_drift,
            &[],
        )
        .is_err()
    );

    // 6. Manual credential file MUST be refused (Q6).
    let mut manual_opts = make_opts(AuthPreference::Api, "codex-api");
    manual_opts.secret_env_file = Some(api_env.clone());
    assert!(prepare_native_launch_submission(manual_opts, Uuid::new_v4(), &api_mat, &[]).is_err());

    // 7. M80: Conversation + mediated egress (`broker_proxy_v1` + `network: none`) is admitted
    //    and carries the exact conversation commitment, while `bridge` remains refused.
    let mut conv_mat = api_mat;
    conv_mat.execution.template.capture_output = false;
    conv_mat.execution.template.conversation = Some(
        crate::control::owned_conversation::ConversationSelectionV2 {
            profile: crate::control::owned_conversation::PROFILE.into(),
            protocol:
                crate::control::owned_conversation::ConversationProtocolV2::DeterministicPeerV1,
            client_revision: "1".into(),
        },
    );
    let prepared_conv = prepare_native_launch_submission(
        make_opts(AuthPreference::Api, "codex-api"),
        Uuid::new_v4(),
        &conv_mat,
        &[],
    )
    .expect("conversation + broker_proxy_v1 on network=none must be admitted");
    assert!(
        prepared_conv
            .intent
            .native_launch()
            .and_then(|nl| nl.conversation.as_ref())
            .is_some()
    );
    assert_eq!(prepared_conv.intent.egress(), Some(&egress));
    let mut conv_bridge = make_opts(AuthPreference::Api, "codex-api");
    conv_bridge.network = crate::runtime::NetworkMode::Bridge;
    assert!(
        prepare_native_launch_submission(conv_bridge, Uuid::new_v4(), &conv_mat, &[]).is_err(),
        "conversation + bridge must stay refused"
    );
}
