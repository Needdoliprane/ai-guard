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
