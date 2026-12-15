use super::*;
use crate::{
    aifm::{
        AifmAllowedImageV1, AifmErrorCodeV1, AifmMachineCredentialConfig, AifmMachineIdentity,
        AifmMachineRole, AifmService, AifmServiceRuntimeOptions, MISSION_OPERATION_REQUEST_V1,
        MissionAssignmentV1, MissionOperationRequestV1, SystemClock,
    },
    control_fs::PrivateFile,
    policy::{Policy, canonical_policy_sha256},
    redaction::Redactor,
    runtime::kubernetes::session_test_peer::{PeerReply, SessionTestPeer},
};
use axum::http::StatusCode;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

fn token_file(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, Uuid::new_v4().to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn machine(
    root: &Path,
    name: &str,
    role: AifmMachineRole,
    tenant_id: Uuid,
    installation_id: Uuid,
) -> (AifmMachineCredentialConfig, AifmMachineIdentity) {
    let principal_id = Uuid::new_v4();
    (
        AifmMachineCredentialConfig {
            credential_id: name.into(),
            principal_id,
            tenant_id,
            installation_id,
            role,
            token_file: token_file(root, name),
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineIdentity {
            credential_id: name.into(),
            principal_id,
            tenant_id,
            installation_id,
            role,
            mtls_allowed_identities: Vec::new(),
        },
    )
}

#[tokio::test]
async fn submission_and_exact_replay_reconcile_while_only_observation_pool_is_closed() {
    let peer = SessionTestPeer::start().await;
    let root = peer.ca().parent().unwrap();
    let ca = PrivateFile::open(peer.ca(), 64 * 1024).unwrap();
    let binding = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        peer.endpoint(),
        &Uuid::new_v4().to_string(),
        "tenant-a",
        &Uuid::new_v4().to_string(),
        ca.digest(),
    )
    .unwrap();
    let kube_token = token_file(root, "kubernetes-token");
    let backend = KubernetesJobBackend::connect(
        "cluster".into(),
        binding,
        KubernetesCredentials::bearer(ca, PrivateFile::open(&kube_token, 8192).unwrap()),
    )
    .unwrap();

    let mut created = None;
    peer.respond(move |request| {
        let path = request.target();
        if path.ends_with("/runtimeclasses/gvisor") {
            return PeerReply::json(200, &json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass",
                "metadata":{"name":"gvisor"},"handler":"runsc"}));
        }
        if path.ends_with("/networkpolicies") {
            return PeerReply::json(200, &json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicyList",
                "items":[{"metadata":{"namespace":"tenant-a"},"spec":{"podSelector":{},"policyTypes":["Egress"],"egress":[]}}]}));
        }
        if request.method() == "POST" && path.ends_with("/jobs?fieldValidation=Strict") {
            let mut manifest: Value = serde_json::from_slice(request.body()).unwrap();
            manifest["metadata"]["uid"] = json!(Uuid::new_v4());
            manifest["metadata"]["resourceVersion"] = json!("1");
            created = Some(manifest.clone());
            return PeerReply::json(201, &manifest);
        }
        if path.contains("/jobs/") && let Some(manifest) = &created {
            return PeerReply::json(200, manifest);
        }
        if path.contains("/pods?") {
            return PeerReply::json(200, &json!({"apiVersion":"v1","kind":"PodList","items":[]}));
        }
        PeerReply::json(404, &json!({}))
    });
    // Inject an unavailable observation queue in this instance. One operator and
    // one reader exercise their ordinary paths without concurrent connections.
    backend.transport.close_test_observation_pool();
    let tenant_id = Uuid::new_v4();
    let installation_id = Uuid::new_v4();
    let (operator_config, operator) = machine(
        root,
        "operator",
        AifmMachineRole::MissionOperator,
        tenant_id,
        installation_id,
    );
    let (reader_config, reader) = machine(
        root,
        "reader",
        AifmMachineRole::Read,
        tenant_id,
        installation_id,
    );
    let image_digest = format!("sha256:{}", "a".repeat(64));
    let options = AifmServiceRuntimeOptions {
        tenant_id,
        installation_id,
        max_active_missions: 1,
        policy_freshness_window_seconds: 300,
        watched_policy_file: None,
        worker_service_account: "mission-worker".into(),
        workload_issuer: "https://issuer.example.invalid".into(),
        projected_token_audience: "c12".into(),
        projected_token_expiration_seconds: 600,
        gvisor_runtime_class_name: Some("gvisor".into()),
        gvisor_runtime_class_handler: Some("runsc".into()),
        worker_mtls_secret_name: None,
        allowed_images: vec![AifmAllowedImageV1 {
            image_digest: image_digest.clone(),
            image_ref: format!("registry.example.invalid/workload@{image_digest}"),
        }],
    };
    let policy = Policy::default_aifm();
    let policy_bytes = serde_json::to_vec(&policy).unwrap();
    let (service, _, _) = AifmService::new(
        &root.join("aifm"),
        options,
        &[operator_config, reader_config],
        policy,
        &policy_bytes,
        Arc::new(backend),
        Arc::new(SystemClock),
        &Redactor::new(vec![]),
    )
    .unwrap();
    let request = MissionOperationRequestV1 {
        schema_version: MISSION_OPERATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        mission: MissionAssignmentV1 {
            mission_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            project_id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            attempt_id: Uuid::new_v4(),
            generation: 1,
            workflow: "example".into(),
            revision: 1,
            policy_digest: canonical_policy_sha256(&policy_bytes),
            image_digest,
            expires_at: chrono::Utc::now().timestamp() + 600,
            data_workspace_id: None,
            data_workspace_slug: None,
        },
        workflow_digest: format!("sha256:{}", "d".repeat(64)),
        expected_policy_generation: 1,
        profile: "j05".into(),
        source_commit: "a".repeat(40),
    };
    let op_id = request.operation_id;
    let (status, first) = service
        .submit_mission_operation(&operator, installation_id, request.clone())
        .await
        .expect("a J05 mutation must reconcile on its mutation permits");
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(first.job_uid.is_some());
    let refused = service
        .get_mission_operation(&reader, installation_id, op_id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, AifmErrorCodeV1::ServiceUnavailable);
    let (status, replay) = service
        .submit_mission_operation(&operator, installation_id, request)
        .await
        .expect("exact replay uses its mutation permits");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first.job_uid, replay.job_uid);
    assert_eq!(
        peer.requests()
            .iter()
            .filter(|r| r.method() == "POST")
            .count(),
        1
    );
}
