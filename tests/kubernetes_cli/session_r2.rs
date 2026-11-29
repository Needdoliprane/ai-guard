//! Exercise the native R2 operator CLI against the real broker API and Store.
use super::{
    CLUSTER_UID, NAMESPACE_UID, Pki, Server, TOKEN, WorkspaceReply, command, private_write,
    refused, run, support,
};
use agentsandbox::{
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    broker_registry::{BrokerAuthorityV1, BrokerGrantMutationV1, BrokerRuntimeKindV1},
    control::{
        MigrationReportV1, QuotaPolicyV1,
        kubernetes_session::{
            KubernetesSessionEffectFenceV2, KubernetesSessionReservationApprovalV2,
            KubernetesSessionReservationCloseReasonV2, KubernetesSessionReservationIntentV2,
            KubernetesSessionReservationPolicyV2, KubernetesSessionReservationStateDataV2,
            KubernetesSessionReservationStateV2,
            effects::{
                KubernetesSessionEffectActionV2, KubernetesSessionEffectClaimAckV2,
                KubernetesSessionEffectDispositionV2, KubernetesSessionEffectOutcomeV2,
                KubernetesSessionEffectPolicyV2, KubernetesSessionEffectRequestV2,
                KubernetesSessionEffectResultV2, KubernetesSessionEffectStateV2,
                KubernetesSessionEffectSubjectV2, KubernetesSessionSettlementV2,
                KubernetesSessionStoragePolicyV2,
            },
        },
    },
    policy::Policy,
    provider::{
        AuthMode, BOOTSTRAP_ENV, BOOTSTRAP_PROGRAM, ChoiceSource, ClientKind, ClientTransport,
        ProviderChoiceProvenanceV1, ProviderResolutionV1,
    },
    redaction::Redactor,
    runtime::kubernetes::{
        KubernetesAuthorityV1, KubernetesSessionStorageRequestV2,
        session_profile::{
            KubernetesSessionBindingV2, KubernetesSessionIdsV2, KubernetesSessionInvocationV2,
            KubernetesSessionProfileV2, KubernetesSessionResourcesV2,
        },
    },
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
    workspace::Manifest,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::ErrorKind, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, process::Command, sync::oneshot, task::JoinSet};
use uuid::Uuid;

const TENANT: &str = "tenant-a";
const SECRET: &str = "public-session-r2-fixture-broker-token-00000000000000000";

fn fixture_store(root: &Path) -> Store {
    type Migration = fn(&Store, &Path) -> anyhow::Result<MigrationReportV1>;
    let store = Store::open_for_tenant(
        &root.join("tenant.sqlite"),
        TENANT,
        Redactor::new(vec![]),
        1000,
    )
    .unwrap();
    let migrations: [Migration; 9] = [
        Store::migrate_control_v3,
        Store::migrate_identity_v4,
        Store::migrate_human_access_v5,
        Store::migrate_workload_v6,
        Store::migrate_human_brokers_v7,
        Store::migrate_kubernetes_create_v8,
        Store::migrate_kubernetes_policy_v9,
        Store::migrate_human_workers_v10,
        Store::migrate_kubernetes_session_reservations_v11,
    ];
    for (before, migrate) in (2..11).zip(migrations) {
        assert_eq!(
            migrate(&store, &root.join(format!("before-{before}.sqlite")))
                .unwrap()
                .to_version,
            before + 1,
        );
    }
    store
}

fn session_profile(
    authority: &KubernetesAuthorityV1,
    ids: KubernetesSessionIdsV2,
    image: &str,
) -> KubernetesSessionProfileV2 {
    let binding = KubernetesSessionBindingV2::new(authority, ids).unwrap();
    let provider = ProviderResolutionV1 {
        version: 1,
        client: ClientKind::Codex,
        auth_mode: AuthMode::Api,
        transport: ClientTransport::Batch,
        profile_id: "default".into(),
        profile_revision: 1,
        model: None,
        credential_binding_id: Uuid::new_v4(),
        credential_names: vec![BOOTSTRAP_ENV.into()],
        invocation_preset_version: 1,
        provenance: ProviderChoiceProvenanceV1 {
            client: ChoiceSource::Cli,
            auth_mode: ChoiceSource::Cli,
            profile: ChoiceSource::Cli,
            model: ChoiceSource::Cli,
        },
    };
    let args = [
        "exec",
        "--client",
        "codex",
        "--auth-mode",
        "api",
        "--transport",
        "batch",
        "--preset-version",
        "1",
        "--prompt",
        "public session R2 fixture",
    ]
    .map(str::to_owned);
    KubernetesSessionProfileV2::build(
        authority,
        &binding,
        image,
        KubernetesSessionResourcesV2 {
            cpu_millis: 500,
            memory_mib: 128,
            temporary_mib: 8,
            home_mib: 8,
            deadline_seconds: 60,
        },
        &provider,
        KubernetesSessionInvocationV2::new(BOOTSTRAP_PROGRAM, &args).unwrap(),
        &Manifest::new(),
    )
    .unwrap()
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct SessionReport {
    version: u32,
    reservation_id: String,
    local_phase: String,
    // The wire includes this field even when the operation reports null.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    central_state: Option<KubernetesSessionReservationStateDataV2>,
    execution_available: bool,
    runtime_state: String,
}

fn session_command(root: &Path, action: &str) -> Command {
    let mut command = command();
    command
        .args(["kubernetes", "session", action, "--control-file"])
        .arg(root.join("control.json"))
        .arg("--journal-dir")
        .arg(root.join("journal"));
    command
}

async fn invoke(root: &Path, action: &str, reservation_id: &str) -> SessionReport {
    let mut command = session_command(root, action);
    if action == "prepare" {
        command.arg("--intent-file").arg(root.join("intent.json"));
    }
    let output = run(command, root).await;
    assert!(
        output.status.success(),
        "session {action} exit {:?}",
        output.status.code()
    );
    assert!(output.stderr.is_empty(), "session {action} emitted stderr");
    assert!(output.stdout.ends_with(b"\n") && output.stdout.len() <= 8193);
    assert!(
        !output
            .stdout
            .windows(SECRET.len())
            .any(|bytes| bytes == SECRET.as_bytes())
    );
    // Deserialize one complete object with no trailing output or unknown fields.
    let report: SessionReport = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report.version, 2);
    assert_eq!(report.reservation_id, reservation_id);
    assert!(!report.execution_available);
    assert_eq!(report.runtime_state, "not_observed");
    report
}

struct SessionFixture {
    store: Arc<Store>,
    quota: QuotaPolicyV1,
    intent: KubernetesSessionReservationIntentV2,
    session_id: Uuid,
    attempt_id: Uuid,
    gateway: String,
    server: JoinSet<()>,
}

async fn start_session(
    root: &Path,
    authority: KubernetesAuthorityV1,
    storage_class: Option<&str>,
) -> SessionFixture {
    let store = Arc::new(fixture_store(root));
    let control_namespace_uuid: Uuid = store
        .supervision_state()
        .unwrap()
        .control_namespace_uuid
        .unwrap()
        .parse()
        .unwrap();
    let broker_id = Uuid::new_v4();
    let incarnation_id = Uuid::new_v4();
    let credential_id = Uuid::new_v4();
    let expires = "2100-01-01T00:00:00.000Z";
    store
        .issue_workload_binding(&WorkloadBindingIssueV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            credential_id: credential_id.to_string(),
            expected_revision: 0,
            subject: WorkloadSubjectV1::Broker {
                broker_id: broker_id.to_string(),
                incarnation_id: incarnation_id.to_string(),
            },
            sha256_digest: hex::encode(Sha256::digest(SECRET)),
            expires_at: expires.into(),
        })
        .unwrap();
    store
        .mutate_broker_grant(&BrokerGrantMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            broker_id: broker_id.to_string(),
            expected_revision: None,
            credential_id: credential_id.to_string(),
            incarnation_id: incarnation_id.to_string(),
            authorities: vec![BrokerAuthorityV1 {
                authority_id: authority.authority_id().to_string(),
                runtime_kind: BrokerRuntimeKindV1::Kubernetes,
            }],
            lease_seconds: 120,
            not_after: expires.into(),
        })
        .unwrap();
    let image = format!("worker@sha256:{}", "b".repeat(64));
    let session_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let profile = session_profile(
        &authority,
        KubernetesSessionIdsV2 {
            installation_id: Uuid::new_v4(),
            control_namespace_uuid,
            broker_id,
            incarnation_id,
            session_id,
            attempt_id,
        },
        &image,
    );
    let intent = KubernetesSessionReservationIntentV2::new(
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &authority,
        &profile,
    )
    .unwrap();
    let quota = QuotaPolicyV1::default();
    let policy = KubernetesSessionReservationPolicyV2 {
        version: 2,
        decision_ttl_seconds: 60,
        approvals: vec![KubernetesSessionReservationApprovalV2 {
            authority_id: authority.authority_id().to_string(),
            authority_fingerprint: authority.fingerprint(),
            image,
            client: ClientKind::Codex,
            auth_mode: AuthMode::Api,
            transport: ClientTransport::Batch,
            profile_id: "default".into(),
            profile_revision: 1,
        }],
    };
    let mut state = GatewayState::for_tenants(
        vec![TenantGateway {
            tenant_id: TENANT.into(),
            store: store.clone(),
            runner_token: "r".repeat(48),
            viewer_token: "v".repeat(48),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![SECRET.into()]),
    )
    .unwrap()
    .with_kubernetes_session_reservation_policies(vec![(TENANT.into(), policy)])
    .unwrap();
    if let Some(storage_class) = storage_class {
        store
            .enable_kubernetes_session_effects_v1(&root.join("before-effects.sqlite"))
            .unwrap();
        state = state
            .with_kubernetes_session_effect_policies(vec![(
                TENANT.into(),
                KubernetesSessionEffectPolicyV2 {
                    version: 1,
                    claim_window_seconds: 60,
                    storage: KubernetesSessionStoragePolicyV2 {
                        version: 1,
                        allowed_storage_classes: vec![storage_class.into()],
                        max_capacity_mib: 32,
                    },
                    authorities: vec![authority],
                },
            )])
            .unwrap();
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let gateway = format!("http://{}", listener.local_addr().unwrap());
    let mut server = JoinSet::new();
    let router = gateway_router(state);
    server.spawn(async move { axum::serve(listener, router).await.unwrap() });

    let token = root.join("broker-token");
    private_write(&token, SECRET.as_bytes());
    private_write(
        &root.join("intent.json"),
        &serde_json::to_vec(&intent).unwrap(),
    );
    private_write(&root.join("control.json"), &serde_json::to_vec(&json!({
        "version":2,"gateway":gateway,"tenant_id":TENANT,"control_namespace_uuid":control_namespace_uuid,
        "broker_id":broker_id,"incarnation_id":incarnation_id,"credential_id":credential_id,
        "broker_token_file":token
    })).unwrap());
    SessionFixture {
        store,
        quota,
        intent,
        session_id,
        attempt_id,
        gateway,
        server,
    }
}

pub(super) async fn exercise() {
    let directory = support::private_tempdir();
    let root = directory.path().canonicalize().unwrap();
    // Hold an unused endpoint of our own so any attempted Kubernetes transport
    // stays inside the test and is detectable. This listener serves no requests.
    let api_canary = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    api_canary.set_nonblocking(true).unwrap();
    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        &format!("https://{}", api_canary.local_addr().unwrap()),
        CLUSTER_UID,
        TENANT,
        NAMESPACE_UID,
        &"a".repeat(64),
    )
    .unwrap();
    let SessionFixture {
        store,
        quota,
        intent,
        mut server,
        ..
    } = start_session(&root, authority, None).await;
    let id = intent.reservation_id();
    let fence = KubernetesSessionEffectFenceV2::NeverIssued { revision: 0 };
    let initial_head = store.head().unwrap();
    let prepared = invoke(&root, "prepare", id).await;
    assert_eq!(prepared.local_phase, "prepared");
    assert!(prepared.central_state.is_none());
    assert_eq!(store.worker_quota(&quota).unwrap().held_workers, 1);
    let reserved_head = store.head().unwrap();
    assert_eq!(reserved_head, initial_head + 1);

    let status = invoke(&root, "status", id).await;
    assert_eq!(status.local_phase, "prepared");
    assert_eq!(
        status.central_state.unwrap(),
        KubernetesSessionReservationStateDataV2 {
            state: KubernetesSessionReservationStateV2::Reserved,
            revision: 1,
            quota_held: true,
            effect_fence: fence.clone(),
            last_close: None,
        }
    );
    assert_eq!(store.head().unwrap(), reserved_head);

    let abandoned = invoke(&root, "abandon", id).await;
    assert_eq!(abandoned.local_phase, "abandoned");
    let closed = abandoned.central_state.as_ref().unwrap();
    assert_eq!(
        closed.state,
        KubernetesSessionReservationStateV2::ClosedBeforeEffect
    );
    assert_eq!(closed.revision, 2);
    assert!(!closed.quota_held);
    assert_eq!(closed.effect_fence, fence);
    let close = closed.last_close.as_ref().unwrap();
    assert_eq!(
        close.reason,
        KubernetesSessionReservationCloseReasonV2::PreparationAbandoned
    );
    assert_eq!(close.reservation_id, id);
    assert_eq!(
        close.reservation_input_hash,
        intent.input_hash(TENANT).unwrap()
    );
    assert_eq!(close.expected_revision, 1);
    assert!(!Uuid::parse_str(&close.operation_id).unwrap().is_nil());
    let closed_head = store.head().unwrap();
    assert_eq!(closed_head, reserved_head + 1);
    assert_eq!(invoke(&root, "abandon", id).await, abandoned);
    assert_eq!(invoke(&root, "status", id).await, abandoned);
    assert_eq!(store.head().unwrap(), closed_head);
    assert_eq!(store.worker_quota(&quota).unwrap().held_workers, 0);
    assert!(store.worker_usage().unwrap().is_empty());
    assert!(store.integrity().unwrap().valid);
    assert_eq!(
        api_canary.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    server.shutdown().await;
}

pub(super) async fn exercise_workspace_observation() {
    const UID: &str = "55555555-5555-4555-8555-555555555555";
    const STORAGE_CLASS: &str = "ai-guard-rwop";
    let directory = support::private_tempdir();
    let root = directory.path().canonicalize().unwrap();
    let pki = Pki::new().await;
    let kube = Server::new(&pki, false).await;
    let authority_file = kube.authority(&pki);
    let authority: KubernetesAuthorityV1 =
        serde_json::from_slice(&std::fs::read(&authority_file).unwrap()).unwrap();
    let SessionFixture {
        store,
        quota,
        intent,
        session_id,
        attempt_id,
        gateway,
        mut server,
    } = start_session(&root, authority.clone(), Some(STORAGE_CLASS)).await;
    let id = intent.reservation_id();
    let prepared = invoke(&root, "prepare", id).await;
    assert_eq!(prepared.local_phase, "prepared");
    let status = invoke(&root, "status", id).await;
    assert!(status.central_state.unwrap().quota_held);
    let name = format!("ai-guard-ws-{}", attempt_id.simple());
    let get_claim =
        format!("GET /api/v1/namespaces/{TENANT}/persistentvolumeclaims/{name} HTTP/1.1");
    kube.state.lock().unwrap().workspace = Some(WorkspaceReply {
        request_line: get_claim.clone(),
        claim: json!({
            "apiVersion":"v1","kind":"PersistentVolumeClaim",
            "metadata":{"name":name,"namespace":TENANT,"uid":UID,"resourceVersion":"77"},
            "spec":{"accessModes":["ReadWriteOncePod"],"storageClassName":STORAGE_CLASS,
                "volumeMode":"Filesystem","volumeName":"pvc-fixture","resources":{"requests":{"storage":"32Mi"}}},
            "status":{"phase":"Bound","accessModes":["ReadWriteOncePod"],"capacity":{"storage":"32Mi"}}
        }),
        pause: None,
    });
    let observe = |selected_authority: &Path| {
        let mut command = session_command(&root, "observe-workspace");
        command
            .arg("--authority-file")
            .arg(selected_authority)
            .arg("--ca-file")
            .arg(&pki.ca)
            .arg("--token-file")
            .arg(&pki.token);
        run(command, &root)
    };
    let checkpoint = || {
        let integrity = store.integrity().unwrap();
        assert!(integrity.valid);
        (
            store.head().unwrap(),
            integrity.head_hash,
            store.worker_quota(&quota).unwrap().held_workers,
        )
    };
    let reserved = checkpoint();
    assert_eq!(reserved.2, 1);
    refused(
        &observe(&authority_file).await,
        "no confirmed workspace claim",
        &[SECRET, TOKEN],
    );
    assert!(kube.state.lock().unwrap().requests.is_empty());
    assert_eq!(checkpoint(), reserved);

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let broker_token = root.join("broker-token");
    let unknown_bearer = "public-unrecognized-session-test-bearer-000000";
    let technical_runner = "r".repeat(48);
    for (bearer, status, diagnostic) in [
        (
            unknown_bearer,
            reqwest::StatusCode::UNAUTHORIZED,
            "session control authentication",
        ),
        (
            technical_runner.as_str(),
            reqwest::StatusCode::FORBIDDEN,
            "current broker scope or configured tenant policy refuses",
        ),
    ] {
        assert_eq!(
            http.get(format!("{gateway}/api/v1/brokers/identity"))
                .bearer_auth(bearer)
                .send()
                .await
                .unwrap()
                .status(),
            status,
        );
        private_write(&broker_token, bearer.as_bytes());
        refused(
            &observe(&authority_file).await,
            diagnostic,
            &[SECRET, TOKEN, bearer],
        );
        assert!(kube.state.lock().unwrap().requests.is_empty());
        assert_eq!(checkpoint(), reserved);
    }
    private_write(&broker_token, SECRET.as_bytes());

    // Stage the exact first workspace CREATE through the real control routes.
    // The API server stands in for Kubernetes and declares the matching PVC below.
    let request = json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{
        "labels":{"ai-guard/attempt":attempt_id,"ai-guard/purpose":"workspace-v2",
            "ai-guard/session":session_id,"app.kubernetes.io/managed-by":"ai-guard"},
        "name":name,"namespace":TENANT},"spec":{"accessModes":["ReadWriteOncePod"],
        "resources":{"requests":{"storage":"32Mi"}},"storageClassName":STORAGE_CLASS,
        "volumeMode":"Filesystem"}});
    let mut digest = Sha256::new();
    digest.update(b"ai-guard:kubernetes-session-claim-request:v2\0");
    digest.update(authority.fingerprint());
    digest.update(serde_json::to_vec(&request).unwrap());
    let claim = KubernetesSessionEffectRequestV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: id.into(),
        reservation_input_hash: intent.input_hash(TENANT).unwrap(),
        step: 1,
        subject: KubernetesSessionEffectSubjectV2::WorkspaceClaim,
        action: KubernetesSessionEffectActionV2::Create,
        request_sha256: hex::encode(digest.finalize()),
        object_uid: None,
        object_resource_version: None,
        storage: Some(KubernetesSessionStorageRequestV2 {
            version: 1,
            storage_class_name: STORAGE_CLASS.into(),
            capacity_mib: 32,
        }),
        deadline: None,
    };
    let endpoint = format!("{gateway}/api/v1/brokers/kubernetes/session-reservations/{id}");
    let response = http
        .post(format!("{endpoint}/effects"))
        .bearer_auth(SECRET)
        .json(&claim)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let ack: KubernetesSessionEffectClaimAckV2 = response.json().await.unwrap();
    assert_eq!(
        ack.disposition,
        KubernetesSessionEffectDispositionV2::EmitOnce
    );
    let in_flight = checkpoint();
    assert_eq!(in_flight.2, 1);
    refused(
        &observe(&authority_file).await,
        "no confirmed workspace claim",
        &[SECRET, TOKEN],
    );
    assert!(kube.state.lock().unwrap().requests.is_empty());
    assert_eq!(checkpoint(), in_flight);

    let result = KubernetesSessionEffectResultV2 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        reservation_id: id.into(),
        step: 1,
        claim_operation_id: claim.operation_id,
        request_sha256: claim.request_sha256,
        outcome: KubernetesSessionEffectOutcomeV2::Applied {
            object_uid: UID.into(),
            resource_version: Some("76".into()),
        },
        observed_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let response = http
        .post(format!("{endpoint}/effect-results"))
        .bearer_auth(SECRET)
        .json(&result)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let state: KubernetesSessionEffectStateV2 = response.json().await.unwrap();
    assert_eq!(state.workspace_claim_uid.as_deref(), Some(UID));
    let applied = checkpoint();
    assert_eq!(applied.2, 1);

    let mut other = serde_json::to_value(&authority).unwrap();
    other["authority_id"] = json!(Uuid::new_v4());
    let other_file = root.join("other-authority.json");
    private_write(&other_file, &serde_json::to_vec(&other).unwrap());
    refused(
        &observe(&other_file).await,
        "exact authority",
        &[SECRET, TOKEN],
    );
    assert!(kube.state.lock().unwrap().requests.is_empty());
    assert_eq!(checkpoint(), applied);

    let output = observe(&authority_file).await;
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["version"], 1);
    assert_eq!(report["reservation_id"], id);
    assert_eq!(report["execution_available"], false);
    assert_eq!(
        report["claim"]["authority_fingerprint"],
        authority.fingerprint()
    );
    assert_eq!(report["claim"]["name"], name);
    assert_eq!(report["claim"]["uid"], UID);
    assert_eq!(report["claim"]["resource_version"], "77");
    assert_eq!(report["claim"]["access_mode"], "ReadWriteOncePod");
    chrono::DateTime::parse_from_rfc3339(report["claim"]["observed_at"].as_str().unwrap()).unwrap();
    assert_eq!(checkpoint(), applied);

    kube.state.lock().unwrap().workspace.as_mut().unwrap().claim["metadata"]["uid"] =
        json!("66666666-6666-4666-8666-666666666666");
    refused(
        &observe(&authority_file).await,
        "no longer has the confirmed UID",
        &[SECRET, TOKEN],
    );
    assert_eq!(checkpoint(), applied);

    let (pvc_read, reached) = oneshot::channel();
    let (resume, wait_for_settlement) = oneshot::channel();
    {
        let mut state = kube.state.lock().unwrap();
        let workspace = state.workspace.as_mut().unwrap();
        workspace.claim["metadata"]["uid"] = json!(UID);
        workspace.pause = Some((pvc_read, wait_for_settlement));
    }
    let (output, settled) = tokio::join!(observe(&authority_file), async {
        tokio::time::timeout(Duration::from_secs(15), reached)
            .await
            .unwrap()
            .unwrap();
        // Model a concurrent broker settling the attempt. The hold guarantees
        // that the CLI already accepted the first central state.
        let response = http
            .post(format!("{endpoint}/settlements"))
            .bearer_auth(SECRET)
            .json(&KubernetesSessionSettlementV2 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                reservation_id: id.into(),
                reservation_input_hash: intent.input_hash(TENANT).unwrap(),
                expected_last_step: 1,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let state: KubernetesSessionEffectStateV2 = response.json().await.unwrap();
        assert!(state.settled);
        let settled = checkpoint();
        resume.send(()).unwrap();
        settled
    });
    assert_eq!(settled.0, applied.0 + 1);
    assert_eq!(settled.2, 0);
    refused(
        &output,
        "workspace observation became stale",
        &[SECRET, TOKEN],
    );
    assert_eq!(checkpoint(), settled);
    let reads = [
        "GET /api/v1/namespaces/kube-system HTTP/1.1",
        "GET /api/v1/namespaces/tenant-a HTTP/1.1",
        get_claim.as_str(),
        "GET /api/v1/namespaces/kube-system HTTP/1.1",
        "GET /api/v1/namespaces/tenant-a HTTP/1.1",
    ];
    {
        let state = kube.state.lock().unwrap();
        assert!(state.authentication_valid);
        assert_eq!(state.requests, reads.repeat(3));
    }
    server.shutdown().await;
}
