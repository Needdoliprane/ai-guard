//! G11 T3, ledger tranche: one attempt through the owned Kubernetes session
//! port over real HTTP. A fresh native Store15 installation is created by the
//! product's bootstrap, opened by the owned startup, activated (F) and served
//! by the real gateway router; the broker uses the owned client mode. The
//! effect requests carry the digests of the runtime builders. Kubernetes is
//! not contacted here: Pod creation, gate release, attach and start frame
//! against a peer are the driver tranche of this test.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, WorkloadAuditPolicyV1,
        kubernetes_session::owned_tests::{self as fixture, TOKEN},
    },
    broker::held_create_client::{
        HeldCreateClientScope,
        sessions::{SessionControlClientV2, SessionControlErrorV2},
    },
    control::kubernetes_session::effects::{
        KubernetesSessionDeadlineArmV2, KubernetesSessionEffectActionV2 as Action,
        KubernetesSessionEffectDispositionV2, KubernetesSessionEffectOutcomeV2,
        KubernetesSessionEffectPolicyV2, KubernetesSessionEffectRequestV2,
        KubernetesSessionEffectResultV2, KubernetesSessionEffectSubjectV2 as Subject,
        KubernetesSessionPodEndV2, KubernetesSessionSettlementV2, KubernetesSessionStoragePolicyV2,
        KubernetesSessionTerminalV2,
    },
    control_fs::PrivateFile,
    human_authority::{
        HumanAuthorityClosureV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    runtime::kubernetes::{
        session_claim::{KubernetesSessionClaimRequestV2, KubernetesSessionStorageRequestV2},
        session_pod::{SessionPodPurposeV2, effectful_request_bytes, session_pod_name},
        session_requests::{release_finalizer_request, release_gate_request},
    },
};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf};
use uuid::Uuid;

const TENANT: &str = "tenant-a";
const CLAIM_UID: &str = "55555555-5555-4555-8555-555555555555";
const POD_UID: &str = "33333333-3333-4333-8333-333333333333";
const STAMP: &str = "2026-11-21T19:00:00.000Z";
const MAX_EVENTS: u64 = 10_000;

fn storage() -> KubernetesSessionStorageRequestV2 {
    KubernetesSessionStorageRequestV2 {
        version: 1,
        storage_class_name: "ai-guard-rwop".into(),
        capacity_mib: 1024,
    }
}

struct Served {
    _temporary: tempfile::TempDir,
    /// Loopback origin of the real gateway router, with a trailing slash.
    gateway: String,
    database: PathBuf,
    broker: fixture::Broker,
    installation: Uuid,
    namespace: Uuid,
    client: SessionControlClientV2,
    intruder: SessionControlClientV2,
    intent: KubernetesSessionReservationIntentV2,
    _server: tokio::task::JoinHandle<()>,
}

/// Fresh native installation, owned startup, F, B1 enrollment, gateway with
/// the tenant policies, served on loopback, and two owned clients: the
/// enrolled broker and an unbound bearer.
async fn serve() -> anyhow::Result<Served> {
    serve_for(None).await
}

/// `serve` with the Kubernetes authority of a local peer, when given.
async fn serve_for(
    authority: Option<crate::runtime::kubernetes::KubernetesAuthorityV1>,
) -> anyhow::Result<Served> {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let output = temporary.path().canonicalize()?.join("native");
    let installed = crate::operations::initialize_fresh_owned_sqlite(
        &output,
        TENANT,
        MAX_EVENTS,
        None,
        |_, _| Ok("ab".repeat(32)),
    )?;
    let runner = std::fs::read_to_string(output.join("runner.token"))?;
    let viewer = std::fs::read_to_string(output.join("viewer.token"))?;
    let manifest = PrivateFile::open(&installed.manifest, 1_048_576)?;
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
    let files = closure
        .configuration
        .files
        .iter()
        .map(|file| {
            Ok((
                file.kind,
                PrivateFile::open(&file.storage_binding.path(), 1_048_576)?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let descriptor = closure.sources[0].clone();
    let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
    let options = HumanOwnedSourceOptions::TenantStore {
        redactor: Redactor::new(vec![runner.clone(), viewer.clone()]),
        max_events: MAX_EVENTS,
        workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
        capacity,
        retention: Default::default(),
    };
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            files,
        )?,
        sources: BTreeMap::from([(descriptor.source_id, options)]),
    })?;
    anyhow::ensure!(
        bundle.activate_native_execution()?.is_empty(),
        "the fresh tenant must activate"
    );
    let broker = match authority {
        Some(authority) => fixture::enroll_with(&bundle, descriptor.source_id, authority)?,
        None => fixture::enroll(&bundle, descriptor.source_id)?,
    };
    let (intent, policy) = fixture::intent(
        descriptor.installation_id,
        descriptor.durable_namespace_id,
        &broker,
    )?;
    let effects = KubernetesSessionEffectPolicyV2 {
        version: 1,
        claim_window_seconds: 30,
        storage: KubernetesSessionStoragePolicyV2 {
            version: 1,
            allowed_storage_classes: vec!["ai-guard-rwop".into()],
            max_capacity_mib: 4096,
        },
        authorities: vec![intent.authority().clone()],
    };
    let state = GatewayState::for_owned_human_sources(
        bundle,
        PrivateFile::open(&installed.envelope, 1_048_576)?,
        vec![(TENANT.into(), runner, viewer)],
        crate::policy::Policy::default(),
        None,
        Redactor::new(vec![]),
    )?
    .with_kubernetes_session_reservation_policies(vec![(TENANT.into(), policy)])?
    .with_kubernetes_session_effect_policies(vec![(TENANT.into(), effects)])?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let gateway = format!("http://{}/", listener.local_addr()?);
    let router = crate::api::gateway_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = |name: &str, bearer: &str| -> anyhow::Result<SessionControlClientV2> {
        let path = temporary.path().join(name);
        std::fs::write(&path, bearer)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(SessionControlClientV2::new_owned(
            HeldCreateClientScope {
                gateway: gateway.clone(),
                tenant_id: TENANT.into(),
                control_namespace_uuid: descriptor.durable_namespace_id.to_string(),
                broker_id: broker.broker_id.to_string(),
                credential_id: broker.credential_id.clone(),
                incarnation_id: broker.incarnation_id.to_string(),
            },
            PrivateFile::open(&path, 4097)?,
            None,
            vec![],
        )?)
    };
    let enrolled = client("broker-token", TOKEN)?;
    let intruder = client(
        "unbound-token",
        "synthetic-owned-kubernetes-unbound-bearer-0000000000",
    )?;
    Ok(Served {
        gateway,
        database: descriptor.storage_binding.path(),
        installation: descriptor.installation_id,
        namespace: descriptor.durable_namespace_id,
        client: enrolled,
        intruder,
        intent,
        broker,
        _server: server,
        _temporary: temporary,
    })
}

impl Drop for Served {
    fn drop(&mut self) {
        self._server.abort();
    }
}

/// Read-only head and the reservations whose quota the Store still counts.
fn durable(database: &PathBuf) -> anyhow::Result<((i64, String), i64)> {
    let db = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let head = db.query_row(
        "SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let held = db.query_row(
        "SELECT COUNT(*) FROM kubernetes_session_reservations WHERE quota_held=1
         AND reservation_id NOT IN (SELECT reservation_id FROM kubernetes_session_effect_states WHERE settled=1)",
        [],
        |row| row.get(0),
    )?;
    Ok((head, held))
}

struct Chain<'a> {
    served: &'a Served,
    step: u32,
}
impl Chain<'_> {
    fn request(
        &self,
        subject: Subject,
        action: Action,
        digest: String,
    ) -> anyhow::Result<KubernetesSessionEffectRequestV2> {
        let intent = &self.served.intent;
        Ok(KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT)?,
            step: self.step + 1,
            subject,
            action,
            request_sha256: digest,
            object_uid: None,
            object_resource_version: None,
            storage: None,
            deadline: None,
        })
    }
    async fn applied(
        &mut self,
        request: KubernetesSessionEffectRequestV2,
        uid: &str,
    ) -> anyhow::Result<KubernetesSessionEffectRequestV2> {
        let ack = self.served.client.claim_effect(&request).await?;
        anyhow::ensure!(
            ack.disposition == KubernetesSessionEffectDispositionV2::EmitOnce,
            "a fresh claim must emit once"
        );
        self.step = ack.request.step;
        self.served
            .client
            .record_effect_result(&KubernetesSessionEffectResultV2 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                reservation_id: request.reservation_id.clone(),
                step: ack.request.step,
                claim_operation_id: ack.request.operation_id.clone(),
                request_sha256: ack.request.request_sha256.clone(),
                outcome: KubernetesSessionEffectOutcomeV2::Applied {
                    object_uid: uid.into(),
                    resource_version: Some("45".into()),
                },
                observed_at: STAMP.into(),
            })
            .await?;
        Ok(request)
    }
}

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

mod driver {
    //! Driver tranche: the broker driver over the owned client, with one
    //! owned raw TLS loopback peer standing in for the API server. The peer's
    //! Pod bodies are declared fixtures (the request echoed with the identity
    //! facts of a 201), never a qualified API server, scheduler or kubelet.
    //! The attach and its start frame are not exercised here.
    use super::*;
    use crate::{
        control_fs::Directory,
        runtime::kubernetes::{
            KubernetesCredentials, KubernetesRuntime,
            session::{SessionJournal, SessionJournalProtection},
            session_driver::{SessionDriverErrorV2, SessionDriverV2, SessionDriverWaitsV2},
            session_instance::tests::bound_claim,
            session_pod::{
                KubernetesSessionPodRequestV2, SESSION_TERMINAL_FINALIZER, tests::admitted,
            },
            session_test_peer::{PeerReply, PeerRequest, SessionTestPeer},
        },
    };
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const PEER_TOKEN: &str = "public-owned-session-driver-peer-token-0000000000000";

    fn namespace(name: &str, uid: &str) -> PeerReply {
        PeerReply::json(
            200,
            &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":name,"uid":uid},
                "status":{"phase":"Active"}}),
        )
    }
    fn not_found() -> PeerReply {
        PeerReply::json(404, &json!({"kind":"Status","code":404}))
    }
    fn without_gate(pod: &Value, resource_version: &str) -> Value {
        let mut pod = pod.clone();
        if let Some(spec) = pod["spec"].as_object_mut() {
            spec.remove("schedulingGates");
        }
        pod["metadata"]["resourceVersion"] = json!(resource_version);
        pod
    }
    fn terminated(pod: &Value) -> Value {
        let mut pod = without_gate(pod, "46");
        pod["spec"]["nodeName"] = json!("node-a");
        pod["status"] = json!({"phase":"Succeeded","containerStatuses":[{"name":"worker",
            "restartCount":0,"containerID":"containerd://0123456789abcdef",
            "imageID":"sha256:fedcba9876543210",
            "state":{"terminated":{"exitCode":0,"reason":"Completed",
                "startedAt":"2026-11-12T08:01:00Z","finishedAt":"2026-11-12T08:02:00Z"}}}]});
        pod
    }

    #[tokio::test]
    async fn owned_driver_creates_and_releases_one_pod_then_settles_its_observed_end_once()
    -> anyhow::Result<()> {
        let peer = SessionTestPeer::start().await;
        let ca = PrivateFile::open(peer.ca(), 64 * 1024).unwrap();
        let trust = ca.digest().to_owned();
        let authority = fixture::authority(peer.endpoint(), &trust).unwrap();
        let served = serve_for(Some(authority)).await?;
        let client = &served.client;
        let intent = &served.intent;
        client.reserve(intent).await?;
        let confirmed = client.confirm(intent).await?;

        // Local preparation of the confirmed reservation, then the workspace
        // claim step recorded through the owned ledger (its PVC is a fixture).
        let private = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let journal = SessionJournal::prepare_or_resume(
            Directory::open_existing(private.path())
                .unwrap()
                .persistent_child("journal", true)
                .unwrap()
                .unwrap(),
            SessionJournalProtection::new(Vec::new(), Vec::new()).unwrap(),
            intent,
            &confirmed,
        )
        .unwrap();
        let binding = journal.bootstrap_binding().unwrap();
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
        let request = KubernetesSessionPodRequestV2::render_effectful(
            intent,
            &binding,
            &bound_claim(intent, CLAIM_UID),
            SessionPodPurposeV2::Session,
        )
        .unwrap();

        // The peer: namespace anchors, one CREATE, the Pod at its name as the
        // test advances it, and the two PATCH effects.
        let held = admitted(&request);
        let pod: Arc<Mutex<Option<Value>>> = Arc::default();
        let pod_path = format!(
            "/api/v1/namespaces/tenant-a/pods/{}",
            request.target().pod_name()
        );
        {
            let pod = pod.clone();
            let held = held.clone();
            let pod_path = pod_path.clone();
            peer.respond(move |request: &PeerRequest| {
                let current = pod.lock().unwrap().clone();
                match (request.method(), request.target()) {
                    ("GET", "/api/v1/namespaces/kube-system") => {
                        namespace("kube-system", fixture::CLUSTER_NAMESPACE_UID)
                    }
                    ("GET", "/api/v1/namespaces/tenant-a") => {
                        namespace("tenant-a", fixture::NAMESPACE_UID)
                    }
                    ("GET", target) if target == pod_path => {
                        current.map_or_else(not_found, |pod| PeerReply::json(200, &pod))
                    }
                    ("POST", "/api/v1/namespaces/tenant-a/pods?fieldValidation=Strict") => {
                        PeerReply::json(201, &held)
                    }
                    ("PATCH", target) if target.starts_with(&pod_path) => {
                        let body = String::from_utf8_lossy(request.body()).into_owned();
                        let next = if body.contains("schedulingGates") {
                            without_gate(&held, "43")
                        } else {
                            // The finalizer PATCH answers the Pod without the
                            // session finalizer, as an API server applies it.
                            let mut released = terminated(&held);
                            released["metadata"]["resourceVersion"] = json!("50");
                            if let Some(finalizers) =
                                released["metadata"]["finalizers"].as_array_mut()
                            {
                                finalizers.retain(|value| {
                                    value.as_str() != Some(SESSION_TERMINAL_FINALIZER)
                                });
                            }
                            released
                        };
                        PeerReply::json(200, &next)
                    }
                    _ => not_found(),
                }
            });
        }
        let token = private.path().join("peer-token");
        std::fs::write(&token, PEER_TOKEN).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let runtime = KubernetesRuntime::connect(
            intent.authority().clone(),
            KubernetesCredentials::bearer(ca, PrivateFile::open(&token, 8192).unwrap()),
        )
        .unwrap();
        let mut driver = SessionDriverV2::open(
            &runtime,
            client,
            intent.clone(),
            TENANT,
            SessionDriverWaitsV2 {
                bind: std::time::Duration::from_secs(30),
                poll: std::time::Duration::from_millis(20),
            },
        )
        .await
        .unwrap();
        let effects = || {
            peer.requests()
                .into_iter()
                .filter(|request| request.method() != "GET")
                .map(|request| request.method().to_owned())
                .collect::<Vec<_>>()
        };

        // One CREATE held behind the gate, then one release with an armed
        // deadline: each claimed once on the owned ledger before it is sent.
        let instance = driver
            .create_pod(Subject::SessionPod, &request)
            .await
            .unwrap();
        assert_eq!(effects(), ["POST"]);
        *pod.lock().unwrap() = Some(held.clone());
        driver
            .release_pod(
                Subject::SessionPod,
                &instance,
                &KubernetesSessionDeadlineArmV2 {
                    version: 1,
                    arm_id: Uuid::new_v4().to_string(),
                    deadline_at: "2026-11-21T19:10:00.000Z".into(),
                    enforcer_receipt_sha256: "c".repeat(64),
                },
            )
            .await
            .unwrap();
        assert_eq!(effects(), ["POST", "PATCH"]);

        // The Pod is not terminal yet: no settlement, the quota stays held.
        *pod.lock().unwrap() = Some(without_gate(&held, "43"));
        assert_eq!(
            driver.settle().await.unwrap_err(),
            SessionDriverErrorV2::Control(SessionControlErrorV2::Conflict)
        );
        assert_eq!(durable(&served.database).unwrap().1, 1);

        // The terminal of the same UID, the finalizer, then one settlement.
        *pod.lock().unwrap() = Some(terminated(&held));
        let (observed, state) = driver
            .record_terminal(Subject::SessionPod, &instance, Some(0))
            .await
            .unwrap();
        assert!(state.session_terminal);
        assert_eq!(durable(&served.database).unwrap().1, 1);
        driver
            .release_finalizer(Subject::SessionPod, &instance, &observed)
            .await
            .map_err(|error| anyhow::anyhow!("finalizer release: {error:?}"))?;
        assert_eq!(effects(), ["POST", "PATCH", "PATCH"]);
        let settle = KubernetesSessionSettlementV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT).unwrap(),
            expected_last_step: client
                .effect_state(intent.reservation_id())
                .await
                .unwrap()
                .last_step,
        };
        let settled = client.settle(&settle).await.unwrap();
        assert!(settled.settled);
        let after = durable(&served.database).unwrap();
        assert_eq!(after.1, 0, "the settlement released the quota");
        assert_eq!(client.settle(&settle).await.unwrap(), settled);
        assert_eq!(durable(&served.database).unwrap(), after);
        // No second start after the settlement: the driver claims nothing.
        assert_eq!(
            driver
                .create_pod(Subject::SessionPod, &request)
                .await
                .unwrap_err(),
            SessionDriverErrorV2::Control(SessionControlErrorV2::Conflict)
        );
        assert_eq!(effects(), ["POST", "PATCH", "PATCH"]);
        Ok(())
    }
}
