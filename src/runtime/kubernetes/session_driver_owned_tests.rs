//! Driver tranche of G11 T3: the broker driver over the owned client of the
//! shared owned gateway fixture, with one owned raw TLS loopback peer standing
//! in for the API server. The peer's Pod bodies are declared fixtures (the
//! request echoed with the identity facts of a 201), never a qualified API
//! server, scheduler or kubelet. The attach stream is bridged to the real
//! protocol v3 supervisor with `/bin/cat` as provider and egress helper: no
//! container, worker image, real provider or G05 helper is exercised.
use super::*;
use crate::{
    audit::kubernetes_session::owned_tests as fixture,
    broker::held_create_client::sessions::SessionControlErrorV2,
    control::kubernetes_session::effects::{
        KubernetesSessionDeadlineArmV2, KubernetesSessionEffectActionV2 as Action,
        KubernetesSessionEffectDispositionV2, KubernetesSessionEffectRequestV2,
        KubernetesSessionEffectSubjectV2 as Subject, KubernetesSessionSettlementV2,
    },
    control_fs::{Directory, PrivateFile},
    runtime::kubernetes::{
        KubernetesCredentials, KubernetesRuntime,
        session::{SessionBootstrapBindingV2, SessionJournal, SessionJournalProtection},
        session_attach::AttachAttemptV2,
        session_attach_support::{
            self as attach, namespace_reply, not_found, terminated, without_gate,
        },
        session_claim::KubernetesSessionClaimRequestV2,
        session_instance::tests::bound_claim,
        session_pod::{
            KubernetesSessionPodRequestV2, SESSION_TERMINAL_FINALIZER, SessionPodPurposeV2,
            tests::admitted,
        },
        session_test_peer::{PeerReply, PeerRequest, PeerStream, SessionTestPeer},
    },
    test_support::owned_gateway::{CLAIM_UID, Chain, Served, TENANT, durable, serve_for, storage},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;

const PEER_TOKEN: &str = "public-owned-session-driver-peer-token-0000000000000";
const POLICY_UID: &str = "abababab-abab-4bab-8bab-abababababab";

fn default_network_policies() -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicyList",
        "items": [{
            "metadata": {
                "name": "ai-guard-default-deny",
                "namespace": "tenant-a",
                "uid": POLICY_UID,
                "resourceVersion": "12"
            },
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"]
            }
        }]
    })
}

fn failed(error: impl std::fmt::Debug) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

type AttachAnswer = Box<dyn FnOnce(&PeerRequest) -> PeerReply + Send>;

/// What the peer serves, as the test advances it: the Pod at its name and
/// the queued answers of the attach target, with every attach request seen.
struct World {
    pod: Option<Value>,
    policies: Value,
    attaches: VecDeque<AttachAnswer>,
    attach_requests: usize,
}
impl Default for World {
    fn default() -> Self {
        Self {
            pod: None,
            policies: default_network_policies(),
            attaches: VecDeque::new(),
            attach_requests: 0,
        }
    }
}

/// One confirmed reservation of the owned gateway, its local journal and
/// bootstrap binding, the workspace claim step recorded through the owned
/// ledger (its PVC is a fixture), the rendered session Pod request and the
/// real runtime over the real HTTPS client of the peer.
struct Prepared {
    peer: SessionTestPeer,
    served: Served,
    _private: tempfile::TempDir,
    _journal: SessionJournal,
    binding: SessionBootstrapBindingV2,
    request: KubernetesSessionPodRequestV2,
    held: Value,
    world: Arc<Mutex<World>>,
    runtime: KubernetesRuntime,
}
impl Prepared {
    /// Methods of the non-GET requests the peer received, in order.
    fn effects(&self) -> Vec<String> {
        self.peer
            .requests()
            .into_iter()
            .filter(|request| request.method() != "GET")
            .map(|request| request.method().to_owned())
            .collect()
    }
    fn set_pod(&self, pod: Value) {
        self.world.lock().unwrap().pod = Some(pod);
    }
    fn attach_requests(&self) -> usize {
        self.world.lock().unwrap().attach_requests
    }
    fn waits() -> SessionDriverWaitsV2 {
        SessionDriverWaitsV2 {
            bind: Duration::from_secs(30),
            poll: Duration::from_millis(20),
        }
    }
    fn settlement(&self, expected_last_step: u32) -> anyhow::Result<KubernetesSessionSettlementV2> {
        let intent = &self.served.intent;
        Ok(KubernetesSessionSettlementV2 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT)?,
            expected_last_step,
        })
    }
}

async fn prepare() -> anyhow::Result<Prepared> {
    let peer = SessionTestPeer::start().await;
    let ca = PrivateFile::open(peer.ca(), 64 * 1024).map_err(failed)?;
    let trust = ca.digest().to_owned();
    let authority = fixture::authority(peer.endpoint(), &trust).map_err(failed)?;
    let served = serve_for(Some(authority)).await?;
    let client = &served.client;
    let intent = &served.intent;
    client.reserve(intent).await?;
    let confirmed = client.confirm(intent).await?;

    let private = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let journal = SessionJournal::prepare_or_resume(
        Directory::open_existing(private.path())
            .map_err(failed)?
            .persistent_child("journal", true)
            .map_err(failed)?
            .ok_or_else(|| anyhow::anyhow!("the journal directory is new"))?,
        SessionJournalProtection::new(Vec::new(), Vec::new()).map_err(failed)?,
        intent,
        &confirmed,
    )
    .map_err(failed)?;
    let binding = journal.bootstrap_binding().map_err(failed)?;
    let mut chain = Chain {
        served: &served,
        step: 0,
    };
    let claim_digest = KubernetesSessionClaimRequestV2::render(intent, &storage())
        .map_err(failed)?
        .target()
        .request_sha256()
        .to_owned();
    let workspace = KubernetesSessionEffectRequestV2 {
        storage: Some(storage()),
        ..chain.request(Subject::WorkspaceClaim, Action::Create, claim_digest)?
    };
    chain.applied(workspace, CLAIM_UID).await?;
    let request = KubernetesSessionPodRequestV2::render_effectful(
        intent,
        &binding,
        &bound_claim(intent, CLAIM_UID),
        SessionPodPurposeV2::Session,
    )
    .map_err(failed)?;

    // The peer: namespace anchors, one CREATE, the Pod at its name, the two
    // PATCH effects and the queued answers of the exact attach target.
    let held = admitted(&request);
    let world: Arc<Mutex<World>> = Arc::default();
    let pod_name = request.target().pod_name().to_owned();
    let pod_path = format!("/api/v1/namespaces/tenant-a/pods/{pod_name}");
    let attach_target = attach::attach_target(&pod_name);
    {
        let world = world.clone();
        let held = held.clone();
        peer.respond(move |request: &PeerRequest| {
            let mut world = world.lock().unwrap();
            match (request.method(), request.target()) {
                ("GET", "/api/v1/namespaces/kube-system") => {
                    namespace_reply("kube-system", fixture::CLUSTER_NAMESPACE_UID)
                }
                ("GET", "/api/v1/namespaces/tenant-a") => {
                    namespace_reply("tenant-a", fixture::NAMESPACE_UID)
                }
                ("GET", "/apis/networking.k8s.io/v1/namespaces/tenant-a/networkpolicies") => {
                    PeerReply::json(200, &world.policies)
                }
                ("GET", target) if target == pod_path => world
                    .pod
                    .clone()
                    .map_or_else(not_found, |pod| PeerReply::json(200, &pod)),
                ("GET", target) if target == attach_target => {
                    world.attach_requests += 1;
                    match world.attaches.pop_front() {
                        Some(answer) => answer(request),
                        None => not_found(),
                    }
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
                        if let Some(finalizers) = released["metadata"]["finalizers"].as_array_mut()
                        {
                            finalizers
                                .retain(|value| value.as_str() != Some(SESSION_TERMINAL_FINALIZER));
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
    std::fs::write(&token, PEER_TOKEN)?;
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
    let runtime = KubernetesRuntime::connect(
        intent.authority().clone(),
        KubernetesCredentials::bearer(ca, PrivateFile::open(&token, 8192).map_err(failed)?),
    )
    .map_err(failed)?;
    Ok(Prepared {
        peer,
        served,
        _private: private,
        _journal: journal,
        binding,
        request,
        held,
        world,
        runtime,
    })
}

fn admission_for_prepared(prepared: &Prepared) -> KubernetesSessionAdmissionV2 {
    KubernetesSessionAdmissionV2 {
        version: 1,
        authority_fingerprint: prepared.runtime.binding().fingerprint(),
        namespace_uid: fixture::NAMESPACE_UID.into(),
        network_policy_name: "ai-guard-default-deny".into(),
        network_policy_uid: POLICY_UID.into(),
        network_policy_resource_version: "12".into(),
        storage_class_name: "ai-guard-rwop".into(),
        csi_driver: "hostpath.csi.k8s.io".into(),
    }
}

fn deadline() -> KubernetesSessionDeadlineArmV2 {
    KubernetesSessionDeadlineArmV2 {
        version: 1,
        arm_id: Uuid::new_v4().to_string(),
        deadline_at: "2026-11-21T19:10:00.000Z".into(),
        enforcer_receipt_sha256: "c".repeat(64),
    }
}

#[tokio::test]
async fn owned_driver_creates_and_releases_one_pod_then_settles_its_observed_end_once()
-> anyhow::Result<()> {
    let prepared = prepare().await?;
    let (client, intent) = (&prepared.served.client, &prepared.served.intent);
    let (request, held) = (&prepared.request, &prepared.held);
    let database = &prepared.served.database;
    let mut driver = SessionDriverV2::open(
        &prepared.runtime,
        client,
        intent.clone(),
        TENANT,
        Prepared::waits(),
    )
    .await
    .map_err(failed)?;

    // One CREATE held behind the gate, then one release with an armed
    // deadline: each claimed once on the owned ledger before it is sent.
    let instance = driver
        .create_pod(Subject::SessionPod, request)
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST"]);
    prepared.set_pod(held.clone());
    let admission = admission_for_prepared(&prepared);
    driver
        .release_pod(Subject::SessionPod, &instance, &admission, &deadline())
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST", "PATCH"]);

    // The Pod is not terminal yet: no settlement, the quota stays held.
    prepared.set_pod(without_gate(held, "43"));
    assert_eq!(
        driver.settle().await.unwrap_err(),
        SessionDriverErrorV2::Control(SessionControlErrorV2::Conflict)
    );
    assert_eq!(durable(database)?.1, 1);

    // The terminal of the same UID, the finalizer, then one settlement.
    prepared.set_pod(terminated(held));
    let (observed, state) = driver
        .record_terminal(Subject::SessionPod, &instance, Some(0))
        .await
        .map_err(failed)?;
    assert!(state.session_terminal);
    assert_eq!(durable(database)?.1, 1);
    driver
        .release_finalizer(Subject::SessionPod, &instance, &observed)
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST", "PATCH", "PATCH"]);
    let settle = prepared.settlement(
        client
            .effect_state(intent.reservation_id())
            .await?
            .last_step,
    )?;
    let settled = client.settle(&settle).await?;
    assert!(settled.settled);
    let after = durable(database)?;
    assert_eq!(after.1, 0, "the settlement released the quota");
    assert_eq!(client.settle(&settle).await?, settled);
    assert_eq!(durable(database)?, after);
    // No second start after the settlement: the driver claims nothing.
    assert_eq!(
        driver
            .create_pod(Subject::SessionPod, request)
            .await
            .unwrap_err(),
        SessionDriverErrorV2::Control(SessionControlErrorV2::Conflict)
    );
    assert_eq!(prepared.effects(), ["POST", "PATCH", "PATCH"]);
    Ok(())
}

/// The next event of a broker channel, which must exist.
async fn next_event(
    events: &mut crate::runtime::kubernetes::session_protocol::SessionEventsV3,
) -> anyhow::Result<crate::runtime::kubernetes::session_protocol::WorkerEventV3> {
    attach::watched(events.next())
        .await
        .map_err(failed)?
        .ok_or_else(|| anyhow::anyhow!("the channel ended before the event"))
}

/// One length-prefixed JSON envelope of the bootstrap v2 preamble.
fn envelope(bytes: &[u8]) -> anyhow::Result<(Value, &[u8])> {
    anyhow::ensure!(bytes.len() >= 4, "no envelope header");
    let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    anyhow::ensure!(bytes.len() >= 4 + declared, "truncated envelope");
    Ok((
        serde_json::from_slice(&bytes[4..4 + declared])?,
        &bytes[4 + declared..],
    ))
}

/// One direction of an attach stream, decoded by its framing: the single
/// bootstrap envelope, then every protocol v3 frame to the end (length,
/// channel byte, payload), with the `kind` of each CONTROL frame. Nothing
/// may be left over, so no second preamble envelope can hide in the stream.
fn decode_stream(bytes: &[u8]) -> anyhow::Result<(Value, Vec<u8>, Vec<String>)> {
    let (preamble, mut rest) = envelope(bytes)?;
    let (mut channels, mut controls) = (Vec::new(), Vec::new());
    while !rest.is_empty() {
        anyhow::ensure!(rest.len() >= 5, "truncated v3 frame");
        let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        anyhow::ensure!(
            length >= 1 && rest.len() >= 4 + length,
            "truncated v3 frame"
        );
        let (channel, payload) = (rest[4], &rest[5..4 + length]);
        if channel == 0 {
            let control: Value = serde_json::from_slice(payload)?;
            let kind = control["kind"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("a control frame without kind"))?;
            controls.push(kind.to_owned());
        }
        channels.push(channel);
        rest = &rest[4 + length..];
    }
    Ok((preamble, channels, controls))
}

/// One attempt after its gate release: one Attach claimed once on the owned
/// ledger, one upgrade, exactly one bootstrap Hello and its Ready echo, then
/// one start frame acknowledged by the real supervisor. A second attach of
/// the Pod is a new claim the Store refuses (stdinOnce), and the exact
/// replay of the consumed claim is `ObserveOnly` with its receipt: neither
/// reaches the peer. Then the terminal of the same UID, the finalizer and one
/// settlement that restores the quota, replayed with the same state.
#[tokio::test]
async fn owned_driver_attaches_once_carries_one_start_frame_then_settles_the_same_pod()
-> anyhow::Result<()> {
    use crate::runtime::kubernetes::{
        session_protocol::{
            BrokerControlV3, HandoffV3, SessionModeV3, WorkerControlV3, WorkerEventV3,
            tests::{SECRET_CANARY, payload_json, sha256_hex},
        },
        session_supervisor::{SupervisorEndV3, serve as supervise},
    };
    let prepared = prepare().await?;
    let (client, intent) = (&prepared.served.client, &prepared.served.intent);
    let (request, held) = (&prepared.request, &prepared.held);
    let database = &prepared.served.database;
    let mut driver = SessionDriverV2::open(
        &prepared.runtime,
        client,
        intent.clone(),
        TENANT,
        Prepared::waits(),
    )
    .await
    .map_err(failed)?;
    let instance = driver
        .create_pod(Subject::SessionPod, request)
        .await
        .map_err(failed)?;
    prepared.set_pod(held.clone());
    let admission = admission_for_prepared(&prepared);
    driver
        .release_pod(Subject::SessionPod, &instance, &admission, &deadline())
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST", "PATCH"]);
    // Released, scheduled, one Running `worker` container.
    prepared.set_pod(attach::running(held));

    // The single upgrade is bridged to the real protocol v3 supervisor.
    let (worker_end, bridge_end) = tokio::io::duplex(256 * 1024);
    let (worker_input, worker_output) = tokio::io::split(worker_end);
    let workspace = tempfile::tempdir()?;
    let home = tempfile::tempdir()?;
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))?;
    let config = attach::supervisor_config(workspace.path(), home.path());
    let worker = tokio::spawn(async move {
        supervise(SessionModeV3::Session, worker_input, worker_output, &config).await
    });
    let seen = Arc::new(Mutex::new(attach::Seen::default()));
    let worker_out = Arc::new(Mutex::new(Vec::new()));
    {
        let (seen, worker_out) = (seen.clone(), worker_out.clone());
        prepared.world.lock().unwrap().attaches.push_back(Box::new(
            move |request: &PeerRequest| {
                let headers = attach::exact_headers(request);
                let borrowed: Vec<(&str, &str)> = headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                PeerReply::switching(&borrowed, move |stream: PeerStream| {
                    attach::bridge_stream(stream, bridge_end, seen, worker_out)
                })
            },
        ));
    }
    let pool = attach::bootstrap_pool();
    let attempt = AttachAttemptV2::new(prepared.runtime.reserve_attach_capacity().map_err(failed)?);
    let mut channel = attach::watched(driver.attach_session(
        &instance,
        prepared.binding.clone(),
        &attempt,
        attach::bootstrap_capacity(&pool),
        tokio::time::Instant::now() + Duration::from_secs(10),
        tokio::time::Instant::now() + Duration::from_secs(60),
        SessionModeV3::Session,
    ))
    .await
    .map_err(failed)?;
    assert_eq!(prepared.attach_requests(), 1, "one upgrade");
    let attach_rows = || -> anyhow::Result<Vec<(String, u32, String, String)>> {
        let db = rusqlite::Connection::open_with_flags(
            database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut statement = db.prepare(
            "SELECT operation_id,step,request_sha256,state FROM kubernetes_session_effects
             WHERE action='attach' ORDER BY step",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    let rows = attach_rows()?;
    assert_eq!(rows.len(), 1, "one Attach claim");
    assert_eq!(rows[0].3, "applied", "the attach is recorded applied");

    // The session after the preamble: handoff and archive, then one start
    // frame, then the end of stdin and the worker's exit.
    let _egress = channel.take_egress();
    let (mut sender, mut events, _) = channel.split();
    // The invocation committed by the fixture profile, checked against its
    // digest before the handoff carries it.
    let args: Vec<String> = fixture::INVOCATION_ARGS.map(str::to_owned).to_vec();
    intent
        .profile()
        .verify_invocation(
            crate::runtime::kubernetes::session_profile::KubernetesSessionInvocationV2::new(
                crate::provider::BOOTSTRAP_PROGRAM,
                &args,
            )
            .map_err(failed)?,
        )
        .map_err(failed)?;
    let archive = tar::Builder::new(Vec::new()).into_inner()?;
    let handoff = HandoffV3::new(
        intent.profile(),
        &payload_json(SECRET_CANARY),
        crate::provider::BOOTSTRAP_PROGRAM,
        &args,
        archive.len() as u64,
        &sha256_hex(&archive),
    )
    .map_err(failed)?;
    sender
        .send_control(BrokerControlV3::Handoff(Box::new(handoff)))
        .await
        .map_err(failed)?;
    sender.send_archive(&archive).await.map_err(failed)?;
    let event = next_event(&mut events).await?;
    assert!(
        matches!(event, WorkerEventV3::Control(WorkerControlV3::Imported(_))),
        "expected Imported, got {event:?}"
    );
    sender
        .send_control(BrokerControlV3::Start)
        .await
        .map_err(failed)?;
    let event = next_event(&mut events).await?;
    assert!(
        matches!(event, WorkerEventV3::Control(WorkerControlV3::Started)),
        "expected Started, got {event:?}"
    );
    sender
        .send_control(BrokerControlV3::StdinClose)
        .await
        .map_err(failed)?;
    let event = next_event(&mut events).await?;
    assert!(
        matches!(event, WorkerEventV3::Control(WorkerControlV3::Exited(_))),
        "expected Exited, got {event:?}"
    );
    assert!(
        attach::watched(events.next())
            .await
            .map_err(failed)?
            .is_none()
    );
    drop((sender, events));
    assert_eq!(attach::watched(worker).await?, SupervisorEndV3::Complete);
    attach::watched(attempt.join()).await.map_err(failed)?;
    let report = attempt
        .report()
        .ok_or_else(|| anyhow::anyhow!("an ended attempt has a report"))?;
    assert!(report.request_initiated());
    assert_eq!(report.cause(), None);
    prepared.peer.finish_scripts().await;

    // Decoded by kind: stdin carries exactly one Hello with the binding, then
    // the handoff, its archive, one start frame and the stdin close; the
    // worker answers one Ready echo of that Hello, then imported, started
    // and exited.
    let seen = seen.lock().unwrap().clone();
    let (hello, stdin_channels, stdin_controls) = decode_stream(&seen.stdin)?;
    assert_eq!(hello["kind"], "hello");
    assert_eq!(hello["binding"], serde_json::to_value(&prepared.binding)?);
    assert_eq!(stdin_controls, ["handoff", "start", "stdin_close"]);
    assert!(
        stdin_channels
            .iter()
            .all(|channel| [0, 5].contains(channel)),
        "only control and archive frames: {stdin_channels:?}"
    );
    let worker_bytes = worker_out.lock().unwrap().clone();
    let (ready, _, worker_controls) = decode_stream(&worker_bytes)?;
    assert_eq!(ready["kind"], "ready");
    assert_eq!(ready["exchange_id"], hello["exchange_id"]);
    assert_eq!(worker_controls, ["imported", "started", "exited"]);
    // The provider credential went to the worker only: never back from it,
    // never into the tenant Store or its audit on this owned path.
    let canary = SECRET_CANARY.as_bytes();
    let contains = |bytes: &[u8]| bytes.windows(canary.len()).any(|window| window == canary);
    assert!(contains(&seen.stdin), "the handoff carried the credential");
    assert!(!contains(&worker_bytes));
    // The Store file itself must be read; only its WAL and rollback journal
    // may be absent.
    let store = std::fs::read(database)?;
    assert!(
        !store.is_empty() && !contains(&store),
        "the credential reached the tenant Store"
    );
    for suffix in ["-wal", "-journal"] {
        let mut path = database.as_os_str().to_owned();
        path.push(suffix);
        match std::fs::read(&path) {
            Ok(bytes) => assert!(
                !contains(&bytes),
                "the credential reached the Store{suffix}"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert_eq!((seen.stdin_closes, seen.unexpected), (1, 0));

    // A second attach of the same Pod: a new claim, refused by the Store
    // before any byte (stdinOnce); no second upgrade.
    let head = durable(database)?;
    let second = AttachAttemptV2::new(prepared.runtime.reserve_attach_capacity().map_err(failed)?);
    let refused = attach::watched(driver.attach_session(
        &instance,
        prepared.binding.clone(),
        &second,
        attach::bootstrap_capacity(&pool),
        tokio::time::Instant::now() + Duration::from_secs(10),
        tokio::time::Instant::now() + Duration::from_secs(60),
        SessionModeV3::Session,
    ))
    .await;
    assert_eq!(
        refused.err(),
        Some(SessionDriverErrorV2::Control(
            SessionControlErrorV2::Conflict
        ))
    );
    // The exact replay of the consumed claim keeps its receipt.
    let (operation_id, step, request_sha256, _) = attach_rows()?.remove(0);
    let replayed = client
        .claim_effect(&KubernetesSessionEffectRequestV2 {
            version: 1,
            operation_id,
            reservation_id: intent.reservation_id().into(),
            reservation_input_hash: intent.input_hash(TENANT)?,
            step,
            subject: Subject::SessionPod,
            action: Action::Attach,
            request_sha256,
            object_uid: Some(instance.pod_uid().into()),
            object_resource_version: None,
            storage: None,
            deadline: None,
        })
        .await?;
    assert!(replayed.replayed);
    assert_eq!(
        replayed.disposition,
        KubernetesSessionEffectDispositionV2::ObserveOnly
    );
    assert_eq!(attach_rows()?.len(), 1);
    assert_eq!(
        durable(database)?,
        head,
        "no trace of the refusal or replay"
    );
    assert_eq!(prepared.attach_requests(), 1, "no second upgrade");

    // The terminal of the same UID; the quota stays held until the single
    // settlement after the finalizer, which restores it.
    prepared.set_pod(terminated(held));
    let (observed, state) = driver
        .record_terminal(Subject::SessionPod, &instance, Some(0))
        .await
        .map_err(failed)?;
    assert!(state.session_terminal);
    assert_eq!(state.session_pod_uid.as_deref(), Some(instance.pod_uid()));
    assert_eq!(durable(database)?.1, 1);
    driver
        .release_finalizer(Subject::SessionPod, &instance, &observed)
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST", "PATCH", "PATCH"]);
    let settle = prepared.settlement(
        client
            .effect_state(intent.reservation_id())
            .await?
            .last_step,
    )?;
    let settled = client.settle(&settle).await?;
    assert!(settled.settled);
    let after = durable(database)?;
    assert_eq!(after.1, 0, "the settlement restored the quota");
    assert_eq!(client.settle(&settle).await?, settled);
    assert_eq!(durable(database)?, after);
    assert_eq!(prepared.attach_requests(), 1);
    Ok(())
}

#[tokio::test]
async fn release_pod_refuses_when_network_policy_drifts_before_gate_release() -> anyhow::Result<()>
{
    let prepared = prepare().await?;
    let (client, intent) = (&prepared.served.client, &prepared.served.intent);
    let (request, held) = (&prepared.request, &prepared.held);
    let mut driver = SessionDriverV2::open(
        &prepared.runtime,
        client,
        intent.clone(),
        TENANT,
        Prepared::waits(),
    )
    .await
    .map_err(failed)?;
    let instance = driver
        .create_pod(Subject::SessionPod, request)
        .await
        .map_err(failed)?;
    assert_eq!(prepared.effects(), ["POST"]);
    prepared.set_pod(held.clone());
    // Mutate the namespace's NetworkPolicy list so the default-deny policy is removed.
    prepared.world.lock().unwrap().policies["items"] = json!([]);
    let admission = admission_for_prepared(&prepared);
    let err = driver
        .release_pod(Subject::SessionPod, &instance, &admission, &deadline())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SessionDriverErrorV2::Runtime(KubernetesSessionRuntimeError::NetworkPolicyChanged)
    );
    assert_eq!(
        prepared.effects(),
        ["POST"],
        "no PATCH gate release may be sent after NetworkPolicy drift"
    );
    Ok(())
}
