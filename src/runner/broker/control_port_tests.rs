use super::*;
use crate::{
    broker_registry::owned_execution::OwnedExecutionErrorCodeV1,
    control::{ExportRequestV1, MutationReceiptV1, WorkerMutationV1, WorkerTransitionV1},
};
use serde_json::json;
use std::sync::Mutex;

const WORKER: &str = "5f607182-93a4-4b5c-8d6e-7f8091a2b3c4";
const ATTEMPT: &str = "6071829a-a4b5-4c6d-8e7f-8091a2b3c4d5";
const BEARER: &str = "aigw1_fixture-owned-broker-bearer-0123456789abcdef";

type Call = (String, String, Option<Value>, (u64, u64, u64));

/// One recorded exchange and the canned answer of the fake control plane.
struct Fake {
    calls: Mutex<Vec<Call>>,
    status: u16,
    answer: Value,
}

impl OwnedExecutionTransport for Fake {
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        limits: (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            let body = body.map(|bytes| serde_json::from_slice(&bytes).unwrap());
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), path.to_owned(), body, limits));
            Ok((self.status, serde_json::to_vec(&self.answer)?))
        })
    }
}

fn control(status: u16, answer: Value) -> (Arc<Fake>, ExecutionControlV1) {
    let fake = Arc::new(Fake {
        calls: Mutex::new(Vec::new()),
        status,
        answer,
    });
    let client = OwnedExecutionClient::new(
        Arc::clone(&fake) as Arc<dyn OwnedExecutionTransport>,
        Redactor::new(vec![BEARER.into()]),
        uuid::Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0002),
    );
    (fake, ExecutionControlV1::Owned(Arc::new(client)))
}

fn receipt() -> Value {
    json!({
        "operation_id": "6a7b8c9d-0e1f-4a2b-8c3d-4e5f6a7b8c9d",
        "worker_id": WORKER,
        "revision": 4,
        "input_hash": "b".repeat(64),
        "audit_seq": 7,
        "audit_hash": "a".repeat(64),
    })
}

fn export_request() -> ExportRequestV1 {
    ExportRequestV1 {
        version: 1,
        operation_id: "7b8c9d0e-1f2a-4b3c-9d4e-5f6a7b8c9d0e".into(),
        worker_id: WORKER.into(),
        attempt_id: ATTEMPT.into(),
        destination_ref: "d".repeat(64),
        destination_intent_hash: "e".repeat(64),
    }
}

fn prepare_mutation() -> WorkerMutationV1 {
    WorkerMutationV1 {
        version: 1,
        operation_id: "9d0e1f2a-3b4c-4d5e-9f6a-7b8c9d0e1f2a".into(),
        worker_id: WORKER.into(),
        attempt_id: ATTEMPT.into(),
        expected_revision: 1,
        transition: WorkerTransitionV1::Prepare,
    }
}

#[tokio::test]
async fn owned_exchanges_use_the_exact_member_route_body_and_bounds() {
    let (fake, control) = control(200, receipt());
    let request = export_request();
    let answered = control
        .exchange(Operation::Export {
            request: request.clone(),
            response: None,
        })
        .await
        .unwrap();
    let Operation::Export {
        response: Some(answer),
        ..
    } = answered
    else {
        panic!("export acknowledgement missing");
    };
    assert_eq!(serde_json::to_value(answer).unwrap(), receipt());
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let (method, path, body, limits) = &calls[0];
    assert_eq!(method, "POST");
    assert_eq!(
        path,
        &format!("/api/v1/owned/brokers/workers/{WORKER}/export-requests")
    );
    assert_eq!(
        body.as_ref().unwrap(),
        &serde_json::to_value(&request).unwrap()
    );
    let member = Member::ExportRequest;
    assert_eq!(
        *limits,
        (
            member.request_limit() as u64,
            member.response_limit() as u64,
            MAX_OWNED_EXECUTION_ERROR_BYTES as u64
        )
    );
}

#[tokio::test]
async fn a_route_never_takes_a_worker_identity_from_anywhere_but_the_typed_request() {
    let (fake, control) = control(200, receipt());
    let mut request = export_request();
    request.worker_id = WORKER.to_uppercase();
    assert!(
        control
            .exchange(Operation::Export {
                request,
                response: None,
            })
            .await
            .is_err()
    );
    let mut request = export_request();
    request.worker_id = "../other".into();
    assert!(
        control
            .exchange(Operation::Export {
                request,
                response: None,
            })
            .await
            .is_err()
    );
    assert!(fake.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refusals_keep_only_their_closed_classification() {
    let code = OwnedExecutionErrorCodeV1::IdentityMismatch;
    let (fake, control) = control(code.status(), code.body());
    let error = control
        .exchange(Operation::WorkerMutation {
            request: prepare_mutation(),
            response: None,
        })
        .await
        .unwrap_err();
    let refusal = error
        .downcast_ref::<OwnedExecutionRefusal>()
        .expect("a closed refusal");
    assert_eq!(
        *refusal,
        OwnedExecutionRefusal::new(
            OwnedExecutionRemoteFailureV1::Execution(code),
            Some(code.status())
        )
    );
    assert!(!error.to_string().contains(code.message()));
    assert_eq!(
        fake.calls.lock().unwrap()[0].1,
        format!("/api/v1/owned/brokers/workers/{WORKER}/transitions")
    );
    // A known code under another profile or status is never reinterpreted.
    let mut foreign = code.body();
    foreign["error"]["profile"] = json!("broker_supervision_owned_v2");
    let (_fake, control) = control_with(code.status(), foreign);
    let error = control
        .exchange(Operation::WorkerMutation {
            request: prepare_mutation(),
            response: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        *error.downcast_ref::<OwnedExecutionRefusal>().unwrap(),
        OwnedExecutionRefusal::new(
            OwnedExecutionRemoteFailureV1::Unrecognized,
            Some(code.status())
        )
    );
}

fn control_with(status: u16, answer: Value) -> (Arc<Fake>, ExecutionControlV1) {
    control(status, answer)
}

#[tokio::test]
async fn a_positive_answer_carrying_the_bearer_is_refused() {
    let mut leaking = receipt();
    leaking["audit_hash"] = json!(BEARER);
    let (_fake, control) = control(200, leaking);
    let ExecutionControlV1::Owned(client) = control else {
        unreachable!()
    };
    let target =
        OwnedExecutionTargetV1::worker(Member::HelperCleanup, Uuid::parse_str(WORKER).unwrap())
            .unwrap();
    let result: Result<MutationReceiptV1> = client.exchange(target, Some(b"{}".to_vec())).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn unattached_decision_reservation_and_general_events_are_refused_before_any_exchange() {
    let (fake, control) = control(200, receipt());
    let request: crate::model::DecisionRequest = serde_json::from_value(json!({
        "request_id": "11111111-1111-4111-8111-111111111111", "profile": "strict",
        "command": {"argv": ["/bin/true"], "cwd": "/workspace"},
        "project_id": null, "sandbox_id": null, "agent_id": null, "session_id": null,
        "correlation_id": null, "trace_id": null,
    }))
    .unwrap();
    // Without a committed native launch, Decision refuses before any exchange.
    assert!(
        control
            .exchange(Operation::Decision {
                request: request.clone(),
                response: None,
            })
            .await
            .is_err()
    );
    // Even with a committed native launch, human_approved is refused before any exchange.
    let launch = OwnedLaunchCommitmentV1 {
        conversation: None,
        launch_operation_id: Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
        material_hash: "a".repeat(64),
    };
    let bound = control.clone().with_native_launch(Some(launch));
    let mut approved = request;
    approved.human_approved = true;
    approved.approval_hash = Some("b".repeat(64));
    assert!(
        bound
            .exchange(Operation::Decision {
                request: approved,
                response: None,
            })
            .await
            .is_err()
    );
    assert!(fake.calls.lock().unwrap().is_empty());
    assert!(control.runner().is_none());
    assert!(matches!(control, ExecutionControlV1::Owned(_)));
    assert!(control.post_event(json!({})).await.is_err());
    assert!(control.post_control_event(json!({})).await.is_err());
    assert!(fake.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_body_never_reaches_a_read_member_and_a_mutation_always_carries_one() {
    let (fake, control) = control(200, receipt());
    let ExecutionControlV1::Owned(client) = control else {
        unreachable!()
    };
    let worker = Uuid::parse_str(WORKER).unwrap();
    let read = OwnedExecutionTargetV1::worker_arm(worker, worker).unwrap();
    let with_body: Result<Value> = client.exchange(read, Some(b"{}".to_vec())).await;
    assert!(with_body.is_err());
    let mutation = OwnedExecutionTargetV1::worker(Member::WorkerTransition, worker).unwrap();
    let without_body: Result<Value> = client.exchange(mutation, None).await;
    assert!(without_body.is_err());
    assert!(fake.calls.lock().unwrap().is_empty());
}

#[test]
fn secrets_join_the_owned_redaction_dictionary() {
    let (_fake, control) = control(200, receipt());
    let control = control.with_secrets(vec!["provider-credential-fixture-0123456789".into()]);
    let masked = control.redactor().text(&format!(
        "provider-credential-fixture-0123456789 and {BEARER}"
    ));
    assert!(!masked.contains("provider-credential-fixture"));
    assert!(!masked.contains("aigw1_fixture-owned-broker-bearer"));
}

/// A transport answering raw bytes, or nothing at all.
struct RawFake {
    calls: Mutex<usize>,
    reply: Option<(u16, Vec<u8>)>,
}

impl OwnedExecutionTransport for RawFake {
    fn send<'a>(
        &'a self,
        _method: reqwest::Method,
        _path: &'a str,
        _body: Option<Vec<u8>>,
        _limits: (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            *self.calls.lock().unwrap() += 1;
            self.reply
                .clone()
                .ok_or_else(|| anyhow!("connection lost before any answer"))
        })
    }
}

fn raw_client(reply: Option<(u16, Vec<u8>)>) -> (Arc<RawFake>, OwnedExecutionClient) {
    let fake = Arc::new(RawFake {
        calls: Mutex::new(0),
        reply,
    });
    let client = OwnedExecutionClient::new(
        Arc::clone(&fake) as Arc<dyn OwnedExecutionTransport>,
        Redactor::new(vec![BEARER.into()]),
        uuid::Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0003),
    );
    (fake, client)
}

/// G07's request: a lost answer, a timeout or a bad gateway without a JSON
/// body is a typed transport refusal of unknown outcome, a capacity answer is
/// busy, and another unframed status is unrecognized; an unframed success
/// stays a protocol fault, never a refusal.
#[tokio::test]
async fn transport_failures_without_a_framed_answer_keep_a_closed_class() {
    use crate::broker_registry::owned_supervision::OwnedRemoteFailureV2 as Transport;
    let unknown = OwnedExecutionRemoteFailureV1::Transport(Transport::TransportOutcomeUnknown);
    for (reply, expected) in [
        (None, Some(OwnedExecutionRefusal::new(unknown, None))),
        (
            Some((502, b"Bad Gateway".to_vec())),
            Some(OwnedExecutionRefusal::new(unknown, Some(502))),
        ),
        (
            Some((504, Vec::new())),
            Some(OwnedExecutionRefusal::new(unknown, Some(504))),
        ),
        (
            Some((408, b"<html>".to_vec())),
            Some(OwnedExecutionRefusal::new(unknown, Some(408))),
        ),
        (
            Some((429, b"slow down".to_vec())),
            Some(OwnedExecutionRefusal::new(
                OwnedExecutionRemoteFailureV1::Transport(Transport::GatewayCapacityBusy),
                Some(429),
            )),
        ),
        (
            Some((500, b"oops".to_vec())),
            Some(OwnedExecutionRefusal::new(
                OwnedExecutionRemoteFailureV1::Unrecognized,
                Some(500),
            )),
        ),
        (Some((200, b"not json".to_vec())), None),
    ] {
        let context = format!("{reply:?}");
        let (fake, client) = raw_client(reply);
        let error = client
            .post_worker::<Value>(Member::WorkerTransition, WORKER, &prepare_mutation())
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<OwnedExecutionRefusal>().copied(),
            expected,
            "{context}"
        );
        assert_eq!(*fake.calls.lock().unwrap(), 1, "{context}");
    }
}

/// The two entries G07's provider activity sink builds on: the owned channel
/// of an execution, and one worker-scoped exchange on its exact route.
#[tokio::test]
async fn the_owned_channel_serves_one_worker_member_on_its_exact_route() {
    let (fake, control) = control(200, receipt());
    let client = control.owned_client().expect("an owned execution channel");
    assert!(
        !client
            .redactor()
            .text(&format!("before {BEARER} after"))
            .contains(BEARER),
        "the channel dictionary masks the owned bearer"
    );
    let ExecutionControlV1::Owned(same) = &control else {
        panic!("an owned control")
    };
    assert!(Arc::ptr_eq(&client, same));
    let answer: Value = client
        .post_worker(Member::WorkerTransition, WORKER, &prepare_mutation())
        .await
        .unwrap();
    assert_eq!(answer, receipt());
    assert_eq!(
        fake.calls.lock().unwrap()[0].1,
        format!("/api/v1/owned/brokers/workers/{WORKER}/transitions")
    );
    // A member without a worker route, or a non-canonical worker identity,
    // is refused before any exchange.
    for (member, worker) in [
        (Member::LaunchMaterial, WORKER.to_owned()),
        (Member::WorkerTransition, WORKER.to_uppercase()),
    ] {
        assert!(
            client
                .post_worker::<Value>(member, &worker, &prepare_mutation())
                .await
                .is_err()
        );
    }
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
}

/// A body over its member bound fails locally before any exchange: a
/// deterministic fault, never a transport outcome to retry.
#[tokio::test]
async fn a_body_over_its_member_bound_is_never_sent() {
    let (fake, client) = raw_client(Some((200, b"{}".to_vec())));
    let target =
        OwnedExecutionTargetV1::worker(Member::WorkerTransition, Uuid::parse_str(WORKER).unwrap())
            .unwrap();
    let error = client
        .exchange::<Value>(
            target,
            Some(vec![b'0'; Member::WorkerTransition.request_limit() + 1]),
        )
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<OwnedExecutionRefusal>().is_none());
    assert_eq!(*fake.calls.lock().unwrap(), 0);
}

/// Handoff H-a: a refusal of the provider-activity member arrives in the
/// execution profile's own envelope and keeps its closed execution code.
#[tokio::test]
async fn a_provider_activity_refusal_keeps_its_execution_code() {
    let code = OwnedExecutionErrorCodeV1::AuditUnavailable;
    let (fake, control) = control(code.status(), code.body());
    let client = control.owned_client().expect("an owned execution channel");
    let error = client
        .post_worker::<Value>(Member::ProviderActivity, WORKER, &json!({"version": 1}))
        .await
        .unwrap_err();
    assert_eq!(
        *error.downcast_ref::<OwnedExecutionRefusal>().unwrap(),
        OwnedExecutionRefusal::new(
            OwnedExecutionRemoteFailureV1::Execution(code),
            Some(code.status())
        )
    );
    assert_eq!(
        fake.calls.lock().unwrap()[0].1,
        format!("/api/v1/owned/brokers/workers/{WORKER}/provider-activity")
    );
}

#[tokio::test]
async fn owned_decision_and_worker_events_verify_commitments_and_survive_secret_union() {
    let launch_op = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
    let material_hash = "c".repeat(64);
    let request: crate::model::DecisionRequest = serde_json::from_value(json!({
        "request_id": "11111111-1111-4111-8111-111111111111",
        "profile": "strict",
        "command": {"argv": ["/bin/true"], "cwd": "/workspace"},
        "project_id": "target-92a3b4c5-d6e7-4f80-8192-a3b4c5d6e7f8",
        "sandbox_id": "8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7",
        "agent_id": "generic-8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7",
        "session_id": "8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7",
        "correlation_id": launch_op.to_string(),
        "trace_id": null,
    }))
    .unwrap();
    let request_hash = crate::policy::request_hash(&request);
    let decision_result = json!({
        "version": 1,
        "launch_operation_id": launch_op,
        "material_hash": material_hash,
        "request": request,
        "decision": {
            "outcome": "allow",
            "engine": "deterministic",
            "rule": "strict.allow",
            "reason": "allowed",
        },
        "receipt": {
            "version": 1,
            "request_id": request.request_id,
            "request_hash": request_hash,
            "phase": "initial",
            "audit_seq": 11,
            "audit_hash": "d".repeat(64),
        },
        "replayed": false,
    });
    let (fake, base) = control(200, decision_result.clone());
    let bound = base
        .with_native_launch(Some(OwnedLaunchCommitmentV1 {
            conversation: None,
            launch_operation_id: launch_op,
            material_hash: material_hash.clone(),
        }))
        .with_secrets(vec!["job-secret-token-0123456789".into()]);
    let answered = bound
        .exchange(Operation::Decision {
            request: request.clone(),
            response: None,
        })
        .await
        .unwrap();
    let Operation::Decision {
        response: Some(answer),
        ..
    } = answered
    else {
        panic!("owned decision acknowledgement missing");
    };
    assert_eq!(answer.receipt().audit_seq, 11);
    assert_eq!(
        fake.calls.lock().unwrap()[0].1,
        format!("/api/v1/owned/brokers/launches/{launch_op}/decision")
    );

    // A tampered decision answer with a divergent material_hash is refused.
    let mut tampered = decision_result;
    tampered["material_hash"] = json!("e".repeat(64));
    let (_fake, bad_control) = control(200, tampered);
    let bad_bound = bad_control.with_native_launch(Some(OwnedLaunchCommitmentV1 {
        conversation: None,
        launch_operation_id: launch_op,
        material_hash,
    }));
    assert!(
        bad_bound
            .exchange(Operation::Decision {
                request,
                response: None,
            })
            .await
            .is_err()
    );

    // Worker-scoped ExecutionEvents routes to /workers/{id}/events and refuses missing worker.
    let event_id = "44444444-4444-4444-8444-444444444444";
    let mut event = crate::model::Event::new("broker.batch.scan");
    event.id = event_id.into();
    event.source = "broker".into();
    event.provenance = "declared".into();
    event.session_id = Some("8192a3b4-c5d6-4e7f-9081-92a3b4c5d6e7".into());
    event.data = json!({"version": 1, "worker_id": WORKER, "changed_files": 0});
    let (ev_fake, ev_control) = control(
        200,
        json!({
            "version": 1,
            "worker_id": WORKER,
            "attempt_id": ATTEMPT,
            "event_id": event_id,
            "audit_seq": 42,
            "audit_hash": "f".repeat(64),
            "replayed": false,
        }),
    );
    assert!(
        ev_control
            .post_worker_event(None, &event, false)
            .await
            .is_err()
    );
    assert!(ev_fake.calls.lock().unwrap().is_empty());
    let seq = ev_control
        .post_worker_event(Some((WORKER, ATTEMPT)), &event, false)
        .await
        .unwrap();
    assert_eq!(seq, 42);
    assert_eq!(
        ev_fake.calls.lock().unwrap()[0].1,
        format!("/api/v1/owned/brokers/workers/{WORKER}/events")
    );
}
