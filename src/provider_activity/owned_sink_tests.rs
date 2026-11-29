//! Real-exchange refusal and contract tests for `OwnedActivitySink` over
//! `ExecutionControlV1::owned_client()` and `OwnedExecutionClient::post_worker`.
use super::*;
use crate::{
    broker_registry::{
        owned_execution::OwnedExecutionErrorCodeV1 as ExecCode,
        owned_supervision::OwnedSupervisionErrorCodeV2 as PresenceCode,
    },
    model::Event,
    redaction::Redactor,
    runner::broker::{ExecutionControlV1, OwnedExecutionTransport},
};
use serde_json::{Value, json};
use std::sync::Mutex;
use uuid::Uuid;

const WORKER: &str = "5f607182-93a4-4b5c-8d6e-7f8091a2b3c4";
const ATTEMPT: &str = "6071829a-a4b5-4c6d-8e7f-8091a2b3c4d5";
const SESSION: &str = "718293a4-b5c6-4d7e-8f90-a1b2c3d4e5f6";
const BROKER: &str = "8293a4b5-c6d7-4e8f-90a1-b2c3d4e5f607";
const AUTHORITY: u128 = 0x5eed_0000_0000_4000_8000_0000_0000_0007;
const BEARER: &str = "aigw1_fixture-owned-activity-bearer-0123456789abcdef";
const JOB_SECRET: &str = "fixture-owned-activity-provider-secret-9876543210";

type RecordedCall = (String, String, Option<Vec<u8>>, (u64, u64, u64));

struct FakeTransport {
    calls: Mutex<Vec<RecordedCall>>,
    reply: Option<(u16, Vec<u8>)>,
}

impl OwnedExecutionTransport for FakeTransport {
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        limits: (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_string(), path.to_owned(), body, limits));
            self.reply
                .clone()
                .ok_or_else(|| anyhow::anyhow!("connection lost before any answer"))
        })
    }
}

fn sink_with(
    reply: Option<(u16, Vec<u8>)>,
    extra_secrets: Vec<String>,
) -> (Arc<FakeTransport>, OwnedActivitySink) {
    let transport = Arc::new(FakeTransport {
        calls: Mutex::new(Vec::new()),
        reply,
    });
    let client = OwnedExecutionClient::new(
        Arc::clone(&transport) as Arc<dyn OwnedExecutionTransport>,
        Redactor::new(vec![BEARER.into()]),
        Uuid::from_u128(AUTHORITY),
    );
    let control = ExecutionControlV1::Owned(Arc::new(client)).with_secrets(extra_secrets);
    let owned = control.owned_client().expect("an owned execution channel");
    let sink = OwnedActivitySink::new(owned, WORKER, ATTEMPT).unwrap();
    (transport, sink)
}

fn json_sink(status: u16, body: Value) -> (Arc<FakeTransport>, OwnedActivitySink) {
    sink_with(
        Some((status, serde_json::to_vec(&body).unwrap())),
        Vec::new(),
    )
}

fn spooled(seq: u64, text: &str) -> SpooledEvent {
    let mut event = Event::new("message.declared");
    event.id = super::super::spool::event_id(Uuid::parse_str(SESSION).unwrap(), seq);
    event.source = "claude-adapter".into();
    event.provenance = "declared".into();
    event.coverage = "native".into();
    event.session_id = Some(SESSION.into());
    event.data = json!({
        "text": text,
        "activity": {
            "version": 1,
            "channel": "stdout",
            "record_seq": seq,
            "client": "claude-code",
            "interactive": false,
            "client_version_label": null,
            "worker_id": WORKER,
            "attempt_id": ATTEMPT,
            "received_at": "2026-11-29T12:00:00.000Z"
        }
    });
    SpooledEvent {
        seq,
        bytes: 256,
        event,
    }
}

fn valid_result(batch: &[SpooledEvent]) -> Value {
    let stored: Vec<Value> = batch
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            json!({
                "seq": entry.seq,
                "id": entry.event.id,
                "audit_seq": index as i64 + 10,
            })
        })
        .collect();
    json!({
        "version": 1,
        "worker_id": WORKER,
        "attempt_id": ATTEMPT,
        "session_id": SESSION,
        "broker_id": BROKER,
        "stored": stored,
    })
}

fn expected_refusal(
    status: Option<u16>,
    class: DeliveryClass,
    reason: DeliveryReason,
    code: Option<&'static str>,
) -> DeliveryRefusal {
    let refusal = DeliveryRefusal::new(status, class, reason);
    match code {
        Some(code) => refusal.with_code(code),
        None => refusal,
    }
}

/// R2: every single `owned_execution_*` error code in the closed execution
/// envelope maps to its exact delivery refusal (status, class, reason, code)
/// through a real `OwnedActivitySink::post` exchange, without leaking remote
/// prose.
#[tokio::test]
async fn every_owned_execution_code_has_its_exact_delivery_refusal_over_the_channel() {
    use DeliveryClass::{Blocked, Retry, Wait};
    use DeliveryReason::{Stop, Temporary, WaitForOperator};
    let cases = [
        (
            ExecCode::ExecutionUnavailable,
            503,
            Retry,
            Temporary,
            "owned_execution_unavailable",
        ),
        (
            ExecCode::ResponseWithheld,
            503,
            Retry,
            Temporary,
            "owned_execution_response_withheld",
        ),
        (
            ExecCode::SupervisionInactive,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_supervision_inactive",
        ),
        (
            ExecCode::SourceRebuildRequired,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_source_rebuild_required",
        ),
        (
            ExecCode::OperationNotAvailable,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_operation_not_available",
        ),
        (
            ExecCode::AuditUnavailable,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_audit_unavailable",
        ),
        (
            ExecCode::ResponseUnpublishable,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_response_unpublishable",
        ),
        (
            ExecCode::CredentialAmbiguous,
            503,
            Wait,
            WaitForOperator,
            "owned_execution_credential_ambiguous",
        ),
        (
            ExecCode::AuthenticationRequired,
            401,
            Blocked,
            Stop,
            "owned_execution_authentication_required",
        ),
        (
            ExecCode::Forbidden,
            403,
            Blocked,
            Stop,
            "owned_execution_forbidden",
        ),
        (
            ExecCode::InvalidRequest,
            400,
            Blocked,
            Stop,
            "owned_execution_invalid_request",
        ),
        (
            ExecCode::ProtocolMismatch,
            400,
            Blocked,
            Stop,
            "owned_execution_protocol_mismatch",
        ),
        (
            ExecCode::NotFound,
            404,
            Blocked,
            Stop,
            "owned_execution_not_found",
        ),
        (
            ExecCode::IdentityMismatch,
            409,
            Blocked,
            Stop,
            "owned_execution_identity_mismatch",
        ),
        (
            ExecCode::OperationConflict,
            409,
            Blocked,
            Stop,
            "owned_execution_operation_conflict",
        ),
        (
            ExecCode::StateConflict,
            409,
            Blocked,
            Stop,
            "owned_execution_state_conflict",
        ),
        (
            ExecCode::LaunchClosed,
            409,
            Blocked,
            Stop,
            "owned_execution_launch_closed",
        ),
        (
            ExecCode::ClockUncertain,
            409,
            Blocked,
            Stop,
            "owned_execution_clock_uncertain",
        ),
        (
            ExecCode::FormatNotAdmitted,
            503,
            Blocked,
            Stop,
            "owned_execution_format_not_admitted",
        ),
    ];
    assert_eq!(
        cases.len(),
        ExecCode::ALL.len(),
        "every owned_execution_* code is tested with an explicit oracle"
    );
    let batch = [spooled(1, "declared output")];
    let expected_path = format!("/api/v1/owned/brokers/workers/{WORKER}/provider-activity");
    for (code, status, class, reason, wire_code) in cases {
        let (transport, sink) = json_sink(status, code.body());
        let error = sink.post(&batch).await.unwrap_err();
        let actual = error
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .expect("a classified delivery refusal");
        assert_eq!(
            actual,
            expected_refusal(Some(status), class, reason, Some(wire_code)),
            "{code:?}"
        );
        assert!(
            !error.to_string().contains(code.message()),
            "remote prose must never leak into the local refusal: {error}"
        );
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "{code:?}");
        assert_eq!(calls[0].0, "POST");
        assert_eq!(calls[0].1, expected_path);
    }
}

/// R2: any foreign profile (including `broker_supervision_owned_v2` presence
/// envelopes or an unknown profile), mismatched HTTP status, unknown code or
/// unframed non-retryable status maps to `Blocked / Unrecognized` without a
/// `code=`.
#[tokio::test]
async fn foreign_profiles_mismatched_statuses_and_unknown_envelopes_are_unrecognized() {
    let batch = [spooled(1, "declared output")];
    let mut wrong_profile = ExecCode::ExecutionUnavailable.body();
    wrong_profile["error"]["profile"] = json!("another_profile");
    let mut presence_profile = ExecCode::ExecutionUnavailable.body();
    presence_profile["error"]["profile"] = json!("broker_supervision_owned_v2");
    let mut missing_profile = ExecCode::ExecutionUnavailable.body();
    missing_profile["error"]
        .as_object_mut()
        .unwrap()
        .remove("profile");

    for (label, status, body) in [
        (
            "presence profile forbidden",
            403,
            PresenceCode::Forbidden.body(),
        ),
        (
            "presence profile temporary unavailable",
            503,
            PresenceCode::SupervisionUnavailable.body(),
        ),
        (
            "presence profile audit unavailable",
            503,
            PresenceCode::AuditUnavailable.body(),
        ),
        ("execution code under foreign profile", 503, wrong_profile),
        (
            "execution code under presence profile",
            503,
            presence_profile,
        ),
        ("execution code missing profile", 503, missing_profile),
        (
            "execution code under wrong HTTP status",
            500,
            ExecCode::ExecutionUnavailable.body(),
        ),
        (
            "audit unavailable under wrong HTTP status",
            403,
            ExecCode::AuditUnavailable.body(),
        ),
        (
            "unknown owned_execution code",
            503,
            json!({"error":{"code":"owned_execution_new_code","profile":"broker_execution_owned_v1"}}),
        ),
        (
            "unknown named 503",
            503,
            json!({"error":{"code":"unexpected_unavailable","retry_action":"retry_same_operation"}}),
        ),
        (
            "plain message without envelope",
            503,
            json!({"message":"unavailable"}),
        ),
    ] {
        let (_transport, sink) = json_sink(status, body);
        let error = sink.post(&batch).await.unwrap_err();
        let actual = error
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .expect("a delivery refusal");
        assert_eq!(
            actual,
            expected_refusal(
                Some(status),
                DeliveryClass::Blocked,
                DeliveryReason::Unrecognized,
                None
            ),
            "{label}"
        );
    }

    // Unframed 500 is also unrecognized, carrying its status and no code.
    let (_transport, sink) = sink_with(Some((500, b"internal error".to_vec())), Vec::new());
    let actual = sink
        .post(&batch)
        .await
        .unwrap_err()
        .downcast_ref::<DeliveryRefusal>()
        .copied()
        .unwrap();
    assert_eq!(
        actual,
        expected_refusal(
            Some(500),
            DeliveryClass::Blocked,
            DeliveryReason::Unrecognized,
            None
        )
    );
}

#[tokio::test]
async fn transport_and_gateway_refusals_keep_their_closed_delivery_class() {
    use DeliveryClass::{Blocked, Retry, Wait};
    use DeliveryReason::{Stop, Temporary, TransportUnavailable, WaitForOperator};
    let batch = [spooled(1, "declared output")];

    // No answer at all (connection lost, timeout, or transport rejected body/redirect).
    let (_transport, sink) = sink_with(None, Vec::new());
    let actual = sink
        .post(&batch)
        .await
        .unwrap_err()
        .downcast_ref::<DeliveryRefusal>()
        .copied()
        .unwrap();
    assert_eq!(
        actual,
        expected_refusal(None, Retry, TransportUnavailable, None)
    );

    // Unframed intermediary statuses.
    for (status, body, class, reason) in [
        (408, b"timeout".as_slice(), Retry, TransportUnavailable),
        (502, b"Bad Gateway".as_slice(), Retry, TransportUnavailable),
        (504, b"".as_slice(), Retry, TransportUnavailable),
        (429, b"slow down".as_slice(), Retry, Temporary),
    ] {
        let (_transport, sink) = sink_with(Some((status, body.to_vec())), Vec::new());
        let actual = sink
            .post(&batch)
            .await
            .unwrap_err()
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .unwrap();
        assert_eq!(
            actual,
            expected_refusal(Some(status), class, reason, None),
            "unframed {status}"
        );
    }

    // Framed gateway and relay envelopes.
    let relay_502 = json!({
        "error": {
            "version": 1,
            "code": "control_transport_failure",
            "phase": "exchange",
            "outcome": "unknown",
            "retry_action": "reconcile_same_operation",
            "reason": "upstream_connection_interrupted"
        }
    });
    let relay_504 = json!({
        "error": {
            "version": 1,
            "code": "control_transport_failure",
            "phase": "exchange",
            "outcome": "unknown",
            "retry_action": "reconcile_same_operation",
            "reason": "upstream_timeout"
        }
    });
    for (label, status, body, class, reason) in [
        ("relay 502", 502, relay_502, Retry, TransportUnavailable),
        ("relay 504", 504, relay_504, Retry, TransportUnavailable),
        (
            "gateway capacity busy",
            429,
            json!({"error":{"code":"control_operation_capacity_exhausted","outcome":"not_dispatched"}}),
            Retry,
            Temporary,
        ),
        (
            "gateway body timeout",
            408,
            json!({"error":{"code":"control_body_timeout","outcome":"not_dispatched"}}),
            Retry,
            Temporary,
        ),
        (
            "gateway body incomplete",
            400,
            json!({"error":{"code":"control_body_incomplete","outcome":"not_dispatched"}}),
            Retry,
            Temporary,
        ),
        (
            "gateway coverage unavailable",
            503,
            json!({"error":{"code":"identity_unavailable"}}),
            Wait,
            WaitForOperator,
        ),
        (
            "gateway audit read budget",
            429,
            json!({"error":{"code":"audit_read_budget_exhausted","retry_action":"contact_operator"}}),
            Wait,
            WaitForOperator,
        ),
        (
            "gateway audit write budget",
            429,
            json!({"error":{"code":"audit_write_budget_exhausted","retry_action":"contact_operator"}}),
            Wait,
            WaitForOperator,
        ),
        (
            "gateway audit workload budget",
            429,
            json!({"error":{"code":"audit_workload_budget_exhausted","retry_action":"contact_operator"}}),
            Wait,
            WaitForOperator,
        ),
        (
            "gateway unknown control route",
            404,
            json!({"error":{"code":"unknown_control_route","outcome":"not_dispatched"}}),
            Blocked,
            Stop,
        ),
        (
            "gateway body too large",
            413,
            json!({"error":{"code":"control_body_too_large","outcome":"not_dispatched"}}),
            Blocked,
            Stop,
        ),
    ] {
        let (_transport, sink) = json_sink(status, body);
        let actual = sink
            .post(&batch)
            .await
            .unwrap_err()
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .unwrap();
        assert_eq!(
            actual,
            expected_refusal(Some(status), class, reason, None),
            "{label}"
        );
    }

    // Exhaustive guard arms of `refusal()` for unreachable transport payloads.
    for unreachable in [
        OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::Owned(
            PresenceCode::Forbidden,
        )),
        OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::Unrecognized),
    ] {
        assert_eq!(
            refusal(unreachable, Some(503)),
            expected_refusal(Some(503), Blocked, DeliveryReason::Unrecognized, None)
        );
    }
}

#[tokio::test]
async fn positive_answers_redaction_and_local_contract_refusals() {
    let batch = [spooled(
        1,
        &format!("output carrying {BEARER} and {JOB_SECRET}"),
    )];
    let ok_body = serde_json::to_vec(&valid_result(&batch)).unwrap();
    let (transport, sink) = sink_with(Some((200, ok_body)), vec![JOB_SECRET.into()]);
    let result = sink.post(&batch).await.unwrap();
    assert!(result.acknowledges(WORKER, &sink.request(&batch).unwrap()));
    let sent = transport.calls.lock().unwrap()[0].2.clone().unwrap();
    let sent_text = std::str::from_utf8(&sent).unwrap();
    assert!(!sent_text.contains(BEARER), "owned bearer must be masked");
    assert!(
        !sent_text.contains(JOB_SECRET),
        "job secrets on the channel dictionary must be masked"
    );

    // 200 responses that are non-JSON, leak a secret, fail DTO decode or do not
    // acknowledge the exact submitted batch are all blocked as unacknowledged.
    let mut wrong_worker = valid_result(&batch);
    wrong_worker["worker_id"] = json!("00000000-0000-4000-8000-0000000000ff");
    let mut leaking_200 = valid_result(&batch);
    leaking_200["broker_id"] = json!(BEARER);
    for (label, bytes) in [
        ("non-JSON 200", b"not json".to_vec()),
        (
            "invalid DTO 200",
            serde_json::to_vec(&json!({"ok": true})).unwrap(),
        ),
        (
            "bearer-leaking 200",
            serde_json::to_vec(&leaking_200).unwrap(),
        ),
        (
            "wrong-worker 200",
            serde_json::to_vec(&wrong_worker).unwrap(),
        ),
    ] {
        let (_transport, sink) = sink_with(Some((200, bytes)), Vec::new());
        let actual = sink
            .post(&batch)
            .await
            .unwrap_err()
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .unwrap();
        assert_eq!(
            actual,
            expected_refusal(
                Some(200),
                DeliveryClass::Blocked,
                DeliveryReason::Unacknowledged,
                None
            ),
            "{label}"
        );
    }

    // Local contract defects never leave the broker (0 transport calls).
    let mut wrong_attempt = spooled(1, "x");
    wrong_attempt.event.data["activity"]["attempt_id"] =
        json!("00000000-0000-4000-8000-0000000000ee");
    let (transport, sink) = json_sink(200, valid_result(&batch));
    for (label, bad_batch) in [
        ("empty batch", Vec::new()),
        ("wrong attempt stamp", vec![wrong_attempt]),
    ] {
        let actual = sink
            .post(&bad_batch)
            .await
            .unwrap_err()
            .downcast_ref::<DeliveryRefusal>()
            .copied()
            .unwrap();
        assert_eq!(
            actual,
            expected_refusal(
                None,
                DeliveryClass::Blocked,
                DeliveryReason::LocalContract,
                None
            ),
            "{label}"
        );
    }
    assert!(transport.calls.lock().unwrap().is_empty());
}
