use super::*;
use crate::broker_registry::owned_supervision::OwnedBrokerOperationV2;
use std::collections::BTreeSet;

const LAUNCH: &str = "0f6a2c1e-6f1b-4b8e-9c3a-2d4e5f607182";
const WORKER: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
const ARM: &str = "2b3c4d5e-6f70-4b81-9c2d-3e4f5a6b7c8d";

fn uuid(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

/// One representative target per member, built through the typed constructors.
fn targets() -> Vec<OwnedExecutionTargetV1> {
    use OwnedBrokerExecutionOperationV1 as Op;
    Op::ALL
        .into_iter()
        .map(|operation| match operation.scope() {
            OwnedExecutionRouteScopeV1::Broker => OwnedExecutionTargetV1::broker(operation),
            OwnedExecutionRouteScopeV1::Launch => {
                OwnedExecutionTargetV1::launch(operation, uuid(LAUNCH))
            }
            OwnedExecutionRouteScopeV1::Worker => {
                OwnedExecutionTargetV1::worker(operation, uuid(WORKER))
            }
            OwnedExecutionRouteScopeV1::WorkerArm => {
                OwnedExecutionTargetV1::worker_arm(uuid(WORKER), uuid(ARM))
            }
        })
        .collect::<OwnedExecutionChecked<Vec<_>>>()
        .unwrap()
}

#[test]
fn every_member_round_trips_through_its_exact_canonical_route_only() {
    let mut paths = BTreeSet::new();
    for target in targets() {
        let operation = target.operation();
        let path = target.path();
        assert!(paths.insert(path.clone()), "duplicate route {path}");
        assert_eq!(
            OwnedExecutionTargetV1::classify(operation.method(), &path),
            Some(target),
            "{path}"
        );
        let other = if operation.method() == "GET" {
            "POST"
        } else {
            "GET"
        };
        for method in [other, "HEAD", "PUT", "DELETE", "post", ""] {
            assert_eq!(
                OwnedExecutionTargetV1::classify(method, &path),
                None,
                "{method} {path}"
            );
        }
        for variant in [
            format!("{path}/"),
            format!("{path}?after=1"),
            format!("{path}#x"),
            format!("/control{path}"),
            path.replacen("/api/v1/", "/api/", 1),
            path.replacen("/api/v1/owned/", "/api/v1/owned//", 1),
            path.to_uppercase(),
            format!("{path}/extra"),
        ] {
            assert_eq!(
                OwnedExecutionTargetV1::classify(operation.method(), &variant),
                None,
                "{variant}"
            );
        }
        // The axum template and the gateway template name the same route.
        assert_eq!(
            operation.gateway_template(),
            format!("/api/v1{}", operation.router_path())
        );
        assert!(operation.request_limit() <= MAX_OWNED_EXECUTION_REQUEST_BYTES);
        assert!(operation.response_limit() <= MAX_OWNED_EXECUTION_RESPONSE_BYTES);
        assert_eq!(
            operation.request_limit() == 0,
            operation.method() == "GET",
            "only bodyless GET members admit an empty bound: {path}"
        );
    }
    assert_eq!(paths.len(), OwnedBrokerExecutionOperationV1::ALL.len());
}

#[test]
fn identifiers_admit_only_one_canonical_spelling() {
    use OwnedBrokerExecutionOperationV1 as Op;
    let base = |worker: &str| format!("/api/v1/owned/brokers/workers/{worker}/transitions");
    assert!(OwnedExecutionTargetV1::classify("POST", &base(WORKER)).is_some());
    for worker in [
        WORKER.to_uppercase(),
        WORKER.replace('-', ""),
        format!("{{{WORKER}}}"),
        format!("urn:uuid:{WORKER}"),
        "00000000-0000-0000-0000-000000000000".to_owned(),
        "synthetic".to_owned(),
        String::new(),
        "..".to_owned(),
        format!("{WORKER}%2F"),
    ] {
        assert_eq!(
            OwnedExecutionTargetV1::classify("POST", &base(&worker)),
            None,
            "{worker}"
        );
    }
    let arm = format!("/api/v1/owned/brokers/workers/{WORKER}/arms/{ARM}");
    assert_eq!(
        OwnedExecutionTargetV1::classify("GET", &arm).map(|target| target.arm_id()),
        Some(Some(uuid(ARM)))
    );
    assert_eq!(
        OwnedExecutionTargetV1::classify("GET", &arm.to_uppercase()),
        None
    );
    // Nil and mismatched shapes cannot be built either.
    assert_eq!(
        OwnedExecutionTargetV1::worker(Op::WorkerTransition, Uuid::nil()),
        Err(OwnedExecutionErrorCodeV1::InvalidRequest)
    );
    assert_eq!(
        OwnedExecutionTargetV1::broker(Op::WorkerTransition),
        Err(OwnedExecutionErrorCodeV1::InvalidRequest)
    );
    assert_eq!(
        OwnedExecutionTargetV1::launch(Op::WorkerTransition, uuid(LAUNCH)),
        Err(OwnedExecutionErrorCodeV1::InvalidRequest)
    );
    assert_eq!(
        OwnedExecutionTargetV1::worker(Op::ArmRead, uuid(WORKER)),
        Err(OwnedExecutionErrorCodeV1::InvalidRequest)
    );
    assert_eq!(
        OwnedExecutionTargetV1::worker(Op::LaunchMaterial, uuid(WORKER)),
        Err(OwnedExecutionErrorCodeV1::InvalidRequest)
    );
}

#[test]
fn execution_routes_never_overlap_presence_or_legacy_runner_routes() {
    for target in targets() {
        let path = target.path();
        let method = target.operation().method();
        assert_eq!(OwnedBrokerOperationV2::classify(method, &path), None);
        assert!(
            path.starts_with("/api/v1/owned/brokers/"),
            "execution routes stay under the owned broker prefix: {path}"
        );
    }
    for operation in OwnedBrokerOperationV2::ALL {
        assert_eq!(
            OwnedExecutionTargetV1::classify(operation.method(), operation.path()),
            None
        );
    }
    for legacy in [
        format!("/api/v1/workers/{WORKER}/transitions"),
        format!("/api/v1/workers/{WORKER}/arms"),
        "/api/v1/workers/supervised-reservations".to_owned(),
        "/api/v1/control/events".to_owned(),
        "/api/v1/decide".to_owned(),
    ] {
        assert_eq!(OwnedExecutionTargetV1::classify("POST", &legacy), None);
    }
}

#[test]
fn reads_are_the_only_non_mutating_members() {
    use OwnedBrokerExecutionOperationV1 as Op;
    let reads: BTreeSet<_> = Op::ALL
        .into_iter()
        .filter(|operation| !operation.mutating())
        .collect();
    assert_eq!(
        reads,
        BTreeSet::from([
            Op::LaunchInbox,
            Op::StopInbox,
            Op::LaunchMaterial,
            Op::ArmRead,
            Op::EgressRenew,
            Op::RelayRetention,
        ])
    );
}

#[test]
fn error_codes_fix_status_retry_profile_and_closed_prose_together() {
    let mut codes = BTreeSet::new();
    for code in OwnedExecutionErrorCodeV1::ALL {
        assert!(codes.insert(code.code()), "duplicate {code}");
        assert!(code.code().starts_with("owned_execution_"));
        assert_eq!(
            OwnedExecutionErrorCodeV1::from_code(code.code()),
            Some(code)
        );
        assert!(OwnedSupervisionErrorCodeV2::from_code(code.code()).is_none());
        let body = code.body();
        assert_eq!(body["error"]["code"], code.code());
        assert_eq!(body["error"]["profile"], OWNED_EXECUTION_PROFILE_V1);
        assert_eq!(body["error"]["retry_action"], code.retry().retry_action());
        assert!(serde_json::to_vec(&body).unwrap().len() <= MAX_OWNED_EXECUTION_ERROR_BYTES);
        assert!(matches!(code.status(), 400 | 401 | 403 | 404 | 409 | 503));
        assert_eq!(
            classify_execution_failure(code.status(), &body),
            OwnedExecutionRemoteFailureV1::Execution(code)
        );
        assert_eq!(
            classify_execution_failure(if code.status() == 503 { 409 } else { 503 }, &body),
            OwnedExecutionRemoteFailureV1::Unrecognized,
            "a known code with another status is never reinterpreted"
        );
        let mut foreign = body.clone();
        foreign["error"]["profile"] = "broker_supervision_owned_v2".into();
        assert_eq!(
            classify_execution_failure(code.status(), &foreign),
            OwnedExecutionRemoteFailureV1::Unrecognized
        );
    }
    use OwnedExecutionErrorCodeV1 as Code;
    assert_eq!(Code::OperationNotAvailable.status(), 503);
    assert_eq!(
        Code::OperationNotAvailable.retry(),
        OwnedRetryClassV2::WaitForOperator,
        "an unwired member never invites a tight retry loop"
    );
    assert_eq!(
        Code::ExecutionUnavailable.retry(),
        OwnedRetryClassV2::RetrySameOperation
    );
    assert_eq!(
        Code::ResponseWithheld.retry(),
        OwnedRetryClassV2::ReconcileSameOperation
    );
    assert_eq!(Code::NotFound.withheld(true), Code::ResponseWithheld);
    assert_eq!(Code::NotFound.withheld(false), Code::NotFound);
    assert_eq!(
        Code::ResponseUnpublishable.withheld(true),
        Code::ResponseUnpublishable
    );
}

#[test]
fn presence_proof_codes_map_into_the_execution_envelope() {
    for code in OwnedSupervisionErrorCodeV2::ALL {
        let mapped = OwnedExecutionErrorCodeV1::from_supervision(code);
        assert_eq!(mapped.status(), code.status(), "{code}");
        assert_eq!(mapped.retry(), code.retry(), "{code}");
    }
}

#[test]
fn presence_codes_and_gateway_refusals_are_classified_without_reinterpretation() {
    let presence = OwnedSupervisionErrorCodeV2::Forbidden.body();
    assert_eq!(
        classify_execution_failure(403, &presence),
        OwnedExecutionRemoteFailureV1::Unrecognized,
        "a presence code on an execution route is a protocol violation"
    );
    let busy = serde_json::json!({"error": {
        "code": "control_operation_capacity_exhausted",
        "outcome": "not_dispatched",
    }});
    assert_eq!(
        classify_execution_failure(429, &busy),
        OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::GatewayCapacityBusy)
    );
    let unknown = serde_json::json!({"error": {"code": "owned_execution_new_code"}});
    assert_eq!(
        classify_execution_failure(503, &unknown),
        OwnedExecutionRemoteFailureV1::Unrecognized
    );
    assert_eq!(
        classify_execution_failure(503, &serde_json::json!({})),
        OwnedExecutionRemoteFailureV1::Unrecognized
    );
    assert_eq!(
        OwnedExecutionRemoteFailureV1::Unrecognized.retry(),
        OwnedRetryClassV2::Stop
    );
}
