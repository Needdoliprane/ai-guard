//! Closed reading of every refusal the owned sink can meet. No exchange is
//! made: the tables feed the classification the sink applies to the bounded
//! answer or to the transport failure.
use super::*;
use crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2 as Code;
use serde_json::json;

fn expected(status: Option<u16>, class: DeliveryClass, reason: DeliveryReason) -> DeliveryRefusal {
    DeliveryRefusal::new(status, class, reason)
}

#[test]
fn every_classified_answer_has_one_delivery_class() {
    use DeliveryClass::{Blocked, Retry, Wait};
    use DeliveryReason::{Stop, Temporary, Unrecognized, WaitForOperator};
    use OwnedRemoteFailureV2 as Failure;
    let owned = |code: Code| (code.status(), Failure::Owned(code));
    let cases = [
        (owned(Code::SupervisionUnavailable), Retry, Temporary),
        (owned(Code::ResponseWithheld), Retry, Temporary),
        ((502, Failure::TransportOutcomeUnknown), Retry, Temporary),
        ((429, Failure::GatewayCapacityBusy), Retry, Temporary),
        ((408, Failure::GatewayNotDispatched), Retry, Temporary),
        (owned(Code::AuditUnavailable), Wait, WaitForOperator),
        (owned(Code::SourceRebuildRequired), Wait, WaitForOperator),
        (owned(Code::ResponseUnpublishable), Wait, WaitForOperator),
        (owned(Code::CredentialAmbiguous), Wait, WaitForOperator),
        ((503, Failure::CoverageUnavailable), Wait, WaitForOperator),
        // Same operator condition as the Store's audit_unavailable, although
        // its shared retry class is a stop.
        ((429, Failure::AuditBudgetExhausted), Wait, WaitForOperator),
        (owned(Code::AuthenticationRequired), Blocked, Stop),
        (owned(Code::Forbidden), Blocked, Stop),
        (owned(Code::InvalidRequest), Blocked, Stop),
        (owned(Code::ProtocolMismatch), Blocked, Stop),
        (owned(Code::IdentityMismatch), Blocked, Stop),
        (owned(Code::OperationConflict), Blocked, Stop),
        (owned(Code::SequenceConflict), Blocked, Stop),
        (owned(Code::ClockUncertain), Blocked, Stop),
        (owned(Code::MigrationRequired), Blocked, Stop),
        ((404, Failure::GatewayRefused), Blocked, Stop),
        ((503, Failure::Unrecognized), Blocked, Unrecognized),
    ];
    assert_eq!(
        cases.len(),
        Code::ALL.len() + 7,
        "every owned code is listed"
    );
    for ((status, failure), class, reason) in cases {
        assert_eq!(
            refusal(status, failure),
            expected(Some(status), class, reason),
            "{failure:?}"
        );
    }
}

#[test]
fn answers_are_parsed_only_from_their_closed_envelope() {
    use DeliveryClass::{Blocked, Wait};
    use DeliveryReason::{Stop, Unrecognized, WaitForOperator};
    let read = |status: u16, body: Value| refusal(status, classify_remote_failure(status, &body));
    // The control plane's own envelope, as the gate publishes it.
    for code in Code::ALL {
        let class = match code.retry() {
            OwnedRetryClassV2::RetrySameOperation | OwnedRetryClassV2::ReconcileSameOperation => {
                DeliveryClass::Retry
            }
            OwnedRetryClassV2::WaitForOperator => Wait,
            OwnedRetryClassV2::Stop => Blocked,
        };
        assert_eq!(read(code.status(), code.body()).class(), class, "{code:?}");
    }
    assert_eq!(
        read(
            429,
            json!({"error":{"code":"audit_write_budget_exhausted","retry_action":"contact_operator"}})
        ),
        expected(Some(429), Wait, WaitForOperator)
    );
    // A known code under another status, an unknown named 503 and a body
    // without an envelope are never trusted as a temporary refusal.
    let mut mismatched = Code::SupervisionUnavailable.body();
    mismatched["error"]["profile"] = json!("another_profile");
    for (status, body) in [
        (503, mismatched),
        (500, Code::SupervisionUnavailable.body()),
        (
            503,
            json!({"error":{"code":"unexpected_unavailable","retry_action":"retry_same_operation"}}),
        ),
        (503, json!({"message":"unavailable"})),
    ] {
        assert_eq!(
            read(status, body),
            expected(Some(status), Blocked, Unrecognized)
        );
    }
    assert_eq!(
        read(403, Code::Forbidden.body()),
        expected(Some(403), Blocked, Stop)
    );
}

#[test]
fn a_transport_failure_is_an_unknown_outcome_except_a_local_target_defect() {
    for failure in [PresenceError::Transport, PresenceError::Protocol] {
        assert_eq!(
            transport_refusal(failure),
            expected(
                None,
                DeliveryClass::Retry,
                DeliveryReason::TransportUnavailable
            )
        );
    }
    assert_eq!(
        transport_refusal(PresenceError::InvalidConfig),
        expected(None, DeliveryClass::Blocked, DeliveryReason::LocalContract)
    );
}
