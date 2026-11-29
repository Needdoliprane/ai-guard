//! The recorded origin of a durable cancellation (decisions H1/T7 and D4 of
//! 29 November 2026), on a real journal and writer actor. The recording path
//! sets the origin; a replay must repeat it exactly, so a cancellation made
//! by the trusted local control is never recorded, nor replayed, as a human
//! STOP, whatever command identifier its caller chose.
use super::status_projection_tests::accepted;
use super::tests::private_journal;
use super::*;
use crate::broker::lifecycle::{CancelOriginV1, LocalCommandV1};

async fn origin_of(
    writer: &WriterClient,
    operation: Uuid,
    command: Uuid,
) -> Option<CancelOriginV1> {
    writer
        .load(operation)
        .await
        .unwrap()
        .unwrap()
        .broker_checkpoint_v3()
        .expect("a cancellation is a lifecycle command")
        .commands()
        .iter()
        .find(|recorded| recorded.command_id() == command)
        .and_then(|recorded| recorded.origin().copied())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_cancellation_is_never_recorded_or_replayed_as_a_human_stop() {
    let (_root, journal) = private_journal();
    let operation = accepted(&journal).operation_id();
    let writer = WriterClient::start(journal, 8, Duration::from_secs(10)).unwrap();
    let stops = writer.stops();
    let local = CancelOriginV1::TrustedControlLocal { local_uid: 4242 };
    let human = CancelOriginV1::HumanStop {
        stop_operation_id: Uuid::new_v4(),
    };
    // A local operator may choose any command identifier, including the one
    // a human STOP would derive: the recorded origin is still its own.
    let command = Uuid::new_v4();
    let cancel = |origin: Option<CancelOriginV1>| {
        let input = CancelInputV1::new(operation, command).unwrap();
        match origin {
            Some(origin) => input.with_origin(origin),
            None => input,
        }
    };
    let first = stops
        .append_cancel(cancel(Some(local)))
        .await
        .map_err(|failure| failure.error())
        .unwrap();
    assert_eq!(first.origin(), Some(&local));
    assert_eq!(origin_of(&writer, operation, command).await, Some(local));
    for (other, context) in [
        (Some(human), "as a human STOP"),
        (None, "as an anonymous historical cancellation"),
    ] {
        let failure = stops.append_cancel(cancel(other)).await.unwrap_err();
        assert_eq!(
            failure.error(),
            JournalError::Conflict,
            "the same command is never replayed {context}"
        );
    }
    // The exact local replay is the same durable cancellation, and the
    // confirmed projection a replay answers from carries its origin.
    let replay = stops
        .append_cancel(cancel(Some(local)))
        .await
        .map_err(|failure| failure.error())
        .unwrap();
    assert_eq!(replay.origin(), Some(&local));
    assert_eq!(origin_of(&writer, operation, command).await, Some(local));
    let projection = stops
        .cancel_stop_projection(operation, command)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(projection.origin(), Some(&local));
    // A human STOP keeps its own origin under its own command.
    let human_command = Uuid::new_v4();
    stops
        .append_cancel(
            CancelInputV1::new(operation, human_command)
                .unwrap()
                .with_origin(human),
        )
        .await
        .map_err(|failure| failure.error())
        .unwrap();
    assert_eq!(
        origin_of(&writer, operation, human_command).await,
        Some(human)
    );
    assert_eq!(human.provenance(), "observed");
    assert_eq!(local.provenance(), "declared");
}

#[test]
fn an_origin_belongs_only_to_a_well_formed_cancellation() {
    let operation = Uuid::new_v4();
    let intent_hash = "a".repeat(64);
    // A historical cancellation writes no origin field at all.
    let historical = LocalCommandV1::cancel(operation, &intent_hash, Uuid::new_v4(), None).unwrap();
    assert!(
        serde_json::to_value(&historical)
            .unwrap()
            .get("origin")
            .is_none()
    );
    let local = LocalCommandV1::cancel(
        operation,
        &intent_hash,
        Uuid::new_v4(),
        Some(CancelOriginV1::TrustedControlLocal { local_uid: 1 }),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(&local).unwrap()["origin"],
        serde_json::json!({"kind": "trusted_control_local", "local_uid": 1})
    );
    // A human STOP names its operation.
    assert!(
        LocalCommandV1::cancel(
            operation,
            &intent_hash,
            Uuid::new_v4(),
            Some(CancelOriginV1::HumanStop {
                stop_operation_id: Uuid::nil(),
            }),
        )
        .is_err()
    );
    // The origin is part of the command's input hash.
    let command = Uuid::new_v4();
    let as_local = LocalCommandV1::cancel(
        operation,
        &intent_hash,
        command,
        Some(CancelOriginV1::TrustedControlLocal { local_uid: 1 }),
    )
    .unwrap();
    let as_human = LocalCommandV1::cancel(
        operation,
        &intent_hash,
        command,
        Some(CancelOriginV1::HumanStop {
            stop_operation_id: Uuid::new_v4(),
        }),
    )
    .unwrap();
    assert_ne!(as_local.input_hash(), as_human.input_hash());
}
