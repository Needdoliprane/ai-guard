use super::*;
use crate::{
    api::{AuthenticatedReviewRunnerCredential, authenticate_review_runner_fixture},
    control::review_binding::{
        ReviewBindingRevocationReasonV1, ReviewBindingSnapshotV1, RevokeRunnerReviewBindingV1,
    },
    human_authority::{HumanAuthorityFailure, OwnedSourceToken},
};
use rusqlite::TransactionBehavior;
use uuid::Uuid;

fn cleanup(worker: &WorkerV1, error: Option<&str>) -> WorkerMutationV1 {
    WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        transition: WorkerTransitionV1::CleanupResult {
            removed: error.is_none(),
            error: error.map(String::from),
        },
    }
}

fn head(store: &Store) -> (i64, String) {
    audit_head(&store.db.lock().unwrap()).unwrap()
}

fn assert_cleanup_projection(store: &Store, request: &WorkerMutationV1) {
    let WorkerTransitionV1::CleanupResult { removed, error } = &request.transition else {
        panic!("expected a worker cleanup request");
    };
    let mut db = store.db.lock().unwrap();
    let tx = db.transaction().unwrap();
    assert!(Store::check_integrity(&tx).unwrap().valid);
    validate(&tx).unwrap();
    let worker = load_worker(&tx, &request.worker_id).unwrap().unwrap();
    assert_eq!(worker.worker_id, request.worker_id);
    assert_eq!(worker.attempt.attempt_id, request.attempt_id);
    assert_eq!(
        worker.revision,
        request.expected_revision.checked_add(1).unwrap()
    );
    assert_eq!(worker.state, WorkerStateV1::Terminal);
    assert!(!worker.quota_held);
    assert_eq!(worker.cleanup_removed, Some(*removed));
    assert_eq!(worker.cleanup_error.as_deref(), error.as_deref());
}

// Exercise the typed chronological replay itself. The isolated transaction
// discards the changed fixture payload and never publishes a journal repair.
fn replay_refuses(
    store: &Store,
    stored: &StoredEvent,
    edit: impl FnOnce(&mut Event),
    reason: &str,
) {
    let mut db = store.db.lock().unwrap();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let mut event = stored.event.clone();
    edit(&mut event);
    assert_eq!(
        tx.execute(
            "UPDATE events SET payload=?1 WHERE seq=?2",
            params![serde_json::to_string(&event).unwrap(), stored.seq]
        )
        .unwrap(),
        1
    );
    assert!(validate(&tx).unwrap_err().to_string().contains(reason));
    tx.rollback().unwrap();
}

#[test]
fn source15_replays_legacy_and_attributed_cleanup_without_republishing() {
    let mut seeded = None;
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(15, |legacy| {
        let terminal = legacy.finish_usage_worker_for_test(Some(0)).worker;
        let failure = cleanup(&terminal, Some("fixture cleanup unconfirmed"));
        let original = legacy.mutate_worker(&failure).unwrap();
        let retained = legacy.finish_usage_worker_for_test(Some(0)).worker;
        seeded = Some((failure, original, retained));
    });
    let (failure, original, retained) = seeded.unwrap();
    let (mut bundle, private, _) = files.take_startup();
    let stores: BTreeMap<_, _> = std::mem::take(&mut bundle.stores)
        .into_iter()
        .map(|(source, store)| (source, Arc::new(store)))
        .collect();
    let tenant = |name: &str| stores.iter().find(|(_, s)| s.tenant_id() == name).unwrap();
    let (id, store) = tenant("A");
    let (other_id, other_store) = tenant("B");
    let source = bundle.owner.source_token(*id).unwrap();
    let other_source = bundle.owner.source_token(*other_id).unwrap();
    let authenticate = |bearer: &str| {
        authenticate_review_runner_fixture(
            private.clone(),
            bundle.owner.clone(),
            stores
                .values()
                .map(|s| (s.tenant_id().to_owned(), s.clone()))
                .collect(),
            bearer,
        )
        .unwrap()
    };
    let runner = authenticate("synthetic-A-runner");
    let other_runner = authenticate("synthetic-B-runner");
    let success = cleanup(&original.worker, None);
    let discover = |store: &Store, token: &OwnedSourceToken| {
        let epoch = bundle.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, token).unwrap();
        store.modern_discovery_generation(&access).unwrap()
    };
    let generation = discover(store, &source);
    let other_generation = discover(other_store, &other_source);
    // Each invocation receives the real epoch of that request. Journal and
    // projection assertions run outside its lifetime.
    let publish_as = |token: &OwnedSourceToken,
                      credential: &AuthenticatedReviewRunnerCredential,
                      expected: HumanDiscoveryGeneration,
                      request: &WorkerMutationV1| {
        let epoch = bundle.owner.try_read_epoch().unwrap();
        let result = store
            .publish_worker_cleanup_result_scoped(&epoch, token, credential, expected, request);
        if let Err(error) = &result {
            assert!(
                !matches!(
                    error.downcast_ref::<HumanAuthorityFailure>(),
                    Some(HumanAuthorityFailure::EpochExpired)
                ),
                "one cleanup publication exhausted its fresh epoch"
            );
        }
        result
    };
    let publish = |request: &WorkerMutationV1| publish_as(&source, &runner, generation, request);
    let published = {
        assert_cleanup_projection(store, &failure);
        let before = head(store);
        assert_eq!(publish(&failure).unwrap().receipt, original.receipt);
        let legacy_event = load_worker_event(&store.db.lock().unwrap(), &failure.operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(legacy_event.event.data["version"], 1);
        assert!(legacy_event.event.data.get("reporting_runner").is_none());
        assert!(store.mutate_worker(&success).is_err());
        assert!(publish_as(&other_source, &runner, generation, &failure).is_err());
        assert!(publish_as(&source, &other_runner, generation, &failure).is_err());
        assert!(
            generation != other_generation,
            "fixture source B must have different discovery history"
        );
        assert!(
            publish_as(&source, &runner, other_generation, &success)
                .unwrap_err()
                .is::<HumanDiscoveryStale>()
        );
        for bad in [
            cleanup(&retained, None),
            WorkerMutationV1 {
                expected_revision: failure.expected_revision,
                ..success.clone()
            },
            WorkerMutationV1 {
                attempt_id: Uuid::new_v4().to_string(),
                ..success.clone()
            },
            WorkerMutationV1 {
                worker_id: Uuid::new_v4().to_string(),
                ..success.clone()
            },
            WorkerMutationV1 {
                transition: WorkerTransitionV1::Stop,
                ..success.clone()
            },
            WorkerMutationV1 {
                operation_id: failure.operation_id.clone(),
                ..success.clone()
            },
        ] {
            assert!(publish(&bad).is_err());
        }
        assert_eq!(head(store), before);
        assert_cleanup_projection(store, &failure);
        let result = publish(&success).unwrap();
        assert!(result.disposition.is_none());
        assert_eq!(result.receipt.audit_seq, before.0 + 1);
        assert_eq!(
            result.receipt.input_hash,
            content_hash("ai-guard:worker-mutation:v1", &success).unwrap()
        );
        assert_eq!(result.worker.cleanup_removed, Some(true));
        assert_eq!(result.worker.revision, original.worker.revision + 1);
        result
    };

    // Lost reply. Recover from the persisted event in a fresh owned epoch.
    let stored = {
        let after = head(store);
        let replayed = publish(&success).unwrap();
        assert_eq!(replayed.receipt, published.receipt);
        assert_eq!(
            serde_json::to_value(&replayed.worker).unwrap(),
            serde_json::to_value(&published.worker).unwrap()
        );
        assert_eq!(publish(&failure).unwrap().receipt, original.receipt);
        let mut changed = success.clone();
        changed.transition = WorkerTransitionV1::CleanupResult {
            removed: false,
            error: Some("other report".into()),
        };
        assert!(publish(&changed).is_err());
        changed.transition = WorkerTransitionV1::CancelReserved;
        assert!(publish(&changed).is_err());
        assert!(publish(&cleanup(&published.worker, None)).is_err());
        assert_eq!(head(store), after);
        assert_cleanup_projection(store, &success);
        let db = store.db.lock().unwrap();
        assert_eq!(
            supervision::operation_receipt(&db, &success.operation_id).unwrap(),
            Some(published.receipt.clone())
        );
        let snapshot = worker_at(&db, &success.worker_id, published.receipt.audit_seq + 1)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.revision, published.worker.revision);
        let stored = load_worker_event(&db, &success.operation_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.hash, published.receipt.audit_hash);
        assert_eq!(stored.event.id, success.operation_id);
        assert_eq!(stored.event.data["version"], 2);
        assert_eq!(stored.event.data["worker_record"]["version"], 1);
        // This closed decoder is the exact pre-V2 worker reader.
        assert!(serde_json::from_value::<ControlRecord>(stored.event.data.clone()).is_err());
        let reported = &stored.event.data["reporting_runner"];
        assert_eq!(
            reported["owner_incarnation"],
            source.incarnation().to_string()
        );
        assert_eq!(
            reported["binding"]["source_id"],
            source.source_id().to_string()
        );
        assert_eq!(
            reported["binding"]["credential_id"],
            runner.credential_id().to_string()
        );
        stored
    };
    replay_refuses(
        store,
        &stored,
        |event| {
            event.data["reporting_runner"]["binding"]["credential_generation"] =
                json!(runner.credential_generation() + 1);
        },
        "cleanup reporter differs",
    );
    replay_refuses(
        store,
        &stored,
        |event| {
            event.data["reporting_runner"]["owner_incarnation"] = json!(Uuid::new_v4());
        },
        "cleanup reporter differs",
    );
    replay_refuses(
        store,
        &stored,
        |event| {
            event.data = event.data["worker_record"].clone();
        },
        "legacy cleanup after owned adoption",
    );

    // Historical attribution must still replay after an actual later revoke.
    let snapshot: ReviewBindingSnapshotV1 = {
        let db = store.db.lock().unwrap();
        let payload: String = db
            .query_row(
                "SELECT snapshot_json FROM runner_review_bindings WHERE active=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&payload).unwrap()
    };
    {
        let epoch = bundle.owner.try_write_epoch().unwrap();
        store
            .revoke_review_binding(
                &epoch,
                &source,
                &RevokeRunnerReviewBindingV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    operator_delegation_id: Uuid::new_v4().to_string(),
                    binding_id: snapshot.binding.binding_id,
                    expected_revision: snapshot.binding.revision,
                    expected_binding_digest: snapshot.binding_digest,
                    reason: ReviewBindingRevocationReasonV1::OperatorRevoked,
                },
            )
            .unwrap();
    }
    let after_revoke = head(store);
    assert!(publish(&success).is_err());
    assert_eq!(head(store), after_revoke);
    assert_cleanup_projection(store, &success);
}
