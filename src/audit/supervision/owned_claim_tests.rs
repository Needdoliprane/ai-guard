//! Owned claim chain on the shared development setup (fresh native Store15,
//! execution authority from the native activation F after quiescence). The
//! worker transitions and the first claim run through the owned entries with
//! the presenting broker's proof; the helper steps run through their scoped
//! Store entries. Each call runs under its own read epoch; the owned routes of
//! these steps are not wired yet.
use super::*;
use crate::{
    audit::{
        OwnedRetainedSourceFacts,
        broker_registry::owned_reservation::tests::OwnedReservationSetupForTest,
    },
    broker_registry::{
        BrokerRegistryFailureV1,
        owned_reservation::{
            OwnedReservationRefusalV1 as Refusal, OwnedSupervisedReservationResultV1,
        },
        owned_supervision::OwnedSupervisionErrorCodeV2 as Code,
    },
    human_authority::{OwnedSourceToken, startup::HumanOwnedStartupBundle},
};
use uuid::Uuid;

#[path = "../../../tests/support/relay_admission_fixture.rs"]
#[allow(dead_code)]
mod seed;

fn source_a(bundle: &HumanOwnedStartupBundle) -> OwnedSourceToken {
    let id = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap()
        .source_id;
    bundle.owner.source_token(id).unwrap()
}

/// One scoped Store call under its own read epoch (the 2 s epoch bound is a
/// product deadline, never widened by a test).
fn scoped<T>(
    bundle: &HumanOwnedStartupBundle,
    call: impl FnOnce(&Store, &HumanSourceAccess<'_>) -> T,
) -> T {
    let source = source_a(bundle);
    let store = &bundle.stores[&source.source_id()];
    let epoch = bundle.owner.try_read_epoch().unwrap();
    let access = HumanSourceAccess::read(&epoch, &source).unwrap();
    call(store, &access)
}

fn head(bundle: &HumanOwnedStartupBundle) -> (i64, String) {
    let source = source_a(bundle);
    audit_head(&bundle.stores[&source.source_id()].db.lock().unwrap()).unwrap()
}

/// One owned worker transition presented by the reservation's broker.
fn transition(
    setup: &OwnedReservationSetupForTest,
    worker: &WorkerV1,
    step: WorkerTransitionV1,
) -> WorkerV1 {
    setup
        .transition_for_test(setup.broker.token, &seed::mutation(worker, step))
        .unwrap()
        .unwrap()
        .worker
}

/// Prepare, verified import, creation and the worker arm of the reserved
/// worker, then the exact claim that consumes the arm.
fn armed(
    setup: &OwnedReservationSetupForTest,
    reserved: &OwnedSupervisedReservationResultV1,
    intent_hash: &str,
) -> (ArmedStartClaimV1, WorkerV1) {
    let bundle = setup.native.bundle();
    let mut worker = reserved.admission.worker.clone().unwrap();
    worker = transition(setup, &worker, WorkerTransitionV1::Prepare);
    let import_id = Uuid::new_v4();
    let import = seed::helper_arm(
        &worker,
        intent_hash,
        import_id,
        HelperPurposeV1::Import,
        HelperPermissionV1::Admission {
            receipt: reserved.admission.receipt.clone(),
        },
    );
    let imported = scoped(bundle, |store, access| {
        store.arm_execution_scoped(access, &import)
    })
    .unwrap();
    scoped(bundle, |store, access| {
        store.claim_helper_start_scoped(
            access,
            &seed::helper_claim(&import, &imported.receipt, import_id),
        )
    })
    .unwrap();
    let terminal = scoped(bundle, |store, access| {
        store.observe_helper_scoped(
            access,
            &seed::helper_observation(&import, &imported.receipt, import_id, Some(false), 0, None),
        )
    })
    .unwrap();
    let verify_id = Uuid::new_v4();
    let verify = seed::helper_arm(
        &worker,
        intent_hash,
        verify_id,
        HelperPurposeV1::ImportVerification,
        HelperPermissionV1::ImportVerification {
            import_helper_id: import_id.to_string(),
            import_arm: imported.receipt,
            import_terminal: terminal,
            manifest_digest: worker.launch.workspace_manifest_digest.clone(),
        },
    );
    let verified = scoped(bundle, |store, access| {
        store.arm_execution_scoped(access, &verify)
    })
    .unwrap();
    scoped(bundle, |store, access| {
        store.claim_helper_start_scoped(
            access,
            &seed::helper_claim(&verify, &verified.receipt, verify_id),
        )
    })
    .unwrap();
    scoped(bundle, |store, access| {
        store.observe_helper_scoped(
            access,
            &seed::helper_observation(
                &verify,
                &verified.receipt,
                verify_id,
                Some(false),
                0,
                Some(ImportVerificationReportV1 {
                    import_helper_id: import_id.to_string(),
                    expected_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                    observed_manifest_digest: worker.launch.workspace_manifest_digest.clone(),
                }),
            ),
        )
    })
    .unwrap();
    worker = transition(setup, &worker, WorkerTransitionV1::CreateIssued);
    let mut observed = seed::inspection(&worker);
    observed.container_id = format!("{:064x}", Uuid::new_v4().as_u128());
    worker = transition(
        setup,
        &worker,
        WorkerTransitionV1::Created {
            inspection: observed,
        },
    );
    let mut arm = seed::worker_arm(&worker, intent_hash);
    arm.clock.observed_utc = Some((chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339());
    let armed = scoped(bundle, |store, access| {
        store.arm_execution_scoped(access, &arm)
    })
    .unwrap();
    let claim = ArmedStartClaimV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        emitter_id: Uuid::new_v4().to_string(),
        arm_receipt: armed.receipt,
        clock_check: seed::host_clock(100_000_000_001),
    };
    (claim, worker)
}

#[derive(Clone, Copy, Debug)]
enum Revocation {
    SessionEnded,
    InitiatorWithdrawn,
    GrantRevoked,
    BindingRevoked,
}

fn assert_claim_rereads_the_reservation() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let broker = (
        setup.request.subject.broker_id.clone(),
        setup.request.subject.incarnation_id.clone(),
    );
    let (claim, worker) = armed(&setup, &reserved, &intent);
    let claimed = setup
        .claim_for_test(setup.broker.token, &claim)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.disposition, Some(ClaimDispositionV1::EmitOnce));
    assert_eq!(claimed.worker.state, WorkerStateV1::StartIssued);
    assert_eq!(
        claimed.worker.attempt.start_operation_id.as_deref(),
        Some(claim.operation_id.as_str())
    );

    // Reopen the same union: the claim leads back to the exact receipt.
    setup.native.reopen();
    let bundle = setup.native.bundle();
    let source = source_a(bundle);
    let facts = OwnedRetainedSourceFacts::from_token(&source).unwrap();
    let reread = scoped(bundle, |store, access| {
        store.owned_reservation_by_start_operation(access, &facts, &claim.operation_id)
    })
    .unwrap()
    .unwrap();
    assert_eq!(reread.admission.receipt, reserved.admission.receipt);
    assert_eq!(reread.attribution, reserved.attribution);
    assert!(reread.admission.replayed);
    let store = &bundle.stores[&source.source_id()];
    let db = store.db.lock().unwrap();
    let now = chrono::Utc::now();
    let execution = owned_admission::require_opening_authority(
        &db,
        "A",
        &worker.worker_id,
        &worker.attempt.attempt_id,
        (&broker.0, &broker.1),
        now,
    )
    .unwrap();
    assert_eq!(
        execution.reservation.0.seq,
        reserved.admission.receipt.audit_seq
    );
    assert_eq!(
        execution.reservation.0.hash,
        reserved.admission.receipt.audit_hash
    );
    // A foreign incarnation never inherits the opening authority.
    let foreign = Uuid::new_v4().to_string();
    let error = owned_admission::require_opening_authority(
        &db,
        "A",
        &worker.worker_id,
        &worker.attempt.attempt_id,
        (&broker.0, &foreign),
        now,
    )
    .err()
    .unwrap();
    assert_eq!(
        error.downcast_ref::<BrokerRegistryFailureV1>(),
        Some(&BrokerRegistryFailureV1::PermissionDenied)
    );
    // A start_operation_id without a claim is absent, never another worker.
    assert!(
        owned_admission::execution_by_start_operation(&db, &Uuid::new_v4().to_string())
            .unwrap()
            .is_none()
    );
}

#[test]
fn native_store15_claim_rereads_the_reservation_receipt_after_reopen() {
    assert_claim_rereads_the_reservation();
}

fn assert_revocation_before_first_claim(revocation: Revocation) {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let (claim, _) = armed(&setup, &reserved, &intent);
    setup.revoke_for_test(match revocation {
        Revocation::SessionEnded => 0,
        Revocation::InitiatorWithdrawn => 1,
        Revocation::GrantRevoked => 2,
        Revocation::BindingRevoked => 3,
    });
    let before = head(setup.native.bundle());
    let outcome = setup.claim_for_test(setup.broker.token, &claim);
    match revocation {
        // A closed reservation is a deterministic conflict, never a retry.
        Revocation::SessionEnded | Revocation::InitiatorWithdrawn => {
            assert_eq!(
                outcome.unwrap().unwrap_err(),
                Refusal::StateConflict,
                "{revocation:?}"
            );
        }
        // A revoked broker no longer presents anything.
        Revocation::GrantRevoked | Revocation::BindingRevoked => {
            assert_eq!(outcome.unwrap_err(), Code::Forbidden, "{revocation:?}");
        }
    }
    assert_eq!(head(setup.native.bundle()), before, "{revocation:?}");
}

#[test]
fn native_store15_revoked_session_closes_the_first_claim() {
    assert_revocation_before_first_claim(Revocation::SessionEnded);
}

#[test]
fn native_store15_withdrawn_initiator_closes_the_first_claim() {
    assert_revocation_before_first_claim(Revocation::InitiatorWithdrawn);
}

#[test]
fn native_store15_revoked_grant_closes_the_first_claim() {
    assert_revocation_before_first_claim(Revocation::GrantRevoked);
}

#[test]
fn native_store15_revoked_binding_closes_the_first_claim() {
    assert_revocation_before_first_claim(Revocation::BindingRevoked);
}

/// Presenting broker (M2): another current broker of the same tenant can
/// neither transition nor claim the owned worker, and the unproved scoped
/// claim never claims it; each refusal leaves the audit head unchanged. The
/// attributed broker then claims it.
#[test]
fn native_store15_another_broker_cannot_present_the_owned_worker() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let other = setup.other_broker_for_test();
    let reserved_worker = reserved.admission.worker.clone().unwrap();
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .transition_for_test(
                other,
                &seed::mutation(&reserved_worker, WorkerTransitionV1::Prepare)
            )
            .unwrap()
            .unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(head(setup.native.bundle()), before);

    let (claim, _) = armed(&setup, &reserved, &intent);
    let armed_head = head(setup.native.bundle());
    assert_eq!(
        setup.claim_for_test(other, &claim).unwrap().unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(head(setup.native.bundle()), armed_head);
    let error = scoped(setup.native.bundle(), |store, access| {
        store.claim_armed_start_scoped(access, &claim)
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<BrokerRegistryFailureV1>(),
        Some(&BrokerRegistryFailureV1::PermissionDenied),
        "{error:#}"
    );
    assert_eq!(head(setup.native.bundle()), armed_head);

    let claimed = setup
        .claim_for_test(setup.broker.token, &claim)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.disposition, Some(ClaimDispositionV1::EmitOnce));
    // The exact replay by the attributed broker returns the same receipt.
    let replay = setup
        .claim_for_test(setup.broker.token, &claim)
        .unwrap()
        .unwrap();
    assert_eq!(
        replay.disposition,
        Some(ClaimDispositionV1::AlreadyConsumed)
    );
    assert_eq!(replay.receipt, claimed.receipt);
}
