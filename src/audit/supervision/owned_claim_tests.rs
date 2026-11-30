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
        broker_registry::owned_reservation::{
            FAIL_REVOKED_SETTLEMENT, OwnedSettlementDiagnosticV1,
            tests::{
                OwnedReservationSetupForTest, REINCARNATED_BEARER, ROTATED_BEARER, Revocation,
                engaged_subject, recorded, request as owned_request, reserve, settlement,
            },
        },
    },
    broker_registry::{
        BrokerRegistryFailureV1,
        owned_reservation::{
            OwnedReservationRefusalV1 as Refusal, OwnedSettlementEvidenceV1,
            OwnedSettlementPresenterV1, OwnedSettlementProvenanceV1, OwnedSettlementRequestV1,
            OwnedSupervisedReservationResultV1,
        },
        owned_supervision::OwnedSupervisionErrorCodeV2 as Code,
    },
    control::{ControlFailure, QuotaPolicyV1},
    human_authority::{OwnedSourceToken, startup::HumanOwnedStartupBundle},
    identity::{HumanCapabilityV1, PrincipalRefV1},
    policy::Policy,
    relay::RelayEndpointV1,
    workload::{WorkloadBindingIssueV1, WorkloadSubjectV1},
};
use uuid::Uuid;

// The included fixture (`seed`) names these, and `Policy`, `RelayEndpointV1`,
// `WorkloadBindingIssueV1` and `WorkloadSubjectV1` above, through
// `use super::*`.
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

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
    let mut worker = create_issued(setup, reserved, intent_hash);
    let mut observed = seed::inspection(&worker);
    observed.container_id = format!("{:064x}", Uuid::new_v4().as_u128());
    worker = transition(
        setup,
        &worker,
        WorkerTransitionV1::Created {
            inspection: observed,
        },
    );
    let bundle = setup.native.bundle();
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

/// Prepare, verified import and the durable CreateIssued of the reserved
/// worker.
fn create_issued(
    setup: &OwnedReservationSetupForTest,
    reserved: &OwnedSupervisedReservationResultV1,
    intent_hash: &str,
) -> WorkerV1 {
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
    transition(setup, &worker, WorkerTransitionV1::CreateIssued)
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
        None,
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
        None,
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
    setup.revoke_for_test(revocation);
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

/// H2: a worker whose start was never claimed releases its quota after a
/// restart. CreateIssued, then the restart (the new incarnation's execution
/// authority is not live yet), then the broker's settlement, and the native
/// activation of the new incarnation finds the Store quiescent.
#[test]
fn native_store15_settlement_after_restart_lets_native_activation_succeed() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let issued = create_issued(&setup, &reserved, &intent);
    assert!(issued.attempt.create_operation_id.is_some());
    setup.native.reopen();
    // A creating step needs the live authority of the new incarnation.
    assert_eq!(
        setup
            .transition_for_test(
                setup.broker.token,
                &seed::mutation(&issued, WorkerTransitionV1::Prepare)
            )
            .unwrap()
            .unwrap_err(),
        Refusal::SupervisionInactive
    );
    let request = settlement(&issued, OwnedSettlementEvidenceV1::Removed);
    let settled = setup
        .settle_for_test(setup.broker.token, &request)
        .unwrap()
        .unwrap();
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);
    assert_eq!(settled.worker.revision, issued.revision + 1);
    assert_eq!(settled.disposition, None);
    // The exact replay returns the same receipt without a new event.
    let after = head(setup.native.bundle());
    let replay = setup
        .settle_for_test(setup.broker.token, &request)
        .unwrap()
        .unwrap();
    assert_eq!(replay.receipt, settled.receipt);
    assert_eq!(head(setup.native.bundle()), after);
    // Another payload under the same operation is a conflict.
    let mut divergent = request.clone();
    divergent.evidence = OwnedSettlementEvidenceV1::Absent;
    assert_eq!(
        setup
            .settle_for_test(setup.broker.token, &divergent)
            .unwrap()
            .unwrap_err(),
        Refusal::OperationConflict
    );
    assert_eq!(head(setup.native.bundle()), after);
    setup.native.activate();
    // The settlement replays at the next open.
    setup.native.reopen();
    assert_eq!(
        setup
            .settle_for_test(setup.broker.token, &request)
            .unwrap()
            .unwrap()
            .receipt,
        settled.receipt
    );
}

/// H2 refusals, each with the audit head unchanged: another broker, removal
/// evidence before any creation, a claimed start and a settled worker.
#[test]
fn native_store15_settlement_refuses_other_brokers_claimed_and_settled_workers() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let token = setup.broker.token;
    let other = setup.other_broker_for_test();
    let reserved_worker = reserved.admission.worker.clone().unwrap();
    let before = head(setup.native.bundle());
    let absent = settlement(&reserved_worker, OwnedSettlementEvidenceV1::Absent);
    assert_eq!(
        setup.settle_for_test(other, &absent).unwrap().unwrap_err(),
        Refusal::Forbidden
    );
    let removed = settlement(&reserved_worker, OwnedSettlementEvidenceV1::Removed);
    assert_eq!(
        setup.settle_for_test(token, &removed).unwrap().unwrap_err(),
        Refusal::InvalidRequest
    );
    assert_eq!(head(setup.native.bundle()), before);

    let (claim, _) = armed(&setup, &reserved, &intent);
    let claimed = setup.claim_for_test(token, &claim).unwrap().unwrap();
    let started = head(setup.native.bundle());
    assert_eq!(
        setup
            .settle_for_test(
                token,
                &settlement(&claimed.worker, OwnedSettlementEvidenceV1::Absent)
            )
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), started);

    // A second reservation, settled from Reserved, then settled again.
    let admission = setup
        .native
        .seed_decision(&setup.broker.grant.authorities[0].authority_id);
    setup
        .native
        .session_grant(&admission.launch.session_id, 1, true);
    let second = owned_request(setup.request.subject.clone(), admission);
    let reserved = setup.reserve_for_test(&second);
    let worker = reserved.admission.worker.unwrap();
    let settled = setup
        .settle_for_test(
            token,
            &settlement(&worker, OwnedSettlementEvidenceV1::Absent),
        )
        .unwrap()
        .unwrap();
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    let terminal = head(setup.native.bundle());
    assert_eq!(
        setup
            .settle_for_test(
                token,
                &settlement(&settled.worker, OwnedSettlementEvidenceV1::Absent)
            )
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), terminal);
}

/// M1: a rotated binding of the reservation's incarnation (same credential,
/// new bearer, binding revision 2) keeps the reservation replayable and the
/// worker claimable with the current grant.
#[test]
fn native_store15_rotated_binding_keeps_the_reservation_claimable() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let (claim, _) = armed(&setup, &reserved, &intent);
    setup.rotate_for_test(ROTATED_BEARER);
    let before = head(setup.native.bundle());
    // The replaced digest is no longer bound: no broker is authenticated.
    assert_eq!(
        setup
            .claim_for_test(setup.broker.token, &claim)
            .unwrap_err(),
        Code::AuthenticationRequired
    );
    assert_eq!(head(setup.native.bundle()), before);
    let claimed = setup
        .claim_for_test(ROTATED_BEARER, &claim)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.disposition, Some(ClaimDispositionV1::EmitOnce));
    assert_eq!(claimed.worker.state, WorkerStateV1::StartIssued);
}

/// M1: a later grant of the same broker is a new incarnation (the registry
/// refuses a reused one). It never takes the worker over: neither its claim
/// nor its settlement is admitted, and the earlier incarnation's bearer no
/// longer authenticates; the audit head is unchanged.
#[test]
fn native_store15_new_incarnation_never_takes_the_worker_over() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let (claim, worker) = armed(&setup, &reserved, &intent);
    let later = setup.reincarnate_for_test(REINCARNATED_BEARER);
    assert_ne!(
        later.grant.incarnation_id,
        setup.broker.grant.incarnation_id
    );
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .claim_for_test(REINCARNATED_BEARER, &claim)
            .unwrap()
            .unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(
        setup
            .settle_for_test(
                REINCARNATED_BEARER,
                &settlement(&worker, OwnedSettlementEvidenceV1::Removed),
            )
            .unwrap()
            .unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(
        setup
            .claim_for_test(setup.broker.token, &claim)
            .unwrap_err(),
        Code::Forbidden
    );
    assert_eq!(head(setup.native.bundle()), before);
}

/// Refusals of the owned worker transition (std M3), each with the audit head
/// unchanged: a worker of another rail, a start claim through the transition
/// entry, a stale attribution, a source format outside the owned rail and a
/// creating step without the live execution authority.
#[test]
fn native_store15_owned_transition_refusals_leave_the_head_unchanged() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let token = setup.broker.token;
    let authority = setup.broker.grant.authorities[0].authority_id.clone();
    let prepare = |worker: &WorkerV1| seed::mutation(worker, WorkerTransitionV1::Prepare);

    // A worker of another rail: the general scoped admission of this source.
    let foreign = owned_request(
        setup.request.subject.clone(),
        setup.native.seed_decision(&authority),
    )
    .admission;
    let policy = Policy::default();
    let decision = crate::policy::evaluate(&policy, &foreign.admission.decision_request);
    let foreign = scoped(setup.native.bundle(), |store, access| {
        store.admit_supervised_scoped(
            access,
            &foreign,
            &policy,
            decision,
            Value::Null,
            &QuotaPolicyV1::default(),
        )
    })
    .unwrap()
    .worker
    .unwrap();
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .transition_for_test(token, &prepare(&foreign))
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), before);

    // The start claim stays exclusive to the armed claim.
    let (_, created) = armed(&setup, &reserved, &intent);
    let armed_head = head(setup.native.bundle());
    let start = seed::mutation(
        &created,
        WorkerTransitionV1::StartClaim {
            emitter_id: Uuid::new_v4().to_string(),
        },
    );
    assert_eq!(
        setup
            .transition_for_test(token, &start)
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), armed_head);

    // A stale attribution: the second reservation's Session grant ended.
    let admission = setup.native.seed_decision(&authority);
    let session = admission.launch.session_id.clone();
    setup.native.session_grant(&session, 1, true);
    let second = setup
        .reserve_for_test(&owned_request(setup.request.subject.clone(), admission))
        .admission
        .worker
        .unwrap();
    setup.native.session_grant(&session, 2, false);
    let stale = head(setup.native.bundle());
    assert_eq!(
        setup
            .transition_for_test(token, &prepare(&second))
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), stale);

    // A physical format outside the owned rail, inside a transaction that
    // rolls back: the owned step body refuses it before any read.
    let error = scoped(setup.native.bundle(), |store, access| {
        let mut db = store.db.lock().unwrap();
        let tx = store
            .begin_checked_scoped(&mut db, access, StoreOperationClass::Business)
            .unwrap();
        tx.pragma_update(None, "user_version", 14).unwrap();
        store
            .mutate_owned_worker_in(
                &tx,
                &prepare(&second),
                &reserved.attribution,
                chrono::Utc::now(),
                None,
            )
            .unwrap_err()
    });
    assert_eq!(
        error.downcast_ref::<ControlFailure>(),
        Some(&ControlFailure::MigrationRequired),
        "{error:#}"
    );
    assert_eq!(head(setup.native.bundle()), stale);

    // After a restart the new incarnation's execution authority is not live.
    setup.native.reopen();
    let reopened = head(setup.native.bundle());
    assert_eq!(
        setup
            .transition_for_test(token, &prepare(&second))
            .unwrap()
            .unwrap_err(),
        Refusal::SupervisionInactive
    );
    assert_eq!(head(setup.native.bundle()), reopened);
}

/// H2: a worker reserved but never prepared under an inactive execution
/// authority (after a restart) is settled by its broker incarnation, which
/// replaces the authority-only `CancelReserved`; the new incarnation's native
/// activation then succeeds.
#[test]
fn native_store15_reserved_worker_settles_after_restart() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker = reserved.admission.worker.clone().unwrap();
    setup.native.reopen();
    let cancel = seed::mutation(&worker, WorkerTransitionV1::CancelReserved);
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .transition_for_test(setup.broker.token, &cancel)
            .unwrap()
            .unwrap_err(),
        Refusal::SupervisionInactive
    );
    assert_eq!(head(setup.native.bundle()), before);
    let settled = setup
        .settle_for_test(
            setup.broker.token,
            &settlement(&worker, OwnedSettlementEvidenceV1::Absent),
        )
        .unwrap()
        .unwrap();
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);
    setup.native.activate();
}

/// The event sequence of the latest worker mutation of `worker_id` in tenant A
/// (whether recorded as a supervision record or as a worker transition).
fn latest_worker_mutation_seq(setup: &OwnedReservationSetupForTest, worker_id: &str) -> i64 {
    let db = setup.native.store("A").db.lock().unwrap();
    db.query_row(
        "SELECT event_seq FROM worker_mutations
         WHERE worker_id=?1 ORDER BY event_seq DESC LIMIT 1",
        [worker_id],
        |row| row.get(0),
    )
    .unwrap()
}

/// The latest supervision record of `worker_id` in tenant A.
fn latest_record(setup: &OwnedReservationSetupForTest, worker_id: &str) -> (i64, Record) {
    let db = setup.native.store("A").db.lock().unwrap();
    let (seq, payload): (i64, String) = db
        .query_row(
            "SELECT e.seq,e.payload FROM worker_mutations m JOIN events e ON e.seq=m.event_seq
             WHERE m.worker_id=?1 ORDER BY m.event_seq DESC LIMIT 1",
            [worker_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let event: crate::model::Event = serde_json::from_str(&payload).unwrap();
    (seq, admission_codec::record_from(&event.data).unwrap())
}

/// d: revoking the broker settles, right after the revocation commits, its
/// never-claimed reserved worker (declared by the revocation, `absent`
/// evidence) and leaves a prepared worker held; both survive a reopen.
#[test]
fn native_store15_revocation_settles_reserved_workers_only() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let authority = setup.broker.grant.authorities[0].authority_id.clone();
    let admission = setup.native.seed_decision(&authority);
    setup
        .native
        .session_grant(&admission.launch.session_id, 1, true);
    let second = setup
        .reserve_for_test(&owned_request(setup.request.subject.clone(), admission))
        .admission
        .worker
        .unwrap();
    let prepared = transition(&setup, &second, WorkerTransitionV1::Prepare);
    setup.revoke_for_test(Revocation::GrantRevoked);

    let worker_id = reserved
        .admission
        .worker
        .as_ref()
        .unwrap()
        .worker_id
        .clone();
    let (settlement_seq, record) = latest_record(&setup, &worker_id);
    let Input::OwnedSettlement(settled) = &record.input else {
        panic!("the reserved worker's latest record is not its settlement");
    };
    let (revoke_operation, revoke_seq): (String, i64) = setup
        .native
        .store("A")
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT operation_id,event_seq FROM broker_registry_operations
             WHERE broker_id=?1 ORDER BY event_seq DESC LIMIT 1",
            [&setup.broker.grant.broker_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        settled.presenter,
        OwnedSettlementPresenterV1::Revocation {
            operation_id: revoke_operation,
            event_seq: revoke_seq,
        }
    );
    assert!(revoke_seq < settlement_seq);
    assert_eq!(settled.request.evidence, OwnedSettlementEvidenceV1::Absent);
    assert_eq!(
        settled.request.provenance,
        OwnedSettlementProvenanceV1::Declared
    );
    let check = |setup: &OwnedReservationSetupForTest| {
        let db = setup.native.store("A").db.lock().unwrap();
        let settled = load_worker(&db, &worker_id).unwrap().unwrap();
        assert_eq!(settled.state, WorkerStateV1::Cancelled);
        assert!(!settled.quota_held);
        let held = load_worker(&db, &prepared.worker_id).unwrap().unwrap();
        assert_eq!(held.state, WorkerStateV1::Preparing);
        assert!(held.quota_held);
    };
    check(&setup);
    setup.native.reopen();
    check(&setup);
}

/// d: a settlement failure after the revocation committed never blocks it.
/// The revocation is durable, the reserved worker stays held and the failure
/// is a typed diagnostic; the startup catch-up of the next opening settles
/// the worker, presented by that revocation, and repeating the catch-up over
/// two more openings adds nothing.
#[test]
fn native_store15_settlement_failure_never_blocks_the_revocation() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker_id = reserved
        .admission
        .worker
        .as_ref()
        .unwrap()
        .worker_id
        .clone();
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(true));
    let outcome = setup.revoke_settling_for_test();
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(false));
    assert_eq!(
        outcome.settlement,
        Err(OwnedSettlementDiagnosticV1 {
            code: Code::SupervisionUnavailable
        })
    );
    assert!(outcome.revocation.broker.revoked);
    assert!(!outcome.revocation.replayed);
    let state = |setup: &OwnedReservationSetupForTest| {
        let db = setup.native.store("A").db.lock().unwrap();
        load_worker(&db, &worker_id).unwrap().unwrap()
    };
    let held = state(&setup);
    assert_eq!(held.state, WorkerStateV1::Reserved);
    assert!(held.quota_held);

    setup.native.reopen();
    assert!(state(&setup).quota_held);
    setup.native.activate();
    let settled = state(&setup);
    assert_eq!(settled.state, WorkerStateV1::Cancelled);
    assert!(!settled.quota_held);
    let (settlement_seq, record) = latest_record(&setup, &worker_id);
    let Input::OwnedSettlement(recorded) = &record.input else {
        panic!("the reserved worker's latest record is not its settlement");
    };
    assert_eq!(
        recorded.presenter,
        OwnedSettlementPresenterV1::Revocation {
            operation_id: outcome.revocation.receipt.operation_id.clone(),
            event_seq: outcome.revocation.receipt.audit_seq,
        }
    );
    for _ in 0..2 {
        setup.native.reopen();
        setup.native.activate();
        assert_eq!(latest_record(&setup, &worker_id).0, settlement_seq);
        assert_eq!(state(&setup).revision, settled.revision);
    }
}

/// The event kind at `seq` in tenant A.
fn kind_at(setup: &OwnedReservationSetupForTest, seq: i64) -> String {
    let db = setup.native.store("A").db.lock().unwrap();
    db.query_row("SELECT kind FROM events WHERE seq=?1", [seq], |row| {
        row.get(0)
    })
    .unwrap()
}

/// G11 (a): a revoked broker with one never-started reserved worker whose
/// settlement failed at the revocation: the next startup settles it in one
/// event before the native activation, whose outcome is `Activated` with the
/// event right after it.
#[test]
fn native_store15_startup_settles_a_revoked_reserved_worker_then_activates() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker_id = reserved.admission.worker.clone().unwrap().worker_id;
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(true));
    let outcome = setup.revoke_settling_for_test();
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(false));
    assert_eq!(
        outcome.settlement,
        Err(OwnedSettlementDiagnosticV1 {
            code: Code::SupervisionUnavailable
        })
    );
    setup.native.reopen();
    let before = head(setup.native.bundle());
    let source = setup.native.source("A").source_id();
    let outcomes = setup
        .native
        .bundle()
        .activate_native_execution_outcomes()
        .unwrap();
    let settlement_seq = before.0 + 1;
    assert_eq!(
        outcomes[&source],
        Ok(
            crate::audit::fresh_tenant::NativeActivationOutcomeV1::Activated {
                seq: settlement_seq + 1
            }
        )
    );
    assert_eq!(head(setup.native.bundle()).0, settlement_seq + 1);
    let (seq, record) = latest_record(&setup, &worker_id);
    assert_eq!(seq, settlement_seq);
    let Input::OwnedSettlement(recorded) = &record.input else {
        panic!("the reserved worker's latest record is not its settlement");
    };
    assert_eq!(
        recorded.presenter,
        OwnedSettlementPresenterV1::Revocation {
            operation_id: outcome.revocation.receipt.operation_id.clone(),
            event_seq: outcome.revocation.receipt.audit_seq,
        }
    );
    assert_eq!(
        kind_at(&setup, settlement_seq + 1),
        crate::audit::fresh_tenant::native_activation::ACTIVATION_KIND
    );
    let db = setup.native.store("A").db.lock().unwrap();
    let settled = load_worker(&db, &worker_id).unwrap().unwrap();
    assert_eq!(settled.state, WorkerStateV1::Cancelled);
    assert!(!settled.quota_held);
}

/// How the worker of a revoked broker went past its reservation.
#[derive(Clone, Copy, Debug)]
enum Started {
    /// Its start was claimed.
    StartIssued,
    /// Its runtime state became unknown before any creation.
    InDoubt,
}

/// G11 (b): a revoked broker whose worker is `StartIssued` or `InDoubt`: the
/// startup never settles it, the activation answers the NotQuiescent
/// diagnostic, the audit head is unchanged and the worker keeps its quota.
fn assert_startup_never_settles(started: Started) {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker = match started {
        Started::StartIssued => {
            let intent = setup.request.admission.intent_hash.clone();
            let (claim, _) = armed(&setup, &reserved, &intent);
            setup
                .claim_for_test(setup.broker.token, &claim)
                .unwrap()
                .unwrap()
                .worker
        }
        Started::InDoubt => transition(
            &setup,
            reserved.admission.worker.as_ref().unwrap(),
            WorkerTransitionV1::Unknown {
                reason: "synthetic runtime state unknown".into(),
            },
        ),
    };
    let expected = match started {
        Started::StartIssued => WorkerStateV1::StartIssued,
        Started::InDoubt => WorkerStateV1::InDoubt,
    };
    assert_eq!(worker.state, expected, "{started:?}");
    setup.revoke_for_test(Revocation::GrantRevoked);
    let last_seq = latest_worker_mutation_seq(&setup, &worker.worker_id);
    setup.native.reopen();
    let before = head(setup.native.bundle());
    let diagnostics = setup.native.bundle().activate_native_execution().unwrap();
    assert_eq!(
        diagnostics,
        vec![
            "native execution authority of tenant A: not activated: an earlier execution \
             may be outstanding; reconcile it (observation, cleanup, terminal, settlement), \
             then restart the gateway"
                .to_owned()
        ],
        "{started:?}"
    );
    assert_eq!(head(setup.native.bundle()), before, "{started:?}");
    assert_eq!(
        latest_worker_mutation_seq(&setup, &worker.worker_id),
        last_seq,
        "{started:?}"
    );
    let db = setup.native.store("A").db.lock().unwrap();
    let held = load_worker(&db, &worker.worker_id).unwrap().unwrap();
    assert_eq!(held.state, expected, "{started:?}");
    assert!(held.quota_held, "{started:?}");
}

#[test]
fn native_store15_startup_never_settles_a_started_worker_of_a_revoked_broker() {
    assert_startup_never_settles(Started::StartIssued);
}

#[test]
fn native_store15_startup_never_settles_an_in_doubt_worker_of_a_revoked_broker() {
    assert_startup_never_settles(Started::InDoubt);
}

/// G11 (c): with nothing to settle the catch-up writes nothing: no event and
/// no head change, for a current broker's reserved worker and again once a
/// revoked broker's worker is already settled.
#[test]
fn native_store15_catch_up_with_nothing_to_settle_writes_nothing() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker_id = reserved.admission.worker.clone().unwrap().worker_id;
    let catch_up = |setup: &OwnedReservationSetupForTest| {
        let source = setup.native.source("A");
        let epoch = setup.native.bundle().owner.try_write_epoch().unwrap();
        setup
            .native
            .store("A")
            .owned_settle_revoked_reservations(&epoch, &source)
    };
    let current = head(setup.native.bundle());
    assert_eq!(catch_up(&setup), Ok(0));
    assert_eq!(head(setup.native.bundle()), current);
    let outcome = setup.revoke_settling_for_test();
    assert_eq!(outcome.settlement, Ok(1));
    let (settlement_seq, _) = latest_record(&setup, &worker_id);
    let settled = head(setup.native.bundle());
    assert_eq!(settled.0, settlement_seq);
    assert_eq!(catch_up(&setup), Ok(0));
    assert_eq!(head(setup.native.bundle()), settled);
}

/// An operator settlement request: the evidence is declared.
fn declared(worker: &WorkerV1, evidence: OwnedSettlementEvidenceV1) -> OwnedSettlementRequestV1 {
    let mut request = settlement(worker, evidence);
    request.provenance = OwnedSettlementProvenanceV1::Declared;
    request
}

/// The worker `worker_id` of tenant A as stored.
fn stored_worker(setup: &OwnedReservationSetupForTest, worker_id: &str) -> WorkerV1 {
    let db = setup.native.store("A").db.lock().unwrap();
    load_worker(&db, worker_id).unwrap().unwrap()
}

/// 1c: a nominative operator settles a revoked broker's worker that may hold
/// a runtime object, only while holding `SettleExecution` and once the
/// attributed incarnation can no longer present; without the capability, or
/// as an OIDC identity, it is refused with the head unchanged. The next
/// activation succeeds.
#[test]
fn native_store15_operator_settles_a_revoked_brokers_worker() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let issued = create_issued(&setup, &reserved, &intent);
    let request = declared(&issued, OwnedSettlementEvidenceV1::Removed);
    let operator = setup.native.initiator.clone();
    setup.native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    // The current incarnation settles its own workers.
    let current = head(setup.native.bundle());
    assert_eq!(
        setup
            .operator_settle_for_test(&operator, &request)
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), current);

    setup.revoke_for_test(Revocation::GrantRevoked);
    // A worker that may hold a runtime object stays held at revocation.
    let held = stored_worker(&setup, &issued.worker_id);
    assert_eq!(held.state, WorkerStateV1::Preparing);
    assert!(held.quota_held);

    // Without the capability: PermissionDenied, answered as Forbidden.
    setup
        .native
        .set_capabilities(3, &[HumanCapabilityV1::LaunchSession]);
    let revoked = head(setup.native.bundle());
    assert_eq!(
        setup
            .operator_settle_for_test(&operator, &request)
            .unwrap()
            .unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(head(setup.native.bundle()), revoked);
    {
        let db = setup.native.store("A").db.lock().unwrap();
        let error = owned_admission::require_operator(&db, "A", &operator).unwrap_err();
        assert_eq!(
            error.downcast_ref::<BrokerRegistryFailureV1>(),
            Some(&BrokerRegistryFailureV1::PermissionDenied)
        );
    }
    // An OIDC identity is refused fail-closed.
    let oidc = PrincipalRefV1::HumanOidc {
        issuer: "https://issuer.example.test".into(),
        subject: "synthetic-operator".into(),
    };
    assert_eq!(
        setup
            .operator_settle_for_test(&oidc, &request)
            .unwrap()
            .unwrap_err(),
        Refusal::Forbidden
    );
    assert_eq!(head(setup.native.bundle()), revoked);

    setup.native.set_capabilities(
        4,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    let settled = setup
        .operator_settle_for_test(&operator, &request)
        .unwrap()
        .unwrap();
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);
    let (seq, record) = latest_record(&setup, &issued.worker_id);
    assert_eq!(seq, settled.receipt.audit_seq);
    let Input::OwnedSettlement(recorded) = &record.input else {
        panic!("the worker's latest record is not its settlement");
    };
    assert_eq!(
        recorded.presenter,
        OwnedSettlementPresenterV1::Operator {
            principal: operator.clone(),
            capability: HumanCapabilityV1::SettleExecution,
        }
    );
    assert_eq!(recorded.request, request);
    // Exact live replay while authorized returns the same receipt unchanged.
    let settled_head = head(setup.native.bundle());
    let replay = setup
        .operator_settle_for_test(&operator, &request)
        .unwrap()
        .unwrap();
    assert_eq!(replay.receipt, settled.receipt);
    assert_eq!(head(setup.native.bundle()), settled_head);
    // Audit replay at reopen does not re-check the operator's membership,
    // only that the attributed incarnation was retired before the settlement.
    setup
        .native
        .set_capabilities(5, &[HumanCapabilityV1::LaunchSession]);
    setup.native.reopen();
    setup.native.activate();
}

/// 1c: a later grant retires the reserved worker's incarnation; the operator
/// settles it with `absent` evidence (`removed` needs a durable CreateIssued).
#[test]
fn native_store15_operator_settles_a_replaced_incarnations_reserved_worker() {
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker = reserved.admission.worker.clone().unwrap();
    let operator = setup.native.initiator.clone();
    setup.native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    setup.reincarnate_for_test(REINCARNATED_BEARER);
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .operator_settle_for_test(
                &operator,
                &declared(&worker, OwnedSettlementEvidenceV1::Removed)
            )
            .unwrap()
            .unwrap_err(),
        Refusal::InvalidRequest
    );
    assert_eq!(head(setup.native.bundle()), before);
    let settled = setup
        .operator_settle_for_test(
            &operator,
            &declared(&worker, OwnedSettlementEvidenceV1::Absent),
        )
        .unwrap()
        .unwrap();
    assert_eq!(settled.worker.state, WorkerStateV1::Cancelled);
    assert!(!settled.worker.quota_held);
    setup.native.reopen();
    setup.native.activate();
}

/// 1c: the operator settlement is refused once a start exists, with the head
/// unchanged and the worker still holding its quota.
#[test]
fn native_store15_operator_settlement_is_refused_once_a_start_exists() {
    let (setup, reserved) = Store::owned_reservation_reserved_for_test();
    let intent = setup.request.admission.intent_hash.clone();
    let (claim, _) = armed(&setup, &reserved, &intent);
    let claimed = setup
        .claim_for_test(setup.broker.token, &claim)
        .unwrap()
        .unwrap();
    setup.native.set_capabilities(
        2,
        &[
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::SettleExecution,
        ],
    );
    setup.revoke_for_test(Revocation::GrantRevoked);
    let before = head(setup.native.bundle());
    assert_eq!(
        setup
            .operator_settle_for_test(
                &setup.native.initiator,
                &declared(&claimed.worker, OwnedSettlementEvidenceV1::Absent),
            )
            .unwrap()
            .unwrap_err(),
        Refusal::StateConflict
    );
    assert_eq!(head(setup.native.bundle()), before);
    let held = stored_worker(&setup, &claimed.worker.worker_id);
    assert_eq!(held.state, WorkerStateV1::StartIssued);
    assert!(held.quota_held);
}

/// A private SQLite backup of tenant A taken now, in `directory` (outside
/// every source directory), as the operator takes it before a maintenance:
/// its path and SHA-256.
fn backup_tenant_a(
    setup: &OwnedReservationSetupForTest,
    directory: &std::path::Path,
) -> (std::path::PathBuf, String) {
    let path = directory.join("tenant-a-before-revoke.sqlite");
    let (backing, initialization) = storage::StoreStorage::create_new(&path).unwrap();
    {
        let source = setup.native.store("A").db.lock().unwrap();
        let mut destination = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        backing.verify(&destination).unwrap();
        {
            // SQLite's backup includes committed WAL pages from the retained connection.
            let backup = rusqlite::backup::Backup::new(&source, &mut destination).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while backup.step(256).unwrap() != rusqlite::backup::StepResult::Done {
                assert!(
                    std::time::Instant::now() < deadline,
                    "SQLite backup timed out"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        let mode: String = destination
            .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        destination.close().unwrap();
        backing.sync_closed(&initialization).unwrap();
    }
    let digest =
        crate::control_fs::PrivateFile::open(&path, crate::control_fs::MAX_PRIVATE_FILE_BYTES)
            .unwrap()
            .digest()
            .to_owned();
    (path, digest)
}

/// d: the broker identity `revoke` report names the settlement of the revoked
/// broker's never-started reserved workers. With the settlement failing after
/// the revocation committed it prints `held` with the owned code; resuming
/// the plan replays the revocation, settles the worker and prints `settled`.
/// The next activation succeeds.
#[test]
fn native_store15_revoke_report_names_held_then_settled_reservations() {
    use crate::human_authority::broker_identity::{
        BrokerIdentityBackupV1, BrokerIdentityMaintenance, BrokerRevocationRequestV1,
        BrokerRevocationScopeV1,
    };
    use std::os::unix::fs::PermissionsExt;
    let (mut setup, reserved) = Store::owned_reservation_reserved_for_test();
    let worker_id = reserved.admission.worker.clone().unwrap().worker_id;
    let private = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let (backup, sha256) = backup_tenant_a(&setup, private.path());
    // The maintenance opens the union as a gateway start does: its incarnation
    // record follows the backup head.
    setup.native.reopen();
    let bundle = setup.native.bundle.take().unwrap();
    let maintenance = BrokerIdentityMaintenance::open(bundle, vec![[0x5a; 32]]).unwrap();
    let plan_dir = private.path().join("revoke-plan");
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(true));
    let held = maintenance.revoke(BrokerRevocationRequestV1 {
        tenant_id: "A".into(),
        broker_id: Uuid::parse_str(&setup.broker.grant.broker_id).unwrap(),
        scope: BrokerRevocationScopeV1::Grant,
        backup: BrokerIdentityBackupV1 {
            path: backup,
            sha256,
        },
        plan_dir: plan_dir.clone(),
    });
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(false));
    let report: serde_json::Value = serde_json::from_slice(held.unwrap().bytes()).unwrap();
    assert_eq!(report["command"], "revoke");
    assert_eq!(report["state"], "complete");
    assert_eq!(
        report["revoked_reservations"],
        serde_json::json!({"state": "held", "code": "owned_supervision_unavailable"})
    );
    let resumed = maintenance.resume(&plan_dir).unwrap();
    let report: serde_json::Value = serde_json::from_slice(resumed.bytes()).unwrap();
    assert_eq!(report["state"], "complete");
    assert_eq!(
        report["revoked_reservations"],
        serde_json::json!({"state": "settled", "count": 1})
    );
    drop(maintenance);
    setup.native.reopen();
    let settled = stored_worker(&setup, &worker_id);
    assert_eq!(settled.state, WorkerStateV1::Cancelled);
    assert!(!settled.quota_held);
    setup.native.activate();
}

/// Persist a forged `OwnedSettlement` record directly into the audit log and
/// worker projections (bypassing write-time validation), assert that
/// `control::validate` refuses it with `InvalidRequest`, commit the tampered
/// record and verify that reopening the union refuses the store fail-closed.
fn assert_replay_refuses_forged_settlement(
    setup: &mut OwnedReservationSetupForTest,
    worker: &WorkerV1,
    settlement: OwnedSettlementV1,
) {
    let mut settled = worker.clone();
    worker_transition::settle_unclaimed(&mut settled, settlement.request.evidence).unwrap();
    let control_record = ControlRecord {
        version: 1,
        operation_id: settlement.request.operation_id.clone(),
        action: worker_transition::OWNED_SETTLEMENT_ACTION.into(),
        input_hash: settlement.input_hash().unwrap(),
        previous_revision: Some(settlement.request.expected_revision),
        snapshot_hash: Some(content_hash("ai-guard:worker-snapshot:v1", &settled).unwrap()),
        worker: Some(settled),
        observation: None,
        allocation: None,
        refusal: None,
        admission_policy: None,
    };
    let record = Record::owned_settlement(settlement, Some(control_record));
    scoped(setup.native.bundle(), |store, access| {
        let mut db = store.db.lock().unwrap();
        let tx = store
            .begin_checked_scoped(&mut db, access, StoreOperationClass::Business)
            .unwrap();
        // Append the forged event and its control projection directly,
        // bypassing write-time `overlay.apply`, to exercise audit replay.
        let event = admission_codec::event(&record, Some(&worker.launch.session_id)).unwrap();
        let (prepared, payload) = store.prepare_event(event).unwrap();
        admission_codec::require_prepared(&prepared, &record, &store.redactor).unwrap();
        let stored = store.append_in_transaction(&tx, prepared, payload).unwrap();
        let mutation_row = mutation_row_for(&stored, &record).unwrap();
        store
            .write_control_projection(
                &tx,
                record.worker_record.as_ref().unwrap(),
                false,
                &stored,
                mutation_row,
            )
            .unwrap();
        let error = validate(&tx).unwrap_err();
        assert_eq!(
            error.downcast_ref::<ControlFailure>(),
            Some(&ControlFailure::InvalidRequest),
            "{error:#}"
        );
        store.commit_checked(tx).unwrap();
    });
    assert!(setup.native.try_reopen().is_err());
}

/// Replay regression for stale revocations after a re-grant:
/// - A valid settlement before a later re-grant (`Grant(I1) -> Reserve(W1) ->
///   Revoke(R1, settles W1) -> Re-grant(I2)`) keeps replaying cleanly at reopen.
/// - A forged settlement on a post-regrant worker (`Reserve(W2)` under `I2`)
///   citing pre-regrant revocation `R1` is refused by `control::validate` and
///   at reopen.
/// - A forged settlement on a pre-regrant worker (`W1`, held across `R1`)
///   citing `R1` after `Re-grant(I2)` is also refused by `control::validate`
///   and at reopen because the broker is no longer revoked at the settlement.
#[test]
fn native_store15_replay_refuses_stale_revocation_after_regrant() {
    let (mut setup, _) = Store::owned_reservation_reserved_for_test();
    let r1 = setup.revoke_settling_for_test();
    assert_eq!(r1.settlement, Ok(1));
    let regranted = setup.regrant_at_for_test(2, REINCARNATED_BEARER);
    assert_eq!(regranted.grant.broker_id, setup.broker.grant.broker_id);
    assert_ne!(
        regranted.grant.incarnation_id,
        setup.broker.grant.incarnation_id
    );
    // Valid historical settlement before the later re-grant still replays.
    setup.native.reopen();
    setup.native.activate();

    // Reserve W2 under the re-granted incarnation I2, then forge a settlement
    // citing the pre-regrant revocation R1.
    let authority = setup.broker.grant.authorities[0].authority_id.clone();
    let admission = setup.native.seed_decision(&authority);
    setup
        .native
        .session_grant(&admission.launch.session_id, 1, true);
    let subject = engaged_subject(&setup.native, "A", REINCARNATED_BEARER);
    let w2 = recorded(reserve(
        &setup.native,
        "A",
        REINCARNATED_BEARER,
        &owned_request(subject, admission),
    ))
    .admission
    .worker
    .unwrap();
    assert_eq!(w2.state, WorkerStateV1::Reserved);
    assert!(w2.quota_held);
    let forged_w2 = OwnedSettlementV1 {
        request: OwnedSettlementRequestV1 {
            observed_at: r1.revocation.broker.revoked_at.clone().unwrap(),
            ..declared(&w2, OwnedSettlementEvidenceV1::Absent)
        },
        presenter: OwnedSettlementPresenterV1::Revocation {
            operation_id: r1.revocation.receipt.operation_id.clone(),
            event_seq: r1.revocation.receipt.audit_seq,
        },
    };
    assert_replay_refuses_forged_settlement(&mut setup, &w2, forged_w2);

    // Even when W1 predates R1, once I2 re-grants the broker, R1 is no longer
    // the broker's active revoked span at the settlement sequence.
    let (mut held_setup, reserved_w1) = Store::owned_reservation_reserved_for_test();
    let w1 = reserved_w1.admission.worker.unwrap();
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(true));
    let r1_held = held_setup.revoke_settling_for_test();
    FAIL_REVOKED_SETTLEMENT.with(|fail| fail.set(false));
    assert!(r1_held.settlement.is_err());
    held_setup.regrant_at_for_test(2, REINCARNATED_BEARER);
    let forged_w1 = OwnedSettlementV1 {
        request: OwnedSettlementRequestV1 {
            observed_at: r1_held.revocation.broker.revoked_at.clone().unwrap(),
            ..declared(&w1, OwnedSettlementEvidenceV1::Absent)
        },
        presenter: OwnedSettlementPresenterV1::Revocation {
            operation_id: r1_held.revocation.receipt.operation_id.clone(),
            event_seq: r1_held.revocation.receipt.audit_seq,
        },
    };
    assert_replay_refuses_forged_settlement(&mut held_setup, &w1, forged_w1);
}
