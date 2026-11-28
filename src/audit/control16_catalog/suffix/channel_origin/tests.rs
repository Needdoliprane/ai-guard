use super::*;
use crate::audit::control::native16_worker_tests::append_admission;
use crate::audit::control16_catalog::suffix::tests::{Ledger, append_fixture};
use crate::control::egress_flow::{
    BrokerFactsV1, FEATURE_CONTRACT, NumericEndpointV1, PolicyHeadV1, PolicyPairV1,
    ResolverProfileV1, ResolverTransportV1,
};
use uuid::Uuid;

// Called for each of two actual Owner startups. Each receipt comes from
// Review replay on that same transaction, independently of the lookup below.
pub(in crate::audit) fn assert_owned_configuration_prefix(
    db: &Connection,
    source: &review_authority::AuthoritySnapshot,
    digest: &str,
    previous: &mut Option<AuthorityReceiptV1>,
) -> anyhow::Result<()> {
    let digest = DigestV1::parse(digest)?;
    let anchor_seq = source.anchor_receipt.seq;
    let current = source
        .incarnation_receipt()
        .context("missing owned incarnation")?;
    assert_eq!(
        &configuration_before(db, anchor_seq, current.seq + 1, &digest)?,
        current
    );
    let preceding = configuration_before(db, anchor_seq, current.seq, &digest);
    if let Some(previous) = previous.as_ref() {
        assert_eq!(&preceding?, previous);
    } else {
        assert!(preceding.is_err());
    }
    assert!(
        configuration_before(
            db,
            anchor_seq,
            current.seq + 1,
            &DigestV1::of(b"different public configuration")
        )
        .is_err()
    );
    *previous = Some(current.clone());
    Ok(())
}

fn append_preparation(tx: &Transaction<'_>, worker: WorkerV1) -> anyhow::Result<WorkerV1> {
    let mutation = WorkerMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        transition: WorkerTransitionV1::Prepare,
    };
    let hash = worker_transition::validate_input(&mutation, &Redactor::new(vec![]))?;
    let record = worker_transition::build_record(worker, &mutation, hash)?;
    let prepared = record.worker.as_ref().context("missing prepared worker")?;
    let mut event = Event::new("control.worker.transition");
    event.session_id = Some(prepared.launch.session_id.clone());
    event.data = serde_json::to_value(&record)?;
    let seq = append_fixture(tx, event)?;
    let mut row = worker_row(prepared, seq)?;
    row.push(integer(mutation.expected_revision)?);
    execute_row(
        tx,
        "UPDATE workers SET state=?5,revision=?9,snapshot_json=?10,snapshot_hash=?11,last_event_seq=?12 WHERE worker_id=?1 AND revision=?13",
        row,
    )?;
    execute_row(
        tx,
        "INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq) VALUES(?1,?2,?3,?4,?5)",
        mutation_row(&record, seq),
    )?;
    Ok(prepared.clone())
}

// The supervision replay checks this helper's permission against the actual
// admission receipt. It has never claimed or started the worker.
fn append_import_arm(tx: &Transaction<'_>, worker: &WorkerV1) -> anyhow::Result<(IdV1, i64)> {
    let helper = Uuid::new_v4();
    let purpose = HelperPurposeV1::Import;
    let policy = helper_execution_policy_v1(worker, purpose, helper)?;
    let receipt = supervision::operation_receipt(tx, &worker.admission_operation_id)?
        .context("missing admission receipt")?;
    let arm = ArmV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        worker_id: worker.worker_id.clone(),
        attempt_id: worker.attempt.attempt_id.clone(),
        expected_revision: worker.revision,
        intent_hash: "c".repeat(64),
        subject: ArmSubjectV1::Helper {
            helper_id: helper.to_string(),
            purpose,
            policy_version: 1,
            permission: Box::new(HelperPermissionV1::Admission { receipt }),
        },
        inspection: RuntimeInspectionV1 {
            spec_hash: policy.spec_hash()?,
            authority_id: policy.authority_id,
            runtime_kind: policy.runtime_kind,
            container_id: format!("{:064x}", helper.as_u128()),
            stable_name: policy.stable_name,
            volume_name: policy.volume_name,
            image_id: policy.image_id,
            cpu_millis: policy.cpu_millis,
            memory_bytes: policy.memory_bytes,
            pids_limit: policy.pids_limit,
            network: policy.network,
            security_preset: policy.security_preset,
            restart_policy: policy.restart_policy,
        },
        authority_binding_hash: "a".repeat(64),
        configuration_fingerprint_version: 2,
        configuration_fingerprint: "b".repeat(64),
        clock: HostClockSampleV1 {
            version: 1,
            method: HostClockMethodV1::DarwinMachContinuousV1,
            boot_id: Uuid::new_v4().to_string(),
            continuous_ns_decimal: "100000000000".into(),
            observed_utc: None,
        },
        timeout_seconds: 120,
        deadline_ns_decimal: "220000000000".into(),
    };
    arm.validate_for_parent(worker)?;
    let record = supervision::Record::new(supervision::Input::Arm(Box::new(arm.clone())), None);
    let seq = append_fixture(
        tx,
        supervision_admission::event(&record, Some(&worker.launch.session_id))?,
    )?;
    tx.execute("INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq) VALUES(?1,?2,?3,?4,?5)",
        params![arm.operation_id, arm.worker_id, record.input.action(), record.input.hash()?, seq])?;
    tx.execute("INSERT INTO execution_arms(arm_id,worker_id,attempt_id,subject_key,input_hash,payload_json,event_seq) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![arm.operation_id,arm.worker_id,arm.attempt_id,arm.subject_key()?,arm.input_hash()?,serde_json::to_string(&arm)?,seq])?;
    Ok((IdV1::parse(&arm.operation_id)?, seq))
}

#[test]
fn native_channel_rejects_a_helper_arm_and_missing_configuration_at_its_prefix()
-> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut db = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction()?;
    let anchor = review_authority::replay(&tx)?.anchor;
    let (worker, _) = append_admission(&tx, &anchor.durable_namespace_id.to_string(), |_| Ok(()))?;
    let worker = append_preparation(&tx, worker)?;
    let (arm_id, arm_seq) = append_import_arm(&tx, &worker)?;
    let phase = append_fixture(&tx, Event::new("fixture.after_helper_arm"))?;
    tx.commit()?;
    drop(db);

    let mut db = ledger.open(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let history = Native16WorkerHistory::verify(&tx, &ledger.first, ledger.limits)?;
    let session = IdV1::parse(&worker.launch.session_id)?;
    let (stored, record) = history.supervision_record_before(arm_id.as_str(), &session, phase)?;
    assert_eq!(stored.seq, arm_seq);
    assert!(
        matches!(record.input,supervision::Input::Arm(ref arm) if matches!(arm.subject,ArmSubjectV1::Helper {..}))
    );
    assert!(
        history
            .supervision_record_before(arm_id.as_str(), &session, arm_seq)
            .is_err()
    );
    assert!(
        history
            .supervision_record_before(arm_id.as_str(), &IdV1::random(), phase)
            .is_err()
    );
    assert!(history.worker_arm_before(&arm_id, &session, phase).is_err());

    let digest = DigestV1::of(b"fixture digest");
    let head = PolicyHeadV1 {
        revision: 1,
        epoch: 1,
        digest: digest.clone(),
    };
    let context = EgressBootstrapContextV1 {
        version: 1,
        source: SourceFactsV1 {
            tenant_id: anchor.tenant_id,
            source_id: IdV1::new(anchor.source_id)?,
            control_namespace_uuid: IdV1::new(anchor.durable_namespace_id)?,
            selected_storage_profile_id: "local_posix_flock_v1".into(),
            feature_contract_version: FEATURE_CONTRACT.into(),
            configuration_digest: digest.clone(),
        },
        broker: BrokerFactsV1 {
            broker_id: IdV1::random(),
            incarnation_id: IdV1::random(),
            credential_id: IdV1::random(),
            credential_binding_revision: 1,
            grant_revision: 1,
            authority_id: worker.launch.authority_id.clone(),
            authority_binding_digest: DigestV1::parse(&"a".repeat(64))?,
        },
        session_id: session,
        worker_id: IdV1::parse(&worker.worker_id)?,
        attempt_id: IdV1::parse(&worker.attempt.attempt_id)?,
        execution_generation: 1,
        arm_id,
        intent_hash: DigestV1::parse(&"c".repeat(64))?,
        runtime_handle_digest: digest.clone(),
        policy: PolicyPairV1 {
            tenant: head.clone(),
            session: head,
        },
        resolver: ResolverProfileV1 {
            resolver_id: IdV1::random(),
            revision: 1,
            configuration_digest: digest,
            numeric_endpoint: NumericEndpointV1::parse("192.0.2.1:53")?,
            transport: ResolverTransportV1::DnsTcp,
        },
    };
    context.validate()?;
    let ordinary = tx.query_row(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
        [phase],
        row_event,
    )?;
    let mut reference = EventRefV1 {
        event_id: IdV1::parse(&ordinary.event.id)?,
        seq: u64::try_from(ordinary.seq)?,
        hash: DigestV1::parse(&ordinary.hash)?,
    };
    assert_foreign_policy_requests(&context, &reference, &stored)?;
    let error = history
        .emission_policy_receipts_at(&context, &reference)
        .unwrap_err();
    assert_eq!(error.downcast_ref(), Some(&ControlFailure::InvalidRequest));
    reference.hash = DigestV1::of(b"different channel receipt");
    let error = history
        .emission_policy_receipts_at(&context, &reference)
        .unwrap_err();
    assert_eq!(error.to_string(), "missing referenced channel emission");
    assert!(history.emission_worker_arm_at(&context, phase).is_err());
    let missing = history
        .emission_configuration_at(&context.source, phase)
        .unwrap_err();
    assert_eq!(
        missing.to_string(),
        "missing Review configuration before channel phase"
    );
    let mut foreign = context.source.clone();
    foreign.tenant_id = "B".into();
    assert!(history.emission_configuration_at(&foreign, phase).is_err());
    Ok(())
}

// Inner request checks only. The SQLite native fixture has no channel writer.
fn assert_foreign_policy_requests(
    context: &EgressBootstrapContextV1,
    phase: &EventRefV1,
    prior: &StoredEvent,
) -> anyhow::Result<()> {
    let mut foreign = context.clone();
    foreign.policy.session.epoch += 1;
    let mut claim = ChannelClaimRequestV1 {
        version: 1,
        operation_id: phase.event_id.clone(),
        exchange_id: IdV1::random(),
        expected_transport_epoch: 0,
        context: foreign.clone(),
    };
    let mut event = Event::new("control.egress_channel.claimed");
    event.id = phase.event_id.as_str().to_owned();
    event.data =
        json!({"change": {"action":"claim","request":claim}, "input_hash":claim.input_hash()?});
    let refused = |event: &Event| {
        let error = verify_policy_request(event, context, phase).unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&ControlFailure::InvalidRequest));
    };
    refused(&event);
    claim.context = context.clone();
    event.data["change"]["request"] = serde_json::to_value(&claim)?;
    // The old hash commits to the other context.
    refused(&event);

    let previous = EventRefV1 {
        event_id: IdV1::parse(&prior.event.id)?,
        seq: u64::try_from(prior.seq)?,
        hash: DigestV1::parse(&prior.hash)?,
    };
    let observation = ChannelObservationRequestV1 {
        version: 1,
        operation_id: phase.event_id.clone(),
        exchange_id: IdV1::random(),
        claim_operation_id: previous.event_id.clone(),
        claim: previous,
        context_digest: foreign.digest()?,
        expected_phase_revision: 1,
        observation: crate::control::egress_channel::ChannelObservationV1::Unknown {},
    };
    let mut event = Event::new("control.egress_channel.observed");
    event.id = phase.event_id.as_str().to_owned();
    event.data = json!({"change": {"action":"observe","request":observation}, "input_hash":observation.input_hash()?});
    refused(&event);
    Ok(())
}
