use super::super::tests::{Ledger, append_fixture};
use super::*;
use crate::audit::{Store, audit_head, fresh_tenant};
use crate::control::egress_flow::{
    AuthorityV1, BindingFactsV1, BrokerFactsV1, CloseOutcomeV1, EgressContextV1, FlowRefV1,
    NumericEndpointV1, PolicyHeadV1, PolicyPairV1, ResolverProfileV1, ResolverTransportV1,
    SourceFactsV1,
};
use crate::control::review_binding::{
    ReviewBindingRevocationReasonV1, ReviewBindingSnapshotV1, RevokeRunnerReviewBindingV1,
};
use anyhow::Context;
use rusqlite::{OpenFlags, Transaction};

#[test]
fn runner_reduction_binding_uses_the_last_real_revision_before_the_report() -> anyhow::Result<()> {
    // Use the actual owned provisioning and revocation writers for the
    // format-independent Review prefix. No E2 event or recovery ticket issued.
    let mut setup = Store::owned_control_fixture_for_test(15);
    let (bundle, _, _) = setup.take_startup();
    let owned = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .context("missing tenant A")?;
    let a = Source {
        tenant: "A".into(),
        id: owned.source_id,
        namespace: owned.durable_namespace_id,
    };
    let owned = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("B"))
        .context("missing tenant B")?;
    let b = Source {
        tenant: "B".into(),
        id: owned.source_id,
        namespace: owned.durable_namespace_id,
    };
    let store = &bundle.stores[&a.id];
    let (provided, raw): (i64,String) = store.db.lock().unwrap().query_row(
        "SELECT seq,payload FROM events WHERE kind='control.review_binding.provisioned' ORDER BY seq DESC LIMIT 1",
        [], |row| Ok((row.get(0)?,row.get(1)?)),
    )?;
    let payload: Event = serde_json::from_str(&raw)?;
    let receipt: ReviewBindingSnapshotV1 =
        serde_json::from_value(payload.data["snapshot"].clone())?;
    let reporter = Runner {
        reporter: RecoveryKind::RunnerRecovery,
        credential_id: IdV1::parse(&receipt.binding.credential_id)?,
        binding_id: IdV1::parse(&receipt.binding.binding_id)?,
        binding_revision: receipt.binding.revision,
        binding_digest: DigestV1::parse(&receipt.binding_digest)?,
        recovery_ticket: IdV1::random(),
    };
    let revoke = RevokeRunnerReviewBindingV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        operator_delegation_id: Uuid::new_v4().to_string(),
        binding_id: receipt.binding.binding_id,
        expected_revision: receipt.binding.revision,
        expected_binding_digest: receipt.binding_digest,
        reason: ReviewBindingRevocationReasonV1::OperatorRevoked,
    };
    {
        let token = bundle.owner.source_token(a.id)?;
        let epoch = bundle.owner.try_write_epoch()?;
        store.revoke_review_binding(&epoch, &token, &revoke)?;
    }
    let mut db = store.db.lock().unwrap();
    let tx = db.transaction()?;
    let revoked: i64 = tx.query_row(
        "SELECT seq FROM events WHERE id=?1 AND kind='control.review_binding.revoked'",
        [&revoke.operation_id],
        |r| r.get(0),
    )?;
    let changes = tx.total_changes();
    let mut prefix = Bindings::new(&a);
    prefix.advance(&tx, provided)?;
    assert!(prefix.check(&reporter).is_err());
    prefix.advance(&tx, revoked)?;
    prefix.check(&reporter)?;
    let mut other = reporter.clone();
    other.credential_id = IdV1::random();
    assert!(prefix.check(&other).is_err());
    other = reporter.clone();
    other.binding_revision += 1;
    assert!(prefix.check(&other).is_err());
    other = reporter.clone();
    other.binding_digest = DigestV1::of(b"another binding");
    assert!(prefix.check(&other).is_err());
    assert!(Bindings::new(&b).advance(&tx, revoked).is_err());
    prefix.advance(&tx, revoked + 1)?;
    assert!(prefix.check(&reporter).is_err());
    assert_eq!(tx.total_changes(), changes);
    Ok(())
}

fn key(source: &Source) -> anyhow::Result<FlowKeyV1> {
    let digest = DigestV1::of(b"synthetic binding evidence");
    let policy = PolicyHeadV1 {
        revision: 1,
        epoch: 1,
        digest: digest.clone(),
    };
    Ok(FlowKeyV1 {
        flow: FlowRefV1 {
            flow_operation_id: IdV1::random(),
            flow_id: 1,
        },
        context: EgressContextV1 {
            version: 1,
            source: SourceFactsV1 {
                source_id: IdV1::new(source.id)?,
                tenant_id: source.tenant.clone(),
                control_namespace_uuid: IdV1::new(source.namespace)?,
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
                authority_id: "fixture-authority".into(),
                authority_binding_digest: digest.clone(),
            },
            binding: BindingFactsV1 {
                binding_id: IdV1::random(),
                binding_revision: 1,
                transport_epoch: 1,
                session_id: IdV1::random(),
                worker_id: IdV1::random(),
                attempt_id: IdV1::random(),
                execution_generation: 1,
                runtime_handle_digest: digest.clone(),
                channel_claim_digest: digest.clone(),
            },
            policy: PolicyPairV1 {
                tenant: policy.clone(),
                session: policy,
            },
            resolver: ResolverProfileV1 {
                resolver_id: IdV1::random(),
                revision: 1,
                configuration_digest: digest,
                numeric_endpoint: NumericEndpointV1::parse("192.0.2.1:53")?,
                transport: ResolverTransportV1::DnsTcp,
            },
        },
    })
}

// Only the phase reference is under test here. The synthetic observation
// supplies no broker grant, channel attachment, native delivery or execution.
fn admission(tx: &Transaction<'_>, key: &FlowKeyV1) -> anyhow::Result<EventRefV1> {
    phase(
        tx,
        key,
        0,
        PhaseInputV1::Admit {
            authority: AuthorityV1::new("example.test", 443)?,
            requested_duration_ms: 100,
        },
    )
}
fn phase(
    tx: &Transaction<'_>,
    key: &FlowKeyV1,
    revision: u64,
    input: PhaseInputV1,
) -> anyhow::Result<EventRefV1> {
    let request = PhaseRequestV1 {
        version: 1,
        flow: key.flow.clone(),
        phase_operation_id: IdV1::random(),
        expected_phase_revision: revision,
        context_digest: key.context.digest()?,
        exchange_id: IdV1::random(),
        input,
    };
    let mut event = Event::new(request.input.kind());
    event.id = request.phase_operation_id.as_str().into();
    event.coverage = "native".into();
    event.session_id = Some(key.context.binding.session_id.as_str().into());
    event.data = serde_json::json!({"key":key, "request":request, "input_hash":request.input_hash()?,
            "reporter":{"reporter":"broker","credential_id":key.context.broker.credential_id,"binding_revision":1,"grant_revision":1}});
    let seq = append_fixture(tx, event)?;
    let (_, hash) = audit_head(tx)?;
    Ok(EventRefV1 {
        seq: u64::try_from(seq)?,
        event_id: request.phase_operation_id,
        hash: DigestV1::parse(&hash)?,
    })
}

#[test]
fn native_runner_reduction_rejects_a_different_attempt_and_an_unprovisioned_reporter()
-> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut db = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction()?;
    let genesis = fresh_tenant::flow_genesis::verify_prefix(&tx, &ledger.first, ledger.limits)?;
    let source = Source::from_genesis(&tx, &genesis)?;
    let selected = key(&source)?;
    let mut other = selected.clone();
    other.context.binding.attempt_id = IdV1::random();
    let here = admission(&tx, &selected)?;
    let elsewhere = admission(&tx, &other)?;
    let ticket = IdV1::random();
    let request = PhaseRequestV1 {
        version: 1,
        flow: selected.flow.clone(),
        phase_operation_id: IdV1::random(),
        expected_phase_revision: 1,
        context_digest: selected.context.digest()?,
        exchange_id: IdV1::random(),
        input: PhaseInputV1::Close {
            target: ReductionTargetV1::ResolutionAdmitted {
                admission: here.clone(),
            },
            outcome: CloseOutcomeV1::ClosedNoEffect,
            evidence: QuiescenceDescriptionV1::RecoveredQuiescence {
                ticket_id: ticket.clone(),
                owner_digest: DigestV1::of(b"fixture description"),
            },
        },
    };
    let at = UtcTimeV1::new(chrono::Utc::now())?;
    let mut report = Reduction {
        version: 1,
        key: selected,
        input_hash: request.input_hash()?,
        request,
        reporter: Runner {
            reporter: RecoveryKind::RunnerRecovery,
            credential_id: IdV1::random(),
            binding_id: IdV1::random(),
            binding_revision: 1,
            binding_digest: DigestV1::of(b"absent fixture binding"),
            recovery_ticket: ticket,
        },
        route: Route::Reduction,
        disposition: Disposition::Allowed,
        observed_at: at.clone(),
        not_after: at,
        granted_duration_ms: 0,
        native_delivery: (),
    };
    let mut event = Event::new(report.request.input.kind());
    event.id = report.request.phase_operation_id.as_str().into();
    event.session_id = Some(report.key.context.binding.session_id.as_str().into());
    event.coverage = "native".into();
    event.timestamp = report.observed_at.as_str().into();
    event.data = serde_json::to_value(&report)?;
    report.check(&event, &source)?;
    let mut invalid: Reduction = serde_json::from_value(event.data.clone())?;
    let mut altered = event.clone();
    invalid.granted_duration_ms = 1;
    altered.data = serde_json::to_value(&invalid)?;
    assert!(invalid.check(&altered, &source).is_err());
    invalid.granted_duration_ms = 0;
    invalid.reporter.recovery_ticket = IdV1::random();
    altered.data = serde_json::to_value(&invalid)?;
    assert!(invalid.check(&altered, &source).is_err());
    if let PhaseInputV1::Close { evidence, .. } = &mut invalid.request.input {
        *evidence = QuiescenceDescriptionV1::Drained {
            owner_digest: DigestV1::of(b"fixture description"),
        };
    }
    invalid.input_hash = invalid.request.input_hash()?;
    altered.data = serde_json::to_value(&invalid)?;
    assert!(invalid.check(&altered, &source).is_err());
    let seq = append_fixture(&tx, event)?;
    report.check_references(&tx, genesis.seq, seq)?;
    assert!(
        report
            .check_references(&tx, genesis.seq, i64::try_from(here.seq)?)
            .is_err()
    );
    let mut wrong_source = Source {
        tenant: "B".into(),
        id: source.id,
        namespace: source.namespace,
    };
    let stored = tx.query_row(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
        [seq],
        row_event,
    )?;
    assert!(report.check(&stored.event, &wrong_source).is_err());
    wrong_source.tenant = source.tenant.clone();
    wrong_source.id = Uuid::new_v4();
    assert!(report.check(&stored.event, &wrong_source).is_err());
    assert_eq!(
        verify(&tx, &genesis).unwrap_err().downcast_ref(),
        Some(&SuffixFailure::FlowHistoryMismatch)
    );
    if let PhaseInputV1::Close { target, .. } = &mut report.request.input {
        *target = ReductionTargetV1::ResolutionAdmitted {
            admission: elsewhere,
        };
    }
    assert!(report.check_references(&tx, genesis.seq, seq).is_err());
    let sibling = admission(&tx, &report.key)?;
    let result = phase(
        &tx,
        &report.key,
        1,
        PhaseInputV1::ResolutionResult {
            admission: sibling.clone(),
            result: crate::control::egress_flow::ResolutionOutcomeV1::Unknown {
                reason: crate::control::egress_flow::ResolutionFailureV1::ClockUnavailable,
            },
        },
    )?;
    let before = i64::try_from(result.seq)? + 1;
    report.request.expected_phase_revision = 2;
    let pair = |origin: EventRefV1| ReductionTargetV1::ResolutionResult {
        admission: origin,
        resolution_result: result.clone(),
    };
    for (origin, same_admission) in [(here, false), (sibling, true)] {
        let PhaseInputV1::Close { target, .. } = &mut report.request.input else {
            anyhow::bail!("fixture requires a Close request");
        };
        *target = pair(origin);
        assert_eq!(
            report.check_references(&tx, genesis.seq, before).is_ok(),
            same_admission
        );
    }
    assert!(Store::check_integrity(&tx)?.valid);
    Ok(())
}
