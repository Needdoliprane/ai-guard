use super::*;
use crate::audit::control16_catalog::suffix::tests::{Ledger, append_fixture};
use crate::audit::{decision_codec, supervision_admission};
use crate::control::egress_flow::{DigestV1, FEATURE_CONTRACT, IdV1, SourceFactsV1};
use uuid::Uuid;

/// Build a single supervised admission from the actual policy decision and
/// receipt on this native database. No broker session or runtime is started.
pub(super) fn append_admission(
    tx: &Transaction<'_>,
    namespace: &str,
    prepare_record: impl FnOnce(&mut ControlRecord) -> anyhow::Result<()>,
) -> anyhow::Result<(WorkerV1, i64)> {
    let session = Uuid::new_v4().to_string();
    let request = DecisionRequest {
        request_id: Uuid::new_v4().to_string(),
        profile: "strict".into(),
        command: CommandSpec {
            argv: vec!["/usr/bin/id".into()],
            cwd: "/workspace".into(),
        },
        project_id: None,
        sandbox_id: None,
        agent_id: None,
        session_id: Some(session.clone()),
        correlation_id: None,
        trace_id: None,
        human_approved: false,
        approval_hash: None,
        execution_mode: None,
        provider_resolution: None,
    };
    let policy = policy::Policy::default();
    let decision = policy::evaluate(&policy, &request);
    assert_eq!(decision.outcome, Outcome::Allow);
    let request_hash = policy::request_hash(&request);
    let decision_event =
        decision_codec::build_event(&request, &request_hash, decision.clone(), Value::Null)?;
    let decision_seq = append_fixture(tx, decision_event)?;
    let (_, decision_hash) = audit_head(tx)?;
    let admission = SupervisedAdmissionV1 {
        version: 1,
        protocol: SupervisionProtocolV1::BrokerSupervisionV1,
        intent_hash: "c".repeat(64),
        admission: AdmissionV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            receipt: DecisionReceiptV1 {
                version: 1,
                request_id: request.request_id.clone(),
                request_hash,
                phase: DecisionPhaseV1::Initial,
                audit_seq: decision_seq,
                audit_hash: decision_hash,
            },
            launch: LaunchSpecV1 {
                conversation: None,
                version: 1,
                session_id: session.clone(),
                command: request.command.clone(),
                profile: request.profile.clone(),
                runtime_kind: RuntimeKindV1::Docker,
                authority_id: Uuid::new_v4().to_string(),
                image_ref: "worker:fixture".into(),
                image_id: format!("sha256:{}", "a".repeat(64)),
                network: NetworkV1::None,
                cpu_millis: 2000,
                memory_bytes: 1 << 30,
                pids_limit: 256,
                timeout_seconds: 90,
                security_preset: SecurityPresetV1::FixedSandboxV2,
                restart_policy: RestartPolicyV1::No,
                workspace_manifest_digest: "b".repeat(64),
                workspace_import_policy_version: 1,
                provider: "generic".into(),
                capture_output: false,
                credential_binding_id: None,
                credential_names: vec![],
                provider_resolution: None,
                egress: None,
            },
            decision_request: request,
        },
    };
    let quota = QuotaPolicyV1::default();
    let usage = quota_usage_before(tx, decision_seq + 1, &quota)?;
    let mut record = worker_admission::build_record(
        &admission.admission,
        &policy,
        decision,
        Value::Null,
        &usage,
        || {
            Ok((
                namespace.into(),
                Uuid::new_v4().to_string(),
                Uuid::new_v4().to_string(),
            ))
        },
    )?;
    prepare_record(&mut record)?;
    let worker = record.worker.clone().context("fixture admission refused")?;
    let input = supervision_admission::admission_input(&admission, &quota)?;
    let binding = supervision_admission::Binding {
        worker_id: worker.worker_id.clone(),
        intent_hash: admission.intent_hash.clone(),
        input: input.clone(),
    };
    let envelope = supervision::Record::new(input, Some(record));
    let seq = append_fixture(tx, supervision_admission::event(&envelope, Some(&session))?)?;
    execute_row(
        tx,
        "INSERT INTO workers VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        worker_row(&worker, seq)?,
    )?;
    execute_row(
        tx,
        "INSERT INTO worker_attempts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        attempt_row(&worker)?,
    )?;
    tx.execute("INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq) VALUES(?1,?2,?3,?4,?5)",
        params![envelope.input.operation_id(), worker.worker_id, envelope.input.action(), envelope.input.hash()?, seq])?;
    tx.execute("INSERT INTO worker_supervision(worker_id,intent_hash,payload_json,event_seq) VALUES(?1,?2,?3,?4)",
        params![worker.worker_id, admission.intent_hash, serde_json::to_string(&binding)?, seq])?;
    Ok((worker, seq))
}

#[test]
fn native_worker_history_finds_only_the_preceding_admission_in_its_tenant() -> anyhow::Result<()> {
    let ledger = Ledger::create()?;
    let mut db = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction()?;
    let anchor = review_authority::replay(&tx)?.anchor;
    let source = SourceFactsV1 {
        tenant_id: anchor.tenant_id,
        source_id: IdV1::new(anchor.source_id)?,
        control_namespace_uuid: IdV1::new(anchor.durable_namespace_id)?,
        configuration_digest: DigestV1::of(b"fixture configuration"),
        selected_storage_profile_id: "local_posix_flock_v1".into(),
        feature_contract_version: FEATURE_CONTRACT.into(),
    };
    let (worker, admission_seq) =
        append_admission(&tx, source.control_namespace_uuid.as_str(), |_| Ok(()))?;
    let following = append_fixture(&tx, Event::new("fixture.after_worker_admission"))?;
    tx.commit()?;
    drop(db);

    let mut reader = ledger.open(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = reader.transaction()?;
    let worker_id = IdV1::parse(&worker.worker_id)?;
    assert!(worker_at(&tx, worker_id.as_str(), following).is_err());
    let history = Native16WorkerHistory::verify(&tx, &ledger.first, ledger.limits)?;
    assert!(
        history
            .worker_at(&source, &worker_id, admission_seq)?
            .is_none()
    );
    let observed = history
        .worker_at(&source, &worker_id, following)?
        .context("missing admitted worker")?;
    assert_eq!(
        serde_json::to_value(&observed)?,
        serde_json::to_value(&worker)?
    );
    assert!(
        history
            .worker_at(&source, &IdV1::random(), following)?
            .is_none()
    );
    assert!(
        history
            .worker_at(&source, &worker_id, following + 1)
            .is_err()
    );
    for foreign in [
        SourceFactsV1 {
            tenant_id: "B".into(),
            ..source.clone()
        },
        SourceFactsV1 {
            source_id: IdV1::random(),
            ..source.clone()
        },
        SourceFactsV1 {
            control_namespace_uuid: IdV1::random(),
            ..source.clone()
        },
    ] {
        assert!(history.worker_at(&foreign, &worker_id, following).is_err());
    }
    let other = Ledger::create()?;
    assert!(Native16WorkerHistory::verify(&tx, &other.first, ledger.limits).is_err());
    drop(history);
    tx.rollback()?;
    drop(reader);

    let writer = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    assert_eq!(
        writer.execute(
            "UPDATE worker_mutations SET action='arm' WHERE event_seq=?1",
            [admission_seq]
        )?,
        1
    );
    drop(writer);
    let mut reader = ledger.open(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = reader.transaction()?;
    assert!(Store::check_integrity(&tx)?.valid);
    assert!(Native16WorkerHistory::verify(&tx, &ledger.first, ledger.limits).is_err());
    Ok(())
}

#[test]
fn native_worker_history_rejects_contradictory_admission_and_unproven_quota_release()
-> anyhow::Result<()> {
    for case in [
        "fresh",
        "deterministic",
        "policy_hash",
        "quota",
        "settlement",
    ] {
        let ledger = Ledger::create()?;
        let mut db = ledger.open(OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction()?;
        let namespace = review_authority::replay(&tx)?.anchor.durable_namespace_id;
        append_admission(&tx, &namespace.to_string(), |record| {
            let policy = record
                .admission_policy
                .as_mut()
                .context("fixture policy missing")?;
            match case {
                "fresh" | "deterministic" => policy[case]["outcome"] = json!("deny"),
                "policy_hash" => policy[case] = json!("0".repeat(64)),
                "quota" => policy[case]["max_active_workers"] = json!(0),
                _ => {
                    // A declared settlement cannot release capacity for a worker.
                    append_fixture(&tx, Event::new("control.kubernetes.session_effect.settled"))?;
                }
            }
            Ok(())
        })?;
        tx.commit()?;
        drop(db);
        let mut reader = ledger.open(OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let tx = reader.transaction()?;
        assert!(Store::check_integrity(&tx)?.valid);
        let error = Native16WorkerHistory::verify(&tx, &ledger.first, ledger.limits)
            .err()
            .context("contradictory admission accepted")?;
        match case {
            "settlement" => assert_eq!(
                error.to_string(),
                "native worker admission requires verified Kubernetes effect settlement"
            ),
            "quota" => assert_eq!(
                error.to_string(),
                "worker admission exceeds historical shared tenant quota"
            ),
            _ => assert!(matches!(
                error.downcast_ref::<ControlFailure>(),
                Some(ControlFailure::InvalidRequest)
            )),
        }
    }
    Ok(())
}
