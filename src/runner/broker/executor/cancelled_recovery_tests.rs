use crate::control::{RuntimeStatusV1, WorkerStateV1, WorkerTransitionV1};
use fixture::{Case, RecoveryFixture};

#[path = "cancelled_recovery_fixture.rs"]
mod fixture;

pub(crate) use fixture::{
    ColdRecoverySeed, terminal_cleanup_jobs_for_test, terminal_pending_seed_for_cold_audit_test,
};

/// The candidate that can replay a lost reply must come from the original
/// Running allocation. Unexpected pending work retains the same native quota.
#[tokio::test]
async fn owned_cancelled_pending_replays_only_one_corroborated_terminal() -> anyhow::Result<()> {
    use super::super::super::cancelled::pending_terminal_observation;
    use crate::{broker::checkpoint::SupervisionOperationV1 as Op, control::WorkerMutationV1};
    use uuid::Uuid;

    crate::api::with_stopped_owned_worker_for_test(|worker| {
        let start = worker.last_observation.as_ref().unwrap();
        let mut terminal = start.clone();
        terminal.status = RuntimeStatusV1::Exited;
        terminal.running = Some(false);
        terminal.finished_at = Some("2026-10-30T12:00:10Z".into());
        terminal.observed_at = "2026-10-30T12:00:11Z".into();
        terminal.exit_code = Some(137);
        let request = WorkerMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            expected_revision: worker.revision,
            transition: WorkerTransitionV1::Observe {
                observation: terminal.clone(),
            },
        };
        let pending = |request| Op::WorkerMutation {
            request,
            response: None,
        };
        let original = pending(request.clone());
        let Some((_, frozen)) =
            pending_terminal_observation(std::slice::from_ref(&original), worker)?
        else {
            anyhow::bail!("the exact terminal was not selected")
        };
        assert_eq!(frozen, &terminal);
        assert!(pending_terminal_observation(&[], worker)?.is_none());
        let managed: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/broker_intent-managed-checkpoint.json"
        ))?;
        let decision = Op::Decision {
            request: serde_json::from_value(managed["admission"]["decision_request"].clone())?,
            response: None,
        };
        assert!(pending_terminal_observation(&[decision], worker).is_err());
        assert!(pending_terminal_observation(&[original.clone(), original], worker).is_err());
        for mutation in [
            WorkerMutationV1 {
                attempt_id: Uuid::new_v4().to_string(),
                ..request.clone()
            },
            WorkerMutationV1 {
                worker_id: Uuid::new_v4().to_string(),
                ..request.clone()
            },
            WorkerMutationV1 {
                expected_revision: worker.revision + 1,
                ..request.clone()
            },
            WorkerMutationV1 {
                transition: WorkerTransitionV1::CreateIssued,
                ..request.clone()
            },
            WorkerMutationV1 {
                transition: WorkerTransitionV1::Observe {
                    observation: start.clone(),
                },
                ..request.clone()
            },
        ] {
            assert!(pending_terminal_observation(&[pending(mutation)], worker).is_err());
        }
        let mut displaced = terminal.clone();
        displaced.started_at = Some("2026-10-30T12:00:05Z".into());
        let mutation = WorkerMutationV1 {
            transition: WorkerTransitionV1::Observe {
                observation: displaced,
            },
            ..request
        };
        assert!(pending_terminal_observation(&[pending(mutation)], worker).is_err());
        let mut other_exit = terminal.clone();
        other_exit.exit_code = Some(0);
        assert!(!crate::broker::cold_terminal::corroborates_terminal_sample(
            Some(&terminal),
            &other_exit
        ));
        Ok(())
    })
    .await
}

#[test]
fn full3_running_observation_replay_publishes_only_after_the_exact_terminal_ack() {
    for core_committed in [false, true] {
        RecoveryFixture::with_full3_pending_running(core_committed, |fixture, runtime| {
            assert!(!fixture.cancel_present());
            assert_eq!(
                fixture.worker().state,
                if core_committed {
                    WorkerStateV1::Running
                } else {
                    WorkerStateV1::StartIssued
                }
            );
            assert!(fixture.worker().quota_held && fixture.usage().is_empty());
            let arm_claim = fixture.arm_claim_snapshot();
            let pending = fixture.observations(RuntimeStatusV1::Running);
            let [(original, None)] = pending.as_slice() else {
                panic!("one pending Running request required")
            };
            let before = fixture.result_publication_snapshot();
            assert!(before.result_outbox.is_empty() && before.stored_result_events.is_empty());

            fixture
                .run_sync(runtime)
                .expect("Full3 resumes the pending Running request");

            let running = fixture.observations(RuntimeStatusV1::Running);
            let [(replayed, Some(running_ack))] = running.as_slice() else {
                panic!("one Running acknowledgement required")
            };
            assert_eq!(
                serde_json::to_value(replayed).unwrap(),
                serde_json::to_value(original).unwrap()
            );
            assert_eq!(running_ack.receipt.operation_id, original.operation_id);
            assert_eq!(running_ack.worker.revision, original.expected_revision + 1);
            assert_eq!(running_ack.worker.state, WorkerStateV1::Running);
            assert!(running_ack.worker.quota_held);
            let terminals = fixture.observations(RuntimeStatusV1::Exited);
            let [(terminal, Some(terminal_ack))] = terminals.as_slice() else {
                panic!("one terminal acknowledgement required")
            };
            assert_eq!(terminal.worker_id, original.worker_id);
            assert_eq!(terminal.attempt_id, original.attempt_id);
            assert_eq!(terminal.expected_revision, running_ack.worker.revision);
            assert_eq!(terminal_ack.receipt.operation_id, terminal.operation_id);
            assert!(terminal_ack.receipt.audit_seq > running_ack.receipt.audit_seq);
            assert_eq!(terminal_ack.worker.state, WorkerStateV1::Terminal);
            assert!(!terminal_ack.worker.quota_held);
            let WorkerTransitionV1::Observe { observation } = &terminal.transition else {
                unreachable!()
            };
            assert_eq!(
                terminal_ack.worker.last_observation.as_ref(),
                Some(observation)
            );
            assert_eq!(
                Some(&observation.inspection),
                running_ack.worker.attempt.created_inspection.as_ref()
            );
            assert_eq!(
                observation.started_at,
                running_ack.worker.observed_started_at
            );
            let usage = fixture.usage();
            let [allocation] = usage.as_slice() else {
                panic!("one measured allocation required")
            };
            assert_eq!(allocation.terminal_observation_id, terminal.operation_id);
            assert!(!allocation.billable);
            let result = fixture.result_publication_snapshot();
            let [(event_id, Some(sequence))] = result.result_outbox.as_slice() else {
                panic!("one acknowledged result required")
            };
            assert!(result.output_acknowledged && *sequence > terminal_ack.receipt.audit_seq);
            assert_eq!(
                result.stored_result_events,
                [(event_id.to_string(), *sequence)]
            );
            let facts = fixture.observed_result();
            assert_eq!(facts.worker_id, terminal.worker_id);
            assert_eq!(facts.attempt_id, terminal.attempt_id);
            assert_eq!(
                facts.observation.id,
                terminal_ack.worker.attempt.container_id
            );
            assert_eq!(
                facts.observation.process.started_at.unwrap(),
                chrono::DateTime::parse_from_rfc3339(observation.started_at.as_deref().unwrap())
                    .unwrap()
            );
            assert_eq!(facts.observation.process.exit_code, Some(137));
            assert!(facts.transport.is_none());
            assert_no_restart(fixture, &arm_claim);
        });
    }
}

#[test]
fn full3_running_observation_replay_retains_quota_and_withholds_unconfirmed_results() {
    for (case, expected_state) in [
        (Case::ChangedStartedAt, WorkerStateV1::Running),
        (Case::UnrepresentableDuration, WorkerStateV1::InDoubt),
    ] {
        RecoveryFixture::with_full3_pending_running(false, |fixture, runtime| {
            let arm_claim = fixture.arm_claim_snapshot();
            let before = fixture.result_publication_snapshot();
            assert!(before.result_outbox.is_empty() && before.stored_result_events.is_empty());
            fixture.set_case(case);
            assert!(fixture.run_sync(runtime).is_err());
            let running = fixture.observations(RuntimeStatusV1::Running);
            let [(_, Some(ack))] = running.as_slice() else {
                panic!("the original Running must be acknowledged")
            };
            assert_eq!(ack.worker.state, WorkerStateV1::Running);
            let terminals = fixture.observations(RuntimeStatusV1::Exited);
            if expected_state == WorkerStateV1::InDoubt {
                let [(_, Some(ack))] = terminals.as_slice() else {
                    panic!("an actual nonterminal Core receipt is required")
                };
                assert_eq!(ack.worker.state, WorkerStateV1::InDoubt);
                assert!(ack.worker.quota_held);
            } else {
                assert!(
                    terminals.is_empty(),
                    "a different start cannot be submitted"
                );
            }
            assert_eq!(fixture.worker().state, expected_state);
            assert!(fixture.worker().quota_held && fixture.usage().is_empty());
            assert_eq!(fixture.result_publication_snapshot(), before);
            assert!(
                fixture
                    .runtime_calls()
                    .iter()
                    .all(|call| !call.starts_with("rm "))
            );
            assert_no_restart(fixture, &arm_claim);
            if expected_state == WorkerStateV1::InDoubt {
                fixture.set_case(Case::Full3PendingRunning {
                    core_committed: false,
                });
                runtime.block_on(fixture.assert_full3_watch_healthy());
                fixture
                    .run_sync(runtime)
                    .expect("a later exact terminal resolves the uncertain interval");
                let terminals = fixture.observations(RuntimeStatusV1::Exited);
                let [(_, Some(uncertain)), (corrected, Some(confirmed))] = terminals.as_slice()
                else {
                    panic!("expected the uncertain receipt followed by the corrected terminal")
                };
                let WorkerTransitionV1::Observe { observation } = &corrected.transition else {
                    unreachable!()
                };
                assert_eq!(uncertain.worker.state, WorkerStateV1::InDoubt);
                assert_eq!(corrected.expected_revision, uncertain.worker.revision);
                assert_eq!(confirmed.receipt.operation_id, corrected.operation_id);
                assert_eq!(
                    confirmed.worker.last_observation.as_ref(),
                    Some(observation)
                );
                assert_eq!(confirmed.worker.state, WorkerStateV1::Terminal);
                assert!(confirmed.receipt.audit_seq > uncertain.receipt.audit_seq);
                assert_eq!(fixture.worker().state, WorkerStateV1::Terminal);
                assert!(!confirmed.worker.quota_held && !fixture.worker().quota_held);
                let usage = fixture.usage();
                let [allocation] = usage.as_slice() else {
                    panic!("one allocation for the corrected terminal required")
                };
                assert_eq!(allocation.terminal_observation_id, corrected.operation_id);
                assert!(!allocation.billable);
                let published = fixture.result_publication_snapshot();
                let [(event, Some(sequence))] = published.result_outbox.as_slice() else {
                    panic!("one acknowledged result for the corrected terminal required")
                };
                assert!(published.output_acknowledged && *sequence > confirmed.receipt.audit_seq);
                assert_eq!(
                    published.stored_result_events,
                    [(event.to_string(), *sequence)]
                );
                assert_eq!(
                    fixture.observed_result().observation.process.exit_code,
                    Some(137)
                );
                assert_no_restart(fixture, &arm_claim);
            }
        });
    }
}

#[test]
fn full3_running_observation_replay_recovers_a_lost_terminal_reply_without_a_second_result() {
    RecoveryFixture::with_full3_pending_running(false, |fixture, runtime| {
        runtime.block_on(fixture.reconcile_pending());
        let arm_claim = fixture.arm_claim_snapshot();
        fixture.arm_transition_response_cut();
        assert!(fixture.run_sync(runtime).is_err());
        assert!(!fixture.transition_response_cut_pending());
        assert_eq!(fixture.worker().state, WorkerStateV1::Terminal);
        let before = fixture.result_publication_snapshot();
        assert!(
            !before.output_acknowledged
                && before.stored_result_events.is_empty()
                && before.result_outbox.is_empty()
        );
        let pending = fixture.observations(RuntimeStatusV1::Exited);
        let [(original, None)] = pending.as_slice() else {
            panic!("exact terminal request must survive a lost response")
        };
        let usage = fixture.usage();
        assert_eq!(usage.len(), 1);

        fixture
            .run_sync(runtime)
            .expect("replay acknowledges the original terminal");
        let terminals = fixture.observations(RuntimeStatusV1::Exited);
        let [(replayed, Some(ack))] = terminals.as_slice() else {
            panic!("exactly one terminal acknowledgement required")
        };
        assert_eq!(
            serde_json::to_value(replayed).unwrap(),
            serde_json::to_value(original).unwrap()
        );
        let published = fixture.result_publication_snapshot();
        let [(event_id, Some(seq))] = published.result_outbox.as_slice() else {
            panic!("one result required")
        };
        assert!(published.output_acknowledged && *seq > ack.receipt.audit_seq);
        assert_eq!(
            published.stored_result_events,
            [(event_id.to_string(), *seq)]
        );
        fixture
            .run_sync(runtime)
            .expect("confirmed publication is idempotent");
        assert_eq!(fixture.result_publication_snapshot(), published);
        assert_eq!(fixture.usage(), usage);
        assert_no_restart(fixture, &arm_claim);
    });
}

fn assert_no_restart(fixture: &RecoveryFixture, arm_claim: &serde_json::Value) {
    assert!(!fixture.cancel_present());
    assert_eq!(&fixture.arm_claim_snapshot(), arm_claim);
    let worker = fixture.worker();
    let cid = worker.attempt.container_id.as_deref().unwrap();
    let inspect = format!("inspect {cid}");
    let cleanup = format!("rm {cid}");
    let calls = fixture.runtime_calls();
    assert!(calls.contains(&inspect));
    assert!(calls.iter().all(|call| call == "info"
        || call == "image inspect"
        || call == &inspect
        || call == &cleanup));
}

#[test]
fn full3_captured_result_waits_for_the_exact_terminal_receipt_across_reply_loss() {
    for terminal_already_pending in [false, true] {
        RecoveryFixture::with_full3_pending_running(false, |fixture, runtime| {
            runtime.block_on(fixture.reconcile_pending());
            let claim = fixture.arm_claim_snapshot();
            let retained = runtime.block_on(fixture.retain_full3_capture());
            let original_id = retained["id"].as_str().unwrap();
            assert_eq!(retained["data"]["transport"]["stdout"]["total_bytes"], 15);
            assert_eq!(retained["data"]["transport"]["exit_code"], 137);
            let before = fixture.result_publication_snapshot();
            assert!(before.result_outbox.is_empty() && before.stored_result_events.is_empty());
            assert!(fixture.worker().quota_held);
            if terminal_already_pending {
                runtime.block_on(fixture.retain_pending_terminal_and_result(&retained));
            } else {
                // Same engine allocation and StartedAt, different terminal exit code.
                fixture.set_case(Case::TerminalAfterCancel);
                assert!(fixture.run_sync(runtime).is_err());
                assert!(fixture.worker().quota_held && fixture.usage().is_empty());
                assert!(fixture.observations(RuntimeStatusV1::Exited).is_empty());
                assert_eq!(fixture.result_publication_snapshot(), before);
                fixture.set_case(Case::Full3PendingRunning {
                    core_committed: false,
                });
            }
            fixture.arm_transition_response_cut();
            assert!(fixture.run_sync(runtime).is_err());
            assert!(!fixture.transition_response_cut_pending());
            assert_eq!(fixture.worker().state, WorkerStateV1::Terminal);
            let withheld = fixture.result_publication_snapshot();
            assert!(withheld.stored_result_events.is_empty() && !withheld.output_acknowledged);
            assert_eq!(
                withheld.result_outbox.len(),
                usize::from(terminal_already_pending)
            );
            assert!(withheld.result_outbox.iter().all(|(_, seq)| seq.is_none()));
            let pending = fixture.observations(RuntimeStatusV1::Exited);
            let [(requested, None)] = pending.as_slice() else {
                panic!("one pending terminal required")
            };
            fixture
                .run_sync(runtime)
                .expect("the retained capture follows its terminal receipt");
            let terminals = fixture.observations(RuntimeStatusV1::Exited);
            let [(replayed, Some(ack))] = terminals.as_slice() else {
                panic!("one confirmed terminal required")
            };
            assert_eq!(
                serde_json::to_value(replayed).unwrap(),
                serde_json::to_value(requested).unwrap()
            );
            let published = fixture.result_publication_snapshot();
            let [(id, Some(seq))] = published.result_outbox.as_slice() else {
                panic!("one delivered result required")
            };
            assert_eq!(id.to_string(), original_id);
            assert!(published.output_acknowledged && *seq > ack.receipt.audit_seq);
            assert_eq!(
                published.stored_result_events,
                [(original_id.to_owned(), *seq)]
            );
            assert_eq!(
                serde_json::to_value(fixture.result_event()).unwrap(),
                retained
            );
            fixture
                .run_sync(runtime)
                .expect("a second resume preserves the confirmed result");
            assert_eq!(fixture.result_publication_snapshot(), published);
            assert_no_restart(fixture, &claim);
        });
    }
}

#[test]
fn full3_captured_result_stays_private_when_core_returns_in_doubt() {
    RecoveryFixture::with_full3_pending_running(false, |fixture, runtime| {
        runtime.block_on(fixture.reconcile_pending());
        let claim = fixture.arm_claim_snapshot();
        fixture.set_case(Case::UnrepresentableDuration);
        runtime.block_on(fixture.retain_full3_capture());
        assert!(fixture.run_sync(runtime).is_err());
        let terminal = fixture.observations(RuntimeStatusV1::Exited);
        let [(_, Some(ack))] = terminal.as_slice() else {
            panic!("one real Core response required")
        };
        assert_eq!(ack.worker.state, WorkerStateV1::InDoubt);
        assert!(ack.worker.quota_held && fixture.worker().quota_held && fixture.usage().is_empty());
        let publication = fixture.result_publication_snapshot();
        assert!(
            !publication.output_acknowledged
                && publication.result_outbox.is_empty()
                && publication.stored_result_events.is_empty()
        );
        assert_no_restart(fixture, &claim);
    });
}

#[test]
fn full3_captured_result_uses_the_existing_terminal_receipt_for_a_short_worker() {
    RecoveryFixture::with_active_full3(Case::Full3FirstObservationTerminal, |fixture, runtime| {
        let claim = fixture.arm_claim_snapshot();
        assert_eq!(fixture.worker().state, WorkerStateV1::StartIssued);
        let retained = runtime.block_on(fixture.retain_full3_capture());
        assert_eq!(fixture.worker().state, WorkerStateV1::Terminal);
        assert!(fixture.observations(RuntimeStatusV1::Running).is_empty());
        assert!(
            fixture
                .result_publication_snapshot()
                .result_outbox
                .is_empty()
        );
        runtime.block_on(fixture.lose_captured_result_audit_reply());
        let lost = fixture.result_publication_snapshot();
        assert!(!lost.output_acknowledged && lost.result_outbox[0].1.is_none());
        assert_eq!(lost.stored_result_events.len(), 1);
        fixture
            .run_sync(runtime)
            .expect("the first terminal acknowledgement authorizes the matching capture");
        let terminal = fixture.observations(RuntimeStatusV1::Exited);
        let [(_, Some(ack))] = terminal.as_slice() else {
            panic!("only the original terminal is accepted")
        };
        let published = fixture.result_publication_snapshot();
        let [(id, Some(seq))] = published.result_outbox.as_slice() else {
            panic!("one published capture required")
        };
        assert_eq!(id.to_string(), retained["id"].as_str().unwrap());
        assert!(published.output_acknowledged && *seq > ack.receipt.audit_seq);
        assert_eq!(
            serde_json::to_value(fixture.result_event()).unwrap(),
            retained
        );
        assert_no_restart(fixture, &claim);
    });
}

#[test]
fn full3_replays_a_committed_normalized_capture_after_its_reply_is_lost() {
    RecoveryFixture::with_active_full3(Case::Full3FirstObservationTerminal, |fixture, runtime| {
        let claim = fixture.arm_claim_snapshot();
        assert_eq!(fixture.worker().state, WorkerStateV1::StartIssued);
        assert!(fixture.worker().quota_held && fixture.usage().is_empty());
        runtime.block_on(fixture.retain_full3_capture());
        let capture = fixture.prepared_capture_events();
        let [normalized, coverage, result] = capture.as_slice() else {
            panic!("one normalised event and its coverage/result pair required")
        };
        assert_eq!(normalized["kind"], "session.declared");
        assert_eq!(normalized["provenance"], "declared");
        assert_eq!(coverage["kind"], "observer.coverage");
        assert_eq!(coverage["data"]["normalized_events"], 1);
        assert_eq!(result["kind"], "broker.batch.result");
        for event in &capture {
            let (local, central) = fixture.capture_publication(event);
            assert!(local.is_empty() && central.is_empty());
        }

        let terminal = fixture.observations(RuntimeStatusV1::Exited);
        let [(request, Some(ack))] = terminal.as_slice() else {
            panic!("one observed terminal receipt required")
        };
        assert_eq!(ack.receipt.operation_id, request.operation_id);
        assert_eq!(ack.worker.state, WorkerStateV1::Terminal);
        assert!(!ack.worker.quota_held);
        let usage = fixture.usage();
        let [allocation] = usage.as_slice() else {
            panic!("one measured allocation required")
        };
        assert_eq!(allocation.terminal_observation_id, request.operation_id);
        assert!(!allocation.billable);

        runtime.block_on(fixture.lose_captured_audit_reply("session.declared"));
        let (local, central) = fixture.capture_publication(normalized);
        assert_eq!(local, [None]);
        let [committed_sequence] = central.as_slice() else {
            panic!("one committed normalised event required")
        };
        assert!(*committed_sequence > ack.receipt.audit_seq);
        for event in [coverage, result] {
            let (local, central) = fixture.capture_publication(event);
            assert!(local.is_empty() && central.is_empty());
        }
        assert_eq!(fixture.prepared_capture_events(), capture);
        assert!(!fixture.result_publication_snapshot().output_acknowledged);

        fixture
            .run_sync(runtime)
            .expect("Full3 resumes the frozen capture after the lost acknowledgement");
        let mut previous_sequence = ack.receipt.audit_seq;
        for event in &capture {
            let (local, central) = fixture.capture_publication(event);
            let ([Some(local_sequence)], [central_sequence]) =
                (local.as_slice(), central.as_slice())
            else {
                panic!("one confirmed local and central receipt required per capture event")
            };
            assert_eq!(local_sequence, central_sequence);
            if event["kind"] == "session.declared" {
                assert_eq!(central_sequence, committed_sequence);
            }
            assert!(*central_sequence > previous_sequence);
            previous_sequence = *central_sequence;
        }
        assert!(fixture.result_publication_snapshot().output_acknowledged);
        assert_eq!(
            serde_json::to_value(fixture.observations(RuntimeStatusV1::Exited)).unwrap(),
            serde_json::to_value(terminal).unwrap()
        );
        assert_eq!(fixture.usage(), usage);
        assert_eq!(fixture.worker().state, WorkerStateV1::Terminal);
        assert!(!fixture.worker().quota_held);
        assert_no_restart(fixture, &claim);
    });
}

#[test]
fn resumed_terminal_worker_reconciles_cleanup_only_for_its_observed_container() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    let fixture = runtime.block_on(RecoveryFixture::new(Case::TerminalCleanupRecovery));
    assert_eq!(fixture.worker().cleanup_removed, None);
    runtime.block_on(fixture.record_fixture_cleanup(false));
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Terminal);
    assert!(!before.quota_held);
    assert!(!fixture.cancel_present());
    assert_eq!(before.cleanup_removed, Some(false));
    assert!(fixture.completed_cleanup_receipts().is_empty());
    let usage = fixture.usage();
    assert_eq!(usage.len(), 1);
    let arm_claim = fixture.arm_claim_snapshot();
    let publication = fixture.result_publication_snapshot();
    assert!(publication.output_acknowledged);
    assert_eq!(publication.stored_result_events.len(), 1);
    let cid = before.attempt.container_id.as_deref().unwrap();
    let inspect = format!("inspect {cid}");
    let cleanup = format!("rm {cid}");

    fixture.set_case(Case::UnknownContainer);
    let unavailable = fixture.run_sync(&runtime);
    assert_eq!(fixture.worker().revision, before.revision);
    assert!(fixture.completed_cleanup_receipts().is_empty());
    let unavailable_calls = fixture.runtime_calls();
    assert!(!unavailable_calls.contains(&cleanup));

    fixture.set_case(Case::TerminalCleanupRecovery);
    fixture
        .run_sync(&runtime)
        .expect("the same observed terminal container can be removed");
    let after = fixture.worker();
    assert_eq!(after.cleanup_removed, Some(true));
    assert_eq!(after.revision, before.revision + 1);
    assert!(unavailable.is_err(), "absence does not prove cleanup");
    assert_eq!(after.worker_id, before.worker_id);
    assert_eq!(after.attempt.attempt_id, before.attempt.attempt_id);
    assert_eq!(after.attempt.container_id, before.attempt.container_id);
    assert_eq!(after.state, WorkerStateV1::Terminal);
    assert!(!after.quota_held);
    let receipts = fixture.completed_cleanup_receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].revision, Some(after.revision));
    assert!(receipts[0].audit_seq > 0);
    let calls = fixture.runtime_calls();
    assert_eq!(calls.iter().filter(|call| *call == &cleanup).count(), 1);
    assert!(calls.iter().all(|call| {
        call == "info" || call == "image inspect" || call == &inspect || call == &cleanup
    }));
    let cleanup_at = calls.iter().position(|call| call == &cleanup).unwrap();
    assert!(calls[unavailable_calls.len()..cleanup_at].contains(&inspect));

    fixture
        .run_sync(&runtime)
        .expect("the exact cleanup acknowledgement survives replay");
    assert_eq!(fixture.worker().revision, after.revision);
    assert_eq!(fixture.completed_cleanup_receipts(), receipts);
    assert_eq!(fixture.usage(), usage);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim);
    assert_eq!(fixture.result_publication_snapshot(), publication);
    assert!(
        fixture.runtime_calls()[calls.len()..]
            .iter()
            .all(|call| call == "info" || call == "image inspect")
    );
}

#[test]
fn resumed_terminal_worker_keeps_container_when_cancel_wins_after_inspection() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    let fixture = runtime.block_on(RecoveryFixture::new(Case::TerminalCleanupRecovery));
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Terminal);
    assert_eq!(before.cleanup_removed, None);
    let cleanup = format!("rm {}", before.attempt.container_id.as_deref().unwrap());

    let result = runtime.block_on(fixture.run_invalidated_during_cleanup_authority());
    assert!(
        !fixture.runtime_calls().contains(&cleanup),
        "rm spawned after the execution generation was invalidated"
    );
    assert!(result.is_err());
    assert_eq!(fixture.worker().revision, before.revision);
    assert_eq!(fixture.worker().cleanup_removed, None);
    assert!(fixture.completed_cleanup_receipts().is_empty());
}

#[test]
fn resumed_terminal_worker_keeps_container_when_final_scan_fails() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    let fixture = runtime.block_on(RecoveryFixture::new(Case::TerminalCleanupWithoutScan));
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Terminal);
    assert_eq!(before.cleanup_removed, None);
    let cleanup = format!("rm {}", before.attempt.container_id.as_deref().unwrap());

    // The synthetic engine rejects the final scan's helper inventory.
    assert!(fixture.run_sync(&runtime).is_err());
    let calls = fixture.runtime_calls();
    assert!(calls.iter().any(|call| call.starts_with("ps ")));
    assert!(!calls.contains(&cleanup), "rm must wait for the scan ACK");
    assert_eq!(fixture.worker().revision, before.revision);
    assert_eq!(fixture.worker().cleanup_removed, None);
    assert!(fixture.completed_cleanup_receipts().is_empty());
}

#[test]
fn cancelled_running_worker_reconciles_an_exact_terminal_without_a_new_start() {
    assert_exact_terminal_reconciliation(Case::TerminalAfterCancel);
}

#[test]
fn cancelled_running_worker_reconciles_a_created_owned_snapshot() {
    assert_exact_terminal_reconciliation(Case::TerminalCreatedOwned);
}

fn assert_exact_terminal_reconciliation(case: Case) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    eprintln!("cancelled recovery phase=setup_start");
    let fixture = runtime.block_on(RecoveryFixture::new(case));
    eprintln!("cancelled recovery phase=setup_complete");
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Running);
    assert!(before.quota_held);
    eprintln!("cancelled recovery phase=before_worker_verified");
    assert!(fixture.usage().is_empty());
    eprintln!("cancelled recovery phase=before_allocation_verified");
    assert!(fixture.cancel_present());
    let durable_cancel = fixture.cancel_id();
    eprintln!("cancelled recovery phase=before_cancel_verified");
    let worker_id = before.worker_id.clone();
    let attempt_id = before.attempt.attempt_id.clone();
    let cid = before
        .attempt
        .container_id
        .clone()
        .expect("running worker has its durable CID");
    let started_at = before
        .observed_started_at
        .clone()
        .expect("running worker has a durable StartedAt");
    let arm_claim_before = fixture.arm_claim_snapshot();
    eprintln!("cancelled recovery phase=before_arm_claim_snapshot_ready");
    let runtime_calls_before = fixture.runtime_calls();
    assert!(runtime_calls_before.is_empty());

    eprintln!("cancelled recovery phase=run_start");
    let run = fixture.run_sync(&runtime);
    if run.is_err() {
        eprintln!("cancelled recovery phase=run_returned_err");
        fixture.report_post_run_diagnostic();
        eprintln!("cancelled recovery phase=post_run_diagnostic_complete");
    }
    run.expect("exact terminal observation should reconcile the cancelled worker");
    eprintln!("cancelled recovery phase=run_complete");

    let after = fixture.worker();
    assert_eq!(after.state, WorkerStateV1::Terminal);
    assert!(!after.quota_held);
    assert_eq!(after.worker_id, worker_id);
    assert_eq!(after.attempt.attempt_id, attempt_id);
    assert_eq!(after.attempt.container_id.as_deref(), Some(cid.as_str()));
    assert!(fixture.cancel_present());
    assert_eq!(fixture.cancel_id(), durable_cancel);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    let runtime_calls = fixture.runtime_calls();
    assert!(
        runtime_calls
            .iter()
            .all(|line| matches!(line.split_whitespace().next(), Some("info" | "inspect"))),
        "cancelled recovery must use read-only runtime calls only"
    );
    assert!(
        runtime_calls
            .iter()
            .any(|line| line == &format!("inspect {cid}")),
        "recovery did not inspect the exact retained CID"
    );

    let usage = fixture.usage();
    assert_eq!(usage.len(), 1);
    let allocation = &usage[0];
    let duration_ns = allocation.duration_ns.parse::<u128>().unwrap();
    assert_eq!(duration_ns, 2_000_000_000);
    let started = chrono::DateTime::parse_from_rfc3339(&allocation.started_at).unwrap();
    let finished = chrono::DateTime::parse_from_rfc3339(&allocation.finished_at).unwrap();
    assert_eq!(
        u128::try_from(
            finished
                .signed_duration_since(started)
                .num_nanoseconds()
                .unwrap()
        )
        .unwrap(),
        duration_ns
    );
    assert_eq!(allocation.worker_id, worker_id);
    assert_eq!(allocation.attempt_id, attempt_id);
    assert_eq!(allocation.source.container_id, cid);
    assert_eq!(allocation.started_at, "2026-10-30T12:00:00.000000000Z");
    assert_eq!(allocation.started_at, started_at);
    assert_eq!(allocation.finished_at, "2026-10-30T12:00:02.000000000Z");
    assert_eq!(
        allocation.cpu_millicore_nanoseconds,
        (duration_ns * u128::from(after.launch.cpu_millis)).to_string()
    );
    assert_eq!(
        allocation.memory_byte_nanoseconds,
        (duration_ns * u128::from(after.launch.memory_bytes)).to_string()
    );
    assert!(!allocation.billable);

    let terminal_revision = after.revision;
    let committed_allocation = usage;
    fixture
        .run_sync(&runtime)
        .expect("replaying a terminal cancelled worker should remain successful");
    let replayed = fixture.worker();
    assert_eq!(replayed.state, WorkerStateV1::Terminal);
    assert!(!replayed.quota_held);
    assert_eq!(replayed.revision, terminal_revision);
    assert_eq!(fixture.usage(), committed_allocation);
    assert_eq!(fixture.cancel_id(), durable_cancel);
    assert!(fixture.cancel_present());
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    assert!(
        fixture
            .runtime_calls()
            .iter()
            .all(|line| { line == "info" || line == &format!("inspect {cid}") })
    );
}

#[test]
fn cancelled_terminal_ack_loss_replays_result_publication_exactly_once() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    let fixture = runtime.block_on(RecoveryFixture::new(Case::TerminalAfterCancel));
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Running);
    assert!(before.quota_held);
    assert!(fixture.usage().is_empty());
    let cancel_id = fixture.cancel_id();
    let worker_id = before.worker_id.clone();
    let attempt_id = before.attempt.attempt_id.clone();
    let cid = before
        .attempt
        .container_id
        .clone()
        .expect("running worker has its durable CID");
    let arm_claim_before = fixture.arm_claim_snapshot();
    let publication_before = fixture.result_publication_snapshot();
    assert!(!publication_before.output_acknowledged);
    assert!(publication_before.result_outbox.is_empty());
    assert!(publication_before.stored_result_events.is_empty());

    fixture.arm_transition_response_cut();
    assert!(fixture.transition_response_cut_pending());
    assert!(
        fixture.run_sync(&runtime).is_err(),
        "the committed transition response should be lost to the caller"
    );
    assert!(!fixture.transition_response_cut_pending());

    let committed = fixture.worker();
    assert_eq!(committed.state, WorkerStateV1::Terminal);
    assert!(!committed.quota_held);
    assert_eq!(committed.worker_id, worker_id);
    assert_eq!(committed.attempt.attempt_id, attempt_id);
    assert_eq!(
        committed.attempt.container_id.as_deref(),
        Some(cid.as_str())
    );
    let committed_usage = fixture.usage();
    assert_eq!(committed_usage.len(), 1);
    assert!(!committed_usage[0].billable);
    assert!(fixture.cancel_present());
    assert_eq!(fixture.cancel_id(), cancel_id);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    let pending_publication = fixture.result_publication_snapshot();
    assert!(!pending_publication.output_acknowledged);
    assert_eq!(pending_publication.result_outbox.len(), 1);
    let result_event_id = pending_publication.result_outbox[0].0;
    assert_eq!(pending_publication.result_outbox[0].1, None);
    assert!(pending_publication.stored_result_events.is_empty());
    let runtime_calls_after_first_run = fixture.runtime_calls();

    fixture
        .run_sync(&runtime)
        .expect("retry should finish pending acknowledgement and result publication");
    let after_retry = fixture.worker();
    assert_eq!(after_retry.state, WorkerStateV1::Terminal);
    assert!(!after_retry.quota_held);
    assert_eq!(fixture.usage(), committed_usage);
    assert!(fixture.cancel_present());
    assert_eq!(fixture.cancel_id(), cancel_id);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    let published = fixture.result_publication_snapshot();
    assert!(published.output_acknowledged);
    assert_eq!(published.result_outbox.len(), 1);
    assert_eq!(published.result_outbox[0].0, result_event_id);
    let audit_seq = published.result_outbox[0]
        .1
        .expect("result event must have a durable audit acknowledgement");
    assert_eq!(published.stored_result_events.len(), 1);
    assert_eq!(
        published.stored_result_events[0].0,
        result_event_id.to_string()
    );
    assert_eq!(published.stored_result_events[0].1, audit_seq);
    assert!(
        fixture
            .runtime_calls()
            .iter()
            .all(|line| { line == "info" || line == &format!("inspect {cid}") })
    );
    assert_eq!(fixture.runtime_calls(), runtime_calls_after_first_run);

    let publication_after_success = fixture.result_publication_snapshot();
    let terminal_revision = after_retry.revision;
    fixture
        .run_sync(&runtime)
        .expect("replaying an acknowledged terminal result should remain successful");
    let after_terminal_replay = fixture.worker();
    assert_eq!(after_terminal_replay.state, WorkerStateV1::Terminal);
    assert!(!after_terminal_replay.quota_held);
    assert_eq!(after_terminal_replay.revision, terminal_revision);
    assert_eq!(fixture.usage(), committed_usage);
    assert!(fixture.cancel_present());
    assert_eq!(fixture.cancel_id(), cancel_id);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    assert_eq!(
        fixture.result_publication_snapshot(),
        publication_after_success
    );
    assert_eq!(fixture.runtime_calls(), runtime_calls_after_first_run);
}

#[test]
fn cancelled_running_worker_rejects_divergent_runtime_observations_without_mutation() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should initialize");
    let fixture = runtime.block_on(RecoveryFixture::new(Case::TerminalAfterCancel));
    let before = fixture.worker();
    assert_eq!(before.state, WorkerStateV1::Running);
    assert!(before.quota_held);
    assert!(fixture.usage().is_empty());
    let worker_revision = before.revision;
    let worker_id = before.worker_id.clone();
    let attempt_id = before.attempt.attempt_id.clone();
    let cancel_id = fixture.cancel_id();
    let cid = before
        .attempt
        .container_id
        .clone()
        .expect("running worker has its durable CID");
    let arm_claim_before = fixture.arm_claim_snapshot();

    for (label, case) in [
        ("still-running", Case::StillRunning),
        ("unknown-container", Case::UnknownContainer),
        ("changed-cid", Case::ChangedCid),
        ("changed-image", Case::ChangedImage),
        ("changed-configuration", Case::ChangedConfiguration),
        ("restart-count", Case::Restarted),
        ("changed-started-at", Case::ChangedStartedAt),
        ("missing-started-at", Case::MissingStartedAt),
    ] {
        eprintln!("cancelled recovery invalid observation={label}");
        fixture.set_case(case);
        assert!(
            fixture.run_sync(&runtime).is_err(),
            "{label} observation must not reconcile the cancelled worker"
        );
        let after = fixture.worker();
        assert_eq!(after.state, WorkerStateV1::Running, "{label}");
        assert!(after.quota_held, "{label}");
        assert_eq!(after.revision, worker_revision, "{label}");
        assert_eq!(after.worker_id, worker_id, "{label}");
        assert_eq!(after.attempt.attempt_id, attempt_id, "{label}");
        assert_eq!(
            after.attempt.container_id.as_deref(),
            Some(cid.as_str()),
            "{label}"
        );
        assert!(fixture.usage().is_empty(), "{label}");
        assert_eq!(fixture.cancel_id(), cancel_id, "{label}");
        assert!(fixture.cancel_present(), "{label}");
        assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before, "{label}");
        assert!(
            fixture
                .runtime_calls()
                .iter()
                .all(|line| { line == "info" || line == &format!("inspect {cid}") }),
            "{label} must not start or clean up a runtime instance"
        );
    }

    fixture.set_case(Case::TerminalAfterCancel);
    fixture
        .run_sync(&runtime)
        .expect("a later exact terminal observation should remain retryable");
    let terminal = fixture.worker();
    assert_eq!(terminal.state, WorkerStateV1::Terminal);
    assert!(!terminal.quota_held);
    assert_eq!(terminal.worker_id, worker_id);
    assert_eq!(terminal.attempt.attempt_id, attempt_id);
    assert_eq!(terminal.attempt.container_id.as_deref(), Some(cid.as_str()));
    assert!(fixture.cancel_present());
    assert_eq!(fixture.cancel_id(), cancel_id);
    assert_eq!(fixture.arm_claim_snapshot(), arm_claim_before);
    assert_eq!(fixture.usage().len(), 1);
    assert!(
        fixture
            .runtime_calls()
            .iter()
            .all(|line| { line == "info" || line == &format!("inspect {cid}") })
    );
}
