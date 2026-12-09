//! Durable Full3 assignment data. A loaded binding is never an original-actor
//! witness, an authenticated connection, or authority to retire an actor.
use super::{
    journal::{JournalError, JournalResult},
    retirement::{LedgerIdentityV1, RetirementDigestV1, strict_uuid},
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        broker::{
            checkpoint::{BrokerCheckpointV2, SupervisionCheckpointV1},
            intent::ExecutionIntentV1,
            lifecycle::BrokerCheckpointV3,
            retirement::GenesisCoreV1,
        },
        control::{
            ArmReceiptV1, ArmSubjectV1, ArmV1, ArmedStartClaimV1, HelperPermissionV1,
            HelperPurposeV1, HelperStartClaimV1, MutationReceiptV1,
        },
        runner::CheckpointPayloadV1,
    };
    use serde_json::json;

    fn binding() -> Full3RegistrationBindingV1 {
        let genesis = GenesisCoreV1::new(
            Uuid::from_u128(1),
            Uuid::from_u128(2),
            Uuid::from_u128(3),
            [1, 2, 3, 4, 5, 6],
        )
        .unwrap();
        Full3RegistrationBindingV1::new(
            Uuid::from_u128(4),
            RetirementDigestV1::parse(&"a".repeat(64)).unwrap(),
            LedgerIdentityV1::from_genesis(&genesis).unwrap(),
            Uuid::from_u128(5),
        )
        .unwrap()
    }

    // Data-only codec fixtures. They never construct Unused, Authorized,
    // VerifiedRetirementReceipt or a retained JoinHandle witness.
    fn pending_data() -> PendingRetirementV1 {
        use crate::broker::retirement::{RetirementEvidenceV1, RetirementIdentityV1};
        let arm:crate::control::ArmV1=serde_json::from_value(json!({"version":1,"operation_id":Uuid::from_u128(10),
            "worker_id":Uuid::from_u128(11),"attempt_id":Uuid::from_u128(12),"expected_revision":1,"intent_hash":"e".repeat(64),
            "subject":{"kind":"worker"},"inspection":{"authority_id":Uuid::from_u128(13),"runtime_kind":"docker",
            "container_id":"a".repeat(64),"stable_name":"data-only","volume_name":"data-only-work","image_id":format!("sha256:{}","b".repeat(64)),
            "spec_hash":"d".repeat(64),"cpu_millis":1000,"memory_bytes":1073741824_u64,"pids_limit":256,"network":"none","security_preset":"fixed_sandbox_v2","restart_policy":"no"},
            "authority_binding_hash":"f".repeat(64),"configuration_fingerprint_version":2,"configuration_fingerprint":"c".repeat(64),
            "clock":{"version":1,"method":"darwin_mach_continuous_v1","boot_id":Uuid::from_u128(14),"continuous_ns_decimal":"1","observed_utc":null},
            "timeout_seconds":60,"deadline_ns_decimal":"60000000001"})).unwrap();
        let receipt:crate::control::ArmReceiptV1=serde_json::from_value(json!({"version":1,"arm_id":arm.operation_id,"worker_id":arm.worker_id,"attempt_id":arm.attempt_id,
            "input_hash":arm.input_hash().unwrap(),"control_namespace_uuid":Uuid::from_u128(15),"audit_seq":1,"audit_hash":"b".repeat(64)})).unwrap();
        let scope = JournalScopeV1::new(
            Uuid::from_u128(1),
            "tenant-data",
            "http://127.0.0.1:8787",
            Uuid::from_u128(15),
            "data-only",
        )
        .unwrap();
        let identity = RetirementIdentityV1::new(
            scope,
            Uuid::from_u128(16),
            RetirementDigestV1::parse(&"e".repeat(64)).unwrap(),
            arm,
            receipt,
            RetirementDigestV1::parse(&"d".repeat(64)).unwrap(),
            Uuid::from_u128(5),
            0,
            Uuid::from_u128(17),
            crate::broker::retirement::RetirementReasonV1::UnusedPrepareRevoked,
        )
        .unwrap();
        let evidence = RetirementEvidenceV1::new(
            identity.digest().unwrap(),
            Uuid::from_u128(18),
            Uuid::from_u128(19),
        )
        .unwrap();
        PendingRetirementV1::new(
            identity,
            evidence,
            Uuid::from_u128(20),
            RetirementDigestV1::parse(&"a".repeat(64)).unwrap(),
            Uuid::from_u128(21),
            1024 * 1024,
            4096,
        )
        .unwrap()
    }

    // These closed records exercise claim-scope refusal only. They are not
    // Store acknowledgements, native ownership or a retirement capability.
    fn claim_scope_receipt(arm: &ArmV1) -> ArmReceiptV1 {
        let mut receipt = pending_data().identity().arm_receipt().clone();
        receipt.arm_id = arm.operation_id.clone();
        receipt.input_hash = arm.input_hash().unwrap();
        receipt.validate_for_arm(arm).unwrap();
        receipt
    }

    fn parent_worker_claim() -> SupervisionOperationV1 {
        let arm = pending_data().identity().arm().clone();
        let request = ArmedStartClaimV1 {
            version: 1,
            operation_id: Uuid::from_u128(30).to_string(),
            worker_id: arm.worker_id.clone(),
            attempt_id: arm.attempt_id.clone(),
            expected_revision: arm.expected_revision,
            emitter_id: Uuid::from_u128(31).to_string(),
            arm_receipt: claim_scope_receipt(&arm),
            clock_check: arm.clock.clone(),
        };
        request.validate_for_arm(&arm).unwrap();
        SupervisionOperationV1::WorkerClaim {
            request,
            response: None,
        }
    }

    fn post_worker_helper_arm(purpose: HelperPurposeV1) -> ArmV1 {
        let mut arm = pending_data().identity().arm().clone();
        let receipt = MutationReceiptV1 {
            operation_id: Uuid::from_u128(40).to_string(),
            worker_id: Some(arm.worker_id.clone()),
            revision: None,
            input_hash: "a".repeat(64),
            audit_seq: 2,
            audit_hash: "b".repeat(64),
        };
        let permission = match purpose {
            HelperPurposeV1::Export => HelperPermissionV1::Export {
                receipt,
                destination_ref: Uuid::from_u128(41).to_string(),
                destination_intent_hash: "c".repeat(64),
            },
            HelperPurposeV1::ImportVerification => HelperPermissionV1::ImportVerification {
                import_helper_id: Uuid::from_u128(42).to_string(),
                import_arm: claim_scope_receipt(&arm),
                import_terminal: receipt,
                manifest_digest: "d".repeat(64),
            },
            _ => panic!("unsupported claim-scope fixture purpose"),
        };
        arm.operation_id = Uuid::from_u128(43).to_string();
        arm.subject = ArmSubjectV1::Helper {
            helper_id: Uuid::from_u128(44).to_string(),
            purpose,
            policy_version: 1,
            permission: Box::new(permission),
        };
        arm.timeout_seconds = 120;
        arm.deadline_ns_decimal = "120000000001".into();
        arm.validate().unwrap();
        arm
    }

    fn claim_scope_outbox(operations: Vec<SupervisionOperationV1>) -> BrokerCheckpointV4 {
        let intent = ExecutionIntentV1::from_bytes(include_bytes!(
            "../../tests/fixtures/broker_intent-v1.canonical.json"
        ))
        .unwrap();
        let broker = BrokerCheckpointV2::new(
            CheckpointPayloadV1::initial(&intent).unwrap(),
            SupervisionCheckpointV1::new(Uuid::from_u128(15), Vec::new(), operations).unwrap(),
        )
        .unwrap();
        BrokerCheckpointV4::new(
            BrokerCheckpointV3::new(broker, Vec::new()).unwrap(),
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn post_worker_export_and_verification_keep_their_own_unclaimed_subject() {
        let outbox = claim_scope_outbox(vec![parent_worker_claim()]);
        for purpose in [HelperPurposeV1::Export, HelperPurposeV1::ImportVerification] {
            let helper = post_worker_helper_arm(purpose);
            assert_eq!(ensure_unclaimed(&outbox, &helper), Ok(()), "{purpose:?}");
        }
    }

    #[test]
    fn worker_claim_still_blocks_the_worker_attempt_including_another_arm_id() {
        let outbox = claim_scope_outbox(vec![parent_worker_claim()]);
        let mut worker = pending_data().identity().arm().clone();
        assert_eq!(
            ensure_unclaimed(&outbox, &worker),
            Err(JournalError::Conflict)
        );
        worker.operation_id = Uuid::from_u128(50).to_string();
        worker.validate().unwrap();
        assert_eq!(
            ensure_unclaimed(&outbox, &worker),
            Err(JournalError::Conflict)
        );
    }

    #[test]
    fn helper_claim_blocks_its_own_subject_without_blocking_a_sibling() {
        let helper = post_worker_helper_arm(HelperPurposeV1::Export);
        let ArmSubjectV1::Helper { helper_id, .. } = &helper.subject else {
            panic!("helper fixture subject missing");
        };
        let request = HelperStartClaimV1 {
            version: 1,
            operation_id: Uuid::from_u128(51).to_string(),
            helper_id: helper_id.clone(),
            emitter_id: Uuid::from_u128(52).to_string(),
            arm_receipt: claim_scope_receipt(&helper),
            clock_check: helper.clock.clone(),
        };
        request.validate_for_arm(&helper).unwrap();
        let outbox = claim_scope_outbox(vec![SupervisionOperationV1::HelperClaim {
            request,
            response: None,
        }]);
        assert_eq!(
            ensure_unclaimed(&outbox, &helper),
            Err(JournalError::Conflict)
        );
        let mut sibling = helper.clone();
        if let ArmSubjectV1::Helper { helper_id, .. } = &mut sibling.subject {
            *helper_id = Uuid::from_u128(53).to_string();
        }
        sibling.operation_id = Uuid::from_u128(54).to_string();
        sibling.validate().unwrap();
        assert_eq!(ensure_unclaimed(&outbox, &sibling), Ok(()));
    }

    #[test]
    fn acknowledged_terminal_requires_confirmed_claim_and_exited_observation() {
        use crate::control::{
            ClaimDispositionV1, DecisionPhaseV1, DecisionReceiptV1, HelperClaimResultV1,
            HelperObservationV1, LaunchSpecV1, MutationResultV1, NetworkV1, RestartPolicyV1,
            RuntimeKindV1, RuntimeObservationV1, RuntimeStatusV1, SecurityPresetV1,
            WorkerAttemptV1, WorkerMutationV1, WorkerStateV1, WorkerTransitionV1, WorkerV1,
        };
        use crate::model::CommandSpec;

        // 1. Helper Arm coverage (Export helper).
        let helper = post_worker_helper_arm(HelperPurposeV1::Export);
        let receipt = claim_scope_receipt(&helper);
        let ArmSubjectV1::Helper { helper_id, .. } = &helper.subject else {
            panic!("helper fixture subject missing");
        };
        let claim_req = HelperStartClaimV1 {
            version: 1,
            operation_id: Uuid::from_u128(60).to_string(),
            helper_id: helper_id.clone(),
            emitter_id: Uuid::from_u128(61).to_string(),
            arm_receipt: receipt.clone(),
            clock_check: helper.clock.clone(),
        };
        let claim_ack = HelperClaimResultV1 {
            receipt: MutationReceiptV1 {
                operation_id: claim_req.operation_id.clone(),
                worker_id: Some(helper.worker_id.clone()),
                revision: None,
                input_hash: claim_req.input_hash().unwrap(),
                audit_seq: 10,
                audit_hash: "a".repeat(64),
            },
            disposition: ClaimDispositionV1::EmitOnce,
        };
        let exited = RuntimeObservationV1 {
            inspection: helper.inspection.clone(),
            observed_at: "2026-10-30T12:00:02Z".into(),
            status: RuntimeStatusV1::Exited,
            running: Some(false),
            started_at: Some("2026-10-30T12:00:00Z".into()),
            finished_at: Some("2026-10-30T12:00:02Z".into()),
            exit_code: Some(0),
            oom_killed: Some(false),
            restart_count: Some(0),
        };
        let obs_req = HelperObservationV1 {
            version: 1,
            operation_id: Uuid::from_u128(62).to_string(),
            helper_id: helper_id.clone(),
            arm_receipt: receipt.clone(),
            observation: exited.clone(),
            verification: None,
        };
        let obs_ack = MutationReceiptV1 {
            operation_id: obs_req.operation_id.clone(),
            worker_id: Some(helper.worker_id.clone()),
            revision: None,
            input_hash: obs_req.input_hash().unwrap(),
            audit_seq: 11,
            audit_hash: "b".repeat(64),
        };

        // Unacknowledged observation must be rejected.
        let unacked = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req.clone(),
                response: Some(claim_ack.clone()),
            },
            SupervisionOperationV1::HelperObservation {
                request: obs_req.clone(),
                response: None,
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&unacked, &helper, &receipt),
            Err(JournalError::Conflict)
        );

        // Running (non-exited) observation must be rejected.
        let mut running_obs = obs_req.clone();
        running_obs.observation.status = RuntimeStatusV1::Running;
        running_obs.observation.running = Some(true);
        running_obs.observation.finished_at = None;
        running_obs.observation.exit_code = None;
        let running = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req.clone(),
                response: Some(claim_ack.clone()),
            },
            SupervisionOperationV1::HelperObservation {
                request: running_obs,
                response: Some(obs_ack.clone()),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&running, &helper, &receipt),
            Err(JournalError::Conflict)
        );

        // Unclaimed (pending claim) helper must be rejected.
        let unclaimed = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req.clone(),
                response: None,
            },
            SupervisionOperationV1::HelperObservation {
                request: obs_req.clone(),
                response: Some(obs_ack.clone()),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&unclaimed, &helper, &receipt),
            Err(JournalError::Conflict)
        );

        // Mismatched arm_receipt on HelperClaim must be rejected.
        let mut wrong_claim = claim_req.clone();
        wrong_claim.arm_receipt.audit_hash = "9".repeat(64);
        let wrong_claim_box = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: wrong_claim,
                response: Some(claim_ack.clone()),
            },
            SupervisionOperationV1::HelperObservation {
                request: obs_req.clone(),
                response: Some(obs_ack.clone()),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&wrong_claim_box, &helper, &receipt),
            Err(JournalError::Conflict)
        );

        // Stale audit_seq (claim <= arm or observation <= claim) must be rejected.
        let mut stale_obs_ack = obs_ack.clone();
        stale_obs_ack.audit_seq = claim_ack.receipt.audit_seq;
        let stale_obs = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req.clone(),
                response: Some(claim_ack.clone()),
            },
            SupervisionOperationV1::HelperObservation {
                request: obs_req.clone(),
                response: Some(stale_obs_ack),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&stale_obs, &helper, &receipt),
            Err(JournalError::Conflict)
        );

        // Gateway-acknowledged claim + Exited observation must succeed.
        let confirmed = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req.clone(),
                response: Some(claim_ack.clone()),
            },
            SupervisionOperationV1::HelperObservation {
                request: obs_req.clone(),
                response: Some(obs_ack.clone()),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&confirmed, &helper, &receipt),
            Ok(())
        );

        // Gateway-acknowledged claim + Dead observation must also succeed.
        let mut dead_obs = obs_req;
        dead_obs.observation.status = RuntimeStatusV1::Dead;
        let dead_confirmed = claim_scope_outbox(vec![
            SupervisionOperationV1::HelperClaim {
                request: claim_req,
                response: Some(claim_ack),
            },
            SupervisionOperationV1::HelperObservation {
                request: dead_obs,
                response: Some(obs_ack),
            },
        ]);
        assert_eq!(
            ensure_acknowledged_terminal(&dead_confirmed, &helper, &receipt),
            Ok(())
        );

        // 2. Worker Arm coverage (Terminal && !quota_held + acked claim + acked Observe).
        let worker_arm = pending_data().identity().arm().clone();
        let worker_receipt = claim_scope_receipt(&worker_arm);
        let worker_exited = RuntimeObservationV1 {
            inspection: worker_arm.inspection.clone(),
            observed_at: "2026-10-30T12:00:02Z".into(),
            status: RuntimeStatusV1::Exited,
            running: Some(false),
            started_at: Some("2026-10-30T12:00:00Z".into()),
            finished_at: Some("2026-10-30T12:00:02Z".into()),
            exit_code: Some(0),
            oom_killed: Some(false),
            restart_count: Some(0),
        };
        let make_worker = |state: WorkerStateV1, quota_held: bool, rev: u64| WorkerV1 {
            worker_id: worker_arm.worker_id.clone(),
            admission_operation_id: Uuid::from_u128(70).to_string(),
            request_id: Uuid::from_u128(71).to_string(),
            receipt: DecisionReceiptV1 {
                version: 1,
                request_id: Uuid::from_u128(71).to_string(),
                request_hash: "a".repeat(64),
                phase: DecisionPhaseV1::Initial,
                audit_seq: 1,
                audit_hash: "b".repeat(64),
            },
            launch: LaunchSpecV1 {
                conversation: None,
                version: 1,
                session_id: Uuid::from_u128(72).to_string(),
                command: CommandSpec {
                    argv: vec!["/usr/bin/id".into()],
                    cwd: "/workspace".into(),
                },
                profile: "strict".into(),
                runtime_kind: RuntimeKindV1::Docker,
                authority_id: worker_arm.inspection.authority_id.clone(),
                image_ref: "agentsandbox-worker:local".into(),
                image_id: worker_arm.inspection.image_id.clone(),
                network: NetworkV1::None,
                cpu_millis: 2000,
                memory_bytes: 1_073_741_824,
                pids_limit: 256,
                timeout_seconds: 60,
                security_preset: SecurityPresetV1::FixedSandboxV2,
                restart_policy: RestartPolicyV1::No,
                workspace_manifest_digest: "c".repeat(64),
                workspace_import_policy_version: 1,
                provider: "generic".into(),
                capture_output: false,
                credential_binding_id: None,
                credential_names: Vec::new(),
                provider_resolution: None,
                egress: None,
            },
            spec_hash: worker_arm.inspection.spec_hash.clone(),
            policy_hash: "d".repeat(64),
            state,
            quota_held,
            revision: rev,
            attempt: WorkerAttemptV1 {
                attempt_id: worker_arm.attempt_id.clone(),
                stable_name: worker_arm.inspection.stable_name.clone(),
                volume_name: worker_arm.inspection.volume_name.clone(),
                container_id: Some(worker_arm.inspection.container_id.clone()),
                created_inspection: Some(worker_arm.inspection.clone()),
                create_operation_id: Some(Uuid::from_u128(73).to_string()),
                start_operation_id: Some(Uuid::from_u128(74).to_string()),
                start_emitter_id: Some(Uuid::from_u128(75).to_string()),
            },
            observed_started_at: Some("2026-10-30T12:00:00Z".into()),
            allocation_inconsistent: false,
            last_observation: Some(worker_exited.clone()),
            unknown_reason: None,
            cleanup_removed: None,
            cleanup_error: None,
        };
        let worker_claim_req = ArmedStartClaimV1 {
            version: 1,
            operation_id: Uuid::from_u128(74).to_string(),
            worker_id: worker_arm.worker_id.clone(),
            attempt_id: worker_arm.attempt_id.clone(),
            expected_revision: worker_arm.expected_revision,
            emitter_id: Uuid::from_u128(75).to_string(),
            arm_receipt: worker_receipt.clone(),
            clock_check: worker_arm.clock.clone(),
        };
        let worker_claim_ack = MutationResultV1 {
            worker: make_worker(WorkerStateV1::StartIssued, true, 2),
            receipt: MutationReceiptV1 {
                operation_id: worker_claim_req.operation_id.clone(),
                worker_id: Some(worker_arm.worker_id.clone()),
                revision: Some(2),
                input_hash: "e".repeat(64),
                audit_seq: 10,
                audit_hash: "f".repeat(64),
            },
            disposition: Some(ClaimDispositionV1::EmitOnce),
        };
        let terminal_worker = make_worker(WorkerStateV1::Terminal, false, 3);
        let worker_obs_req = WorkerMutationV1 {
            version: 1,
            operation_id: Uuid::from_u128(76).to_string(),
            worker_id: worker_arm.worker_id.clone(),
            attempt_id: worker_arm.attempt_id.clone(),
            expected_revision: 2,
            transition: WorkerTransitionV1::Observe {
                observation: worker_exited.clone(),
            },
        };
        let worker_obs_ack = MutationResultV1 {
            worker: terminal_worker.clone(),
            receipt: MutationReceiptV1 {
                operation_id: worker_obs_req.operation_id.clone(),
                worker_id: Some(worker_arm.worker_id.clone()),
                revision: Some(3),
                input_hash: "1".repeat(64),
                audit_seq: 12,
                audit_hash: "2".repeat(64),
            },
            disposition: None,
        };
        let sup_ok = SupervisionCheckpointV1::new(
            Uuid::from_u128(15),
            Vec::new(),
            vec![
                SupervisionOperationV1::WorkerClaim {
                    request: worker_claim_req.clone(),
                    response: Some(worker_claim_ack.clone()),
                },
                SupervisionOperationV1::WorkerMutation {
                    request: worker_obs_req.clone(),
                    response: Some(worker_obs_ack.clone()),
                },
            ],
        )
        .unwrap();
        assert_eq!(
            is_arm_acknowledged_terminal(
                &sup_ok,
                Some(&terminal_worker),
                &worker_arm,
                &worker_receipt
            ),
            Ok(true)
        );
        // Running or still-holding-quota worker must be rejected.
        let running_worker = make_worker(WorkerStateV1::Running, true, 3);
        assert_eq!(
            is_arm_acknowledged_terminal(
                &sup_ok,
                Some(&running_worker),
                &worker_arm,
                &worker_receipt
            ),
            Ok(false)
        );
        let quota_held_worker = make_worker(WorkerStateV1::Terminal, true, 3);
        assert_eq!(
            is_arm_acknowledged_terminal(
                &sup_ok,
                Some(&quota_held_worker),
                &worker_arm,
                &worker_receipt
            ),
            Ok(false)
        );
        // Stale claim audit_seq (<= arm_receipt.audit_seq) must be rejected.
        let mut stale_claim_ack = worker_claim_ack;
        stale_claim_ack.receipt.audit_seq = worker_receipt.audit_seq;
        let sup_stale = SupervisionCheckpointV1::new(
            Uuid::from_u128(15),
            Vec::new(),
            vec![
                SupervisionOperationV1::WorkerClaim {
                    request: worker_claim_req,
                    response: Some(stale_claim_ack),
                },
                SupervisionOperationV1::WorkerMutation {
                    request: worker_obs_req,
                    response: Some(worker_obs_ack),
                },
            ],
        )
        .unwrap();
        assert_eq!(
            is_arm_acknowledged_terminal(
                &sup_stale,
                Some(&terminal_worker),
                &worker_arm,
                &worker_receipt
            ),
            Ok(false)
        );
    }

    #[test]
    fn pending_retirement_codec_uses_frozen_fields_and_explicit_ack() {
        let pending = pending_data();
        let value = serde_json::to_value(&pending).unwrap();
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "audit_ack",
                "evidence",
                "final_event_id",
                "identity",
                "intent_event_id",
                "intent_input_hash",
                "reserved_final_checkpoint_bytes",
                "reserved_final_event_bytes",
                "version"
            ]
        );
        let decoded: PendingRetirementV1 = serde_json::from_value(value.clone()).unwrap();
        assert!(pending.same_request(&decoded).unwrap());
        for key in [
            "audit_ack",
            "intent_input_hash",
            "reserved_final_checkpoint_bytes",
            "reserved_final_event_bytes",
        ] {
            let mut bad = value.clone();
            bad.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<PendingRetirementV1>(bad).is_err());
        }
        let mut insufficient = value.clone();
        insufficient["reserved_final_checkpoint_bytes"] = json!(1);
        assert!(serde_json::from_value::<PendingRetirementV1>(insufficient).is_err());
        let mut bad = value.clone();
        bad["version"] = json!(2);
        assert!(serde_json::from_value::<PendingRetirementV1>(bad).is_err());
        let mut bad = value;
        bad["accepted"] = json!({});
        assert!(serde_json::from_value::<PendingRetirementV1>(bad).is_err());
    }

    #[test]
    fn final_retirement_codec_preserves_pending_and_has_no_closing_or_head_extension() {
        use crate::broker::retirement::{FinalizationCoreV1, JoinedQuiescenceV1, RetiredReceiptV1};
        let mut pending = pending_data();
        pending.audit_ack = Some(
            RetirementAuditAckV1::new(
                pending.intention_event_id(),
                pending.intent_input_hash().clone(),
                1,
            )
            .unwrap(),
        );
        let identity = pending.identity();
        let ledger = binding().ledger().clone();
        let closing = RetirementDigestV1::parse(&"b".repeat(64)).unwrap();
        let tombstone =
            RetiredTombstoneV1::new(ledger.clone(), identity.digest().unwrap(), closing.clone())
                .unwrap()
                .digest()
                .unwrap();
        let joined = JoinedQuiescenceV1::new(
            identity.digest().unwrap(),
            closing.clone(),
            tombstone.clone(),
            *identity.original_epoch(),
            *pending.evidence().original_actor_nonce(),
        )
        .unwrap();
        let core = FinalizationCoreV1::new(identity.digest().unwrap(), closing, tombstone, joined)
            .unwrap();
        let receipt = RetiredReceiptV1::new(
            ledger,
            *identity.retirement_id(),
            identity.digest().unwrap(),
            core,
        )
        .unwrap();
        let final_entry = FinalRetirementV1::new(
            pending.clone(),
            receipt,
            RetirementDigestV1::parse(&"c".repeat(64)).unwrap(),
        )
        .unwrap();
        let value = serde_json::to_value(&final_entry).unwrap();
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(keys, ["final_input_hash", "pending", "receipt", "version"]);
        let decoded: FinalRetirementV1 = serde_json::from_value(value.clone()).unwrap();
        assert!(equal(decoded.pending(), &pending).unwrap());
        for (key, extra) in [
            ("accepted", json!({})),
            ("ledger_head", json!({})),
            ("closing_nonce", json!(Uuid::new_v4())),
        ] {
            let mut bad = value.clone();
            bad[key] = extra;
            assert!(serde_json::from_value::<FinalRetirementV1>(bad).is_err());
        }
        let entry = RetirementEntryV1::Final(Box::new(final_entry));
        let wire = serde_json::to_value(entry).unwrap();
        assert_eq!(wire["kind"], json!("final"));
        assert_eq!(wire.as_object().unwrap().len(), 2);
    }

    #[test]
    fn full3_binding_roundtrips_closed_assignment_without_live_nonce() {
        let value = binding();
        let json = serde_json::to_value(&value).unwrap();
        let decoded: Full3RegistrationBindingV1 = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded.arm_id(), value.arm_id());
        assert_eq!(decoded.original_epoch(), value.original_epoch());
        assert_eq!(decoded.registration_hash(), value.registration_hash());
        assert_eq!(json.as_object().unwrap().len(), 5);
        assert!(json.get("actor_nonce").is_none());
        assert!(json.get("generation").is_none());
    }

    #[test]
    fn full3_binding_rejects_extensions_versions_and_noncanonical_ids() {
        let valid = serde_json::to_value(binding()).unwrap();
        for (key, bad) in [
            ("version", json!(2)),
            ("arm_id", json!(Uuid::nil().to_string())),
            ("original_epoch", json!("00000000000000000000000000000005")),
            ("actor_nonce", json!(Uuid::from_u128(6).to_string())),
        ] {
            let mut value = valid.clone();
            value[key] = bad;
            assert!(serde_json::from_value::<Full3RegistrationBindingV1>(value).is_err());
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Full3RegistrationBindingV1 {
    version: u32,
    arm_id: Uuid,
    registration_hash: RetirementDigestV1,
    ledger: LedgerIdentityV1,
    original_epoch: Uuid,
}

impl<'de> Deserialize<'de> for Full3RegistrationBindingV1 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            #[serde(deserialize_with = "strict_uuid")]
            arm_id: Uuid,
            registration_hash: RetirementDigestV1,
            ledger: LedgerIdentityV1,
            #[serde(deserialize_with = "strict_uuid")]
            original_epoch: Uuid,
        }
        let wire = Wire::deserialize(decoder)
            .map_err(|_| D::Error::custom("invalid private Full3 assignment"))?;
        if wire.version != 1 {
            return Err(D::Error::custom("invalid private Full3 assignment"));
        }
        Self::new(
            wire.arm_id,
            wire.registration_hash,
            wire.ledger,
            wire.original_epoch,
        )
        .map_err(|_| D::Error::custom("invalid private Full3 assignment"))
    }
}

impl Full3RegistrationBindingV1 {
    pub(crate) fn new(
        arm_id: Uuid,
        registration_hash: RetirementDigestV1,
        ledger: LedgerIdentityV1,
        original_epoch: Uuid,
    ) -> JournalResult<Self> {
        if arm_id.is_nil() || original_epoch.is_nil() {
            return Err(JournalError::InvalidInput);
        }
        ledger.validate()?;
        Ok(Self {
            version: 1,
            arm_id,
            registration_hash,
            ledger,
            original_epoch,
        })
    }
    pub(crate) fn arm_id(&self) -> Uuid {
        self.arm_id
    }
    pub(crate) fn registration_hash(&self) -> &RetirementDigestV1 {
        &self.registration_hash
    }
    pub(crate) fn ledger(&self) -> &LedgerIdentityV1 {
        &self.ledger
    }
    pub(crate) fn original_epoch(&self) -> Uuid {
        self.original_epoch
    }
}

use super::{
    checkpoint::SupervisionOperationV1,
    journal::{JournalScopeV1, canonical},
    outbox::{BrokerCheckpointV4, OutboxEventV1},
    retirement::{
        RetiredReceiptV1, RetiredTombstoneV1, RetirementAuditAckV1, RetirementEvidenceV1,
        RetirementIdentityV1, RetirementReasonV1,
    },
};
use std::collections::HashSet;

fn require(valid: bool) -> JournalResult<()> {
    if valid {
        Ok(())
    } else {
        Err(JournalError::Conflict)
    }
}
fn equal(a: &impl Serialize, b: &impl Serialize) -> JournalResult<bool> {
    Ok(canonical(a)? == canonical(b)?)
}
fn required_option<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// Durable data only; decoding cannot reconstruct the live original witness.
#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingRetirementV1 {
    version: u32,
    identity: RetirementIdentityV1,
    evidence: RetirementEvidenceV1,
    intent_event_id: Uuid,
    intent_input_hash: RetirementDigestV1,
    final_event_id: Uuid,
    audit_ack: Option<RetirementAuditAckV1>,
    reserved_final_checkpoint_bytes: u64,
    reserved_final_event_bytes: u64,
}
impl<'de> Deserialize<'de> for PendingRetirementV1 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            identity: RetirementIdentityV1,
            evidence: RetirementEvidenceV1,
            #[serde(deserialize_with = "strict_uuid")]
            intent_event_id: Uuid,
            intent_input_hash: RetirementDigestV1,
            #[serde(deserialize_with = "strict_uuid")]
            final_event_id: Uuid,
            #[serde(deserialize_with = "required_option")]
            audit_ack: Option<RetirementAuditAckV1>,
            reserved_final_checkpoint_bytes: u64,
            reserved_final_event_bytes: u64,
        }
        let w = Wire::deserialize(decoder)?;
        let value = Self {
            version: w.version,
            identity: w.identity,
            evidence: w.evidence,
            intent_event_id: w.intent_event_id,
            intent_input_hash: w.intent_input_hash,
            final_event_id: w.final_event_id,
            audit_ack: w.audit_ack,
            reserved_final_checkpoint_bytes: w.reserved_final_checkpoint_bytes,
            reserved_final_event_bytes: w.reserved_final_event_bytes,
        };
        value
            .validate()
            .map_err(|_| D::Error::custom("invalid private retirement pending"))?;
        Ok(value)
    }
}
impl PendingRetirementV1 {
    pub(crate) fn new(
        identity: RetirementIdentityV1,
        evidence: RetirementEvidenceV1,
        intent_event_id: Uuid,
        intent_input_hash: RetirementDigestV1,
        final_event_id: Uuid,
        reserved_final_checkpoint_bytes: u64,
        reserved_final_event_bytes: u64,
    ) -> JournalResult<Self> {
        let value = Self {
            version: 1,
            identity,
            evidence,
            intent_event_id,
            intent_input_hash,
            final_event_id,
            audit_ack: None,
            reserved_final_checkpoint_bytes,
            reserved_final_event_bytes,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> JournalResult<()> {
        require(self.version == 1)?;
        self.identity.validate()?;
        self.evidence.validate()?;
        require(
            self.evidence.identity_hash() == &self.identity.digest()?
                && !self.intent_event_id.is_nil()
                && !self.final_event_id.is_nil()
                && self.intent_event_id != self.final_event_id
                && self.intent_event_id != *self.identity.retirement_id()
                && self.final_event_id != *self.identity.retirement_id()
                && self.reserved_final_checkpoint_bytes > 0
                && self.reserved_final_checkpoint_bytes <= 32 * 1024 * 1024
                && self.reserved_final_event_bytes > 0
                && self.reserved_final_event_bytes <= 120 * 1024,
        )?;
        let mut unacked = self.clone();
        unacked.audit_ack = None;
        require(
            (canonical(&unacked)?.len() as u64)
                .checked_add(4096)
                .is_some_and(|bound| self.reserved_final_checkpoint_bytes >= bound),
        )?;
        if let Some(ack) = &self.audit_ack {
            ack.validate()?;
            require(
                *ack.event_id() == self.intent_event_id
                    && ack.input_hash() == &self.intent_input_hash,
            )?;
        }
        Ok(())
    }
    pub(crate) fn identity(&self) -> &RetirementIdentityV1 {
        &self.identity
    }
    pub(crate) fn evidence(&self) -> &RetirementEvidenceV1 {
        &self.evidence
    }
    pub(crate) fn intention_event_id(&self) -> Uuid {
        self.intent_event_id
    }
    pub(crate) fn intent_input_hash(&self) -> &RetirementDigestV1 {
        &self.intent_input_hash
    }
    pub(crate) fn final_event_id(&self) -> Uuid {
        self.final_event_id
    }
    pub(crate) fn audit_ack(&self) -> Option<&RetirementAuditAckV1> {
        self.audit_ack.as_ref()
    }
    pub(crate) fn reserved_final_checkpoint_bytes(&self) -> u64 {
        self.reserved_final_checkpoint_bytes
    }
    pub(crate) fn reserved_final_event_bytes(&self) -> u64 {
        self.reserved_final_event_bytes
    }
    pub(crate) fn same_request(&self, other: &Self) -> JournalResult<bool> {
        let mut next = self.clone();
        next.audit_ack = other.audit_ack.clone();
        equal(&next, other)
    }
    fn with_ack(&self, outbox: &BrokerCheckpointV4) -> JournalResult<Self> {
        let event = outbox
            .events()
            .iter()
            .find(|event| event.event_id() == self.intent_event_id)
            .ok_or(JournalError::Conflict)?;
        require(event.input_hash() == self.intent_input_hash.as_str())?;
        let ack = event
            .audit_seq()
            .map(|seq| {
                RetirementAuditAckV1::new(event.event_id(), self.intent_input_hash.clone(), seq)
            })
            .transpose()?;
        if let Some(previous) = &self.audit_ack {
            require(equal(
                previous,
                ack.as_ref().ok_or(JournalError::Conflict)?,
            )?)?;
        }
        let mut next = self.clone();
        next.audit_ack = ack;
        Ok(next)
    }
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FinalRetirementV1 {
    version: u32,
    pending: PendingRetirementV1,
    receipt: RetiredReceiptV1,
    final_input_hash: RetirementDigestV1,
}
impl<'de> Deserialize<'de> for FinalRetirementV1 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            pending: PendingRetirementV1,
            receipt: RetiredReceiptV1,
            final_input_hash: RetirementDigestV1,
        }
        let w = Wire::deserialize(decoder)?;
        if w.version != 1 {
            return Err(D::Error::custom("invalid private retirement final"));
        }
        Self::new(w.pending, w.receipt, w.final_input_hash)
            .map_err(|_| D::Error::custom("invalid private retirement final"))
    }
}
impl FinalRetirementV1 {
    pub(crate) fn new(
        pending: PendingRetirementV1,
        receipt: RetiredReceiptV1,
        final_input_hash: RetirementDigestV1,
    ) -> JournalResult<Self> {
        let value = Self {
            version: 1,
            pending,
            receipt,
            final_input_hash,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> JournalResult<()> {
        require(self.version == 1)?;
        self.pending.validate()?;
        self.receipt.validate()?;
        let identity = self.pending.identity();
        let core = self.receipt.finalization();
        require(
            self.pending.audit_ack().is_some()
                && self.receipt.identity_hash() == &identity.digest()?
                && self.receipt.retirement_id() == identity.retirement_id()
                && core.joined().original_epoch() == identity.original_epoch()
                && core.joined().original_actor_nonce()
                    == self.pending.evidence().original_actor_nonce()
                && core.tombstone_hash()
                    == &RetiredTombstoneV1::new(
                        self.receipt.ledger().clone(),
                        identity.digest()?,
                        core.closing_hash().clone(),
                    )?
                    .digest()?,
        )?;
        // This bound is an immutable promise for the complete closed Final entry.
        require(canonical(self)?.len() as u64 <= self.pending.reserved_final_checkpoint_bytes())
    }
    pub(crate) fn receipt(&self) -> &RetiredReceiptV1 {
        &self.receipt
    }
    pub(crate) fn pending(&self) -> &PendingRetirementV1 {
        &self.pending
    }
    pub(crate) fn final_input_hash(&self) -> &RetirementDigestV1 {
        &self.final_input_hash
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "entry",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum RetirementEntryV1 {
    Pending(Box<PendingRetirementV1>),
    Final(Box<FinalRetirementV1>),
}
impl RetirementEntryV1 {
    pub(crate) fn pending(value: PendingRetirementV1) -> Self {
        Self::Pending(Box::new(value))
    }
    pub(crate) fn request(&self) -> &PendingRetirementV1 {
        match self {
            Self::Pending(v) => v,
            Self::Final(v) => v.pending(),
        }
    }
    pub(crate) fn finalized(&self) -> Option<&FinalRetirementV1> {
        match self {
            Self::Pending(_) => None,
            Self::Final(v) => Some(v),
        }
    }
    fn with_ack(&self, outbox: &BrokerCheckpointV4) -> JournalResult<Self> {
        match self {
            Self::Pending(p) => Ok(Self::Pending(Box::new(p.with_ack(outbox)?))),
            Self::Final(f) => {
                require(equal(&f.pending, &f.pending.with_ack(outbox)?)?)?;
                Ok(self.clone())
            }
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrokerCheckpointV5 {
    version: u32,
    outbox: Box<BrokerCheckpointV4>,
    full3_registrations: Vec<Full3RegistrationBindingV1>,
    retirements: Vec<RetirementEntryV1>,
}
impl<'de> Deserialize<'de> for BrokerCheckpointV5 {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            outbox: Box<BrokerCheckpointV4>,
            full3_registrations: Vec<Full3RegistrationBindingV1>,
            retirements: Vec<RetirementEntryV1>,
        }
        let mut ignored = false;
        let w: Wire = serde_ignored::deserialize(decoder, |_| ignored = true)
            .map_err(|_| D::Error::custom("invalid private retirement checkpoint"))?;
        if ignored || w.version != 5 {
            return Err(D::Error::custom("invalid private retirement checkpoint"));
        }
        Self::new_boxed(w.outbox, w.full3_registrations, w.retirements)
            .map_err(|_| D::Error::custom("invalid private retirement checkpoint"))
    }
}
impl BrokerCheckpointV5 {
    pub(crate) fn new(
        outbox: BrokerCheckpointV4,
        full3_registrations: Vec<Full3RegistrationBindingV1>,
        retirements: Vec<RetirementEntryV1>,
    ) -> JournalResult<Self> {
        Self::new_boxed(Box::new(outbox), full3_registrations, retirements)
    }
    fn new_boxed(
        outbox: Box<BrokerCheckpointV4>,
        full3_registrations: Vec<Full3RegistrationBindingV1>,
        retirements: Vec<RetirementEntryV1>,
    ) -> JournalResult<Self> {
        let value = Self {
            version: 5,
            outbox,
            full3_registrations,
            retirements,
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn outbox(&self) -> &BrokerCheckpointV4 {
        &self.outbox
    }
    pub(crate) fn bindings(&self) -> &[Full3RegistrationBindingV1] {
        &self.full3_registrations
    }
    pub(crate) fn retirements(&self) -> &[RetirementEntryV1] {
        &self.retirements
    }
    pub(crate) fn with_outbox(&self, outbox: BrokerCheckpointV4) -> JournalResult<Self> {
        let retirements = self
            .retirements
            .iter()
            .map(|entry| entry.with_ack(&outbox))
            .collect::<JournalResult<Vec<_>>>()?;
        Self::new(outbox, self.full3_registrations.clone(), retirements)
    }
    pub(crate) fn validate(&self) -> JournalResult<()> {
        require(self.version == 5)?;
        self.outbox.canonical_bytes()?;
        let operations = self.outbox.lifecycle().broker().supervision().operations();
        let mut arms = HashSet::new();
        for binding in &self.full3_registrations {
            require(arms.insert(binding.arm_id()))?;
            acknowledged_arm(&self.outbox, &binding.arm_id().to_string())?;
        }
        let mut retired = HashSet::new();
        let mut ids = HashSet::new();
        for command in self.outbox.lifecycle().commands() {
            ids.insert(command.command_id());
        }
        for operation in operations {
            if let SupervisionOperationV1::Export { request, .. } = operation {
                ids.insert(
                    Uuid::parse_str(&request.operation_id).map_err(|_| JournalError::Conflict)?,
                );
            }
        }
        for entry in &self.retirements {
            let pending = entry.request();
            pending.validate()?;
            let identity = pending.identity();
            let arm_id = Uuid::parse_str(&identity.arm().operation_id)
                .map_err(|_| JournalError::Conflict)?;
            require(
                retired.insert(arm_id)
                    && ids.insert(*identity.retirement_id())
                    && ids.insert(pending.intention_event_id())
                    && ids.insert(pending.final_event_id()),
            )?;
            let binding = self
                .full3_registrations
                .iter()
                .find(|v| v.arm_id() == arm_id)
                .ok_or(JournalError::Conflict)?;
            require(
                binding.registration_hash() == identity.registration_hash()
                    && binding.original_epoch() == *identity.original_epoch(),
            )?;
            let (_, receipt) = acknowledged_arm(&self.outbox, &identity.arm().operation_id)?;
            require(equal(receipt, identity.arm_receipt())?)?;
            match identity.reason() {
                RetirementReasonV1::UnusedPrepareRevoked => {
                    ensure_unclaimed(&self.outbox, identity.arm())?;
                    let signal = self
                        .outbox
                        .events()
                        .iter()
                        .find(|event| event.event_id() == *identity.retirement_id())
                        .ok_or(JournalError::Conflict)?;
                    require(signal.audit_seq().is_some() && is_abandon_signal(signal, identity))?;
                }
                RetirementReasonV1::ObservedTerminal => {
                    ensure_acknowledged_terminal(&self.outbox, identity.arm(), receipt)?;
                }
            }
            let intention = self
                .outbox
                .events()
                .iter()
                .find(|event| event.event_id() == pending.intention_event_id())
                .ok_or(JournalError::Conflict)?;
            require(
                (canonical(intention)?.len() as u64)
                    .checked_add(512)
                    .is_some_and(|bound| pending.reserved_final_event_bytes() >= bound),
            )?;
            require(
                intention.input_hash() == pending.intent_input_hash().as_str()
                    && intention.event().kind == "broker.retirement.pending"
                    && intention.event().data
                        == serde_json::json!({"identity_hash":identity.digest()?,"evidence_hash":pending.evidence().digest()?})
                    && equal(pending, &pending.with_ack(&self.outbox)?)?,
            )?;
            if let Some(finalized) = entry.finalized() {
                finalized.validate()?;
                require(finalized.receipt().ledger().matches(binding.ledger())?)?;
                let event = self
                    .outbox
                    .events()
                    .iter()
                    .find(|event| event.event_id() == pending.final_event_id())
                    .ok_or(JournalError::Conflict)?;
                require(
                    event.event().kind == "broker.retirement.final"
                        && event.input_hash() == finalized.final_input_hash().as_str()
                        && event.event().data
                            == serde_json::json!({"identity_hash":identity.digest()?,"receipt_hash":finalized.receipt().digest()?})
                        && canonical(event)?.len() as u64 <= pending.reserved_final_event_bytes(),
                )?;
            } else {
                require(
                    self.outbox
                        .events()
                        .iter()
                        .all(|event| event.event_id() != pending.final_event_id()),
                )?;
            }
        }
        for event in self.outbox.events() {
            if ids.contains(&event.event_id()) {
                require(self.retirements.iter().any(|entry| {
                    let pending = entry.request();
                    (*pending.identity().retirement_id() == event.event_id()
                        && is_abandon_signal(event, pending.identity()))
                        || pending.intention_event_id() == event.event_id()
                        || (entry.finalized().is_some()
                            && pending.final_event_id() == event.event_id())
                }))?;
            }
        }
        if canonical(self)?.len() > 32 * 1024 * 1024 {
            return Err(JournalError::TooLarge);
        }
        Ok(())
    }
    pub(crate) fn validate_context(
        &self,
        scope: &JournalScopeV1,
        operation: Uuid,
        intent_hash: &str,
    ) -> JournalResult<()> {
        self.validate()?;
        for binding in &self.full3_registrations {
            require(binding.ledger().installation_id() == &scope.installation_id())?;
        }
        for entry in &self.retirements {
            let identity = entry.request().identity();
            require(
                equal(identity.scope(), scope)?
                    && *identity.job_operation_id() == operation
                    && identity.intent_hash().as_str() == intent_hash,
            )?;
        }
        Ok(())
    }
    pub(crate) fn validate_transition(&self, previous: Option<&Self>) -> JournalResult<()> {
        self.validate()?;
        let Some(old) = previous else {
            return require(
                self.retirements
                    .iter()
                    .all(|entry| entry.finalized().is_none()),
            );
        };
        require(
            self.full3_registrations.len() >= old.full3_registrations.len()
                && self.retirements.len() >= old.retirements.len(),
        )?;
        for (a, b) in old
            .full3_registrations
            .iter()
            .zip(&self.full3_registrations)
        {
            require(equal(a, b)?)?;
        }
        for (index, entry) in self.retirements.iter().enumerate() {
            match old.retirements.get(index) {
                Some(prior) => {
                    require(prior.request().same_request(entry.request())?)?;
                    if prior.request().audit_ack().is_some() {
                        require(equal(prior.request(), entry.request())?)?;
                    }
                    match (prior.finalized(), entry.finalized()) {
                        (Some(a), Some(b)) => require(equal(a, b)?)?,
                        (Some(_), None) => return Err(JournalError::Conflict),
                        (None, Some(_)) => {
                            audit_ack(old.outbox(), prior.request())?;
                            require(equal(prior.request(), entry.request())?)?;
                        }
                        (None, None) => {}
                    }
                }
                None => {
                    require(entry.finalized().is_none() && entry.request().audit_ack().is_none())?
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn audit_ack(
    outbox: &BrokerCheckpointV4,
    pending: &PendingRetirementV1,
) -> JournalResult<RetirementAuditAckV1> {
    let entry = outbox
        .events()
        .iter()
        .find(|event| event.event_id() == pending.intention_event_id())
        .ok_or(JournalError::Conflict)?;
    let ack = pending.audit_ack().ok_or(JournalError::Conflict)?;
    require(
        entry.input_hash() == ack.input_hash().as_str()
            && entry.audit_seq() == Some(*ack.audit_seq())
            && entry.event_id() == *ack.event_id(),
    )?;
    Ok(ack.clone())
}
pub(crate) fn acknowledged_arm<'a>(
    outbox: &'a BrokerCheckpointV4,
    arm_id: &str,
) -> JournalResult<(&'a crate::control::ArmV1, &'a crate::control::ArmReceiptV1)> {
    outbox
        .lifecycle()
        .broker()
        .supervision()
        .operations()
        .iter()
        .find_map(|operation| match operation {
            SupervisionOperationV1::Arm {
                request,
                response: Some(response),
                ..
            } if request.operation_id == arm_id => Some((request, &response.receipt)),
            _ => None,
        })
        .ok_or(JournalError::Conflict)
}
pub(crate) fn ensure_unclaimed(
    outbox: &BrokerCheckpointV4,
    arm: &crate::control::ArmV1,
) -> JournalResult<()> {
    for operation in outbox.lifecycle().broker().supervision().operations() {
        match operation {
            // Helpers share the parent's attempt but have their own claim.
            // A worker claim consumes only the worker Arm subject.
            SupervisionOperationV1::WorkerClaim { request, .. }
                if matches!(&arm.subject, crate::control::ArmSubjectV1::Worker)
                    && request.attempt_id == arm.attempt_id =>
            {
                return Err(JournalError::Conflict);
            }
            SupervisionOperationV1::HelperClaim { request, .. } => {
                if let crate::control::ArmSubjectV1::Helper { helper_id, .. } = &arm.subject
                    && request.helper_id == *helper_id
                {
                    return Err(JournalError::Conflict);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_exited_observation(
    observation: &crate::control::RuntimeObservationV1,
    arm: &crate::control::ArmV1,
) -> bool {
    matches!(
        observation.status,
        crate::control::RuntimeStatusV1::Exited | crate::control::RuntimeStatusV1::Dead
    ) && observation.running == Some(false)
        && observation.started_at.is_some()
        && observation.finished_at.is_some()
        && observation.exit_code.is_some()
        && observation.inspection == arm.inspection
}

/// True ONLY when this verified checkpoint proves BOTH a gateway-acknowledged
/// claim AND a gateway-acknowledged terminal observation (`Exited` or `Dead`,
/// `running=false`, `started_at`, `finished_at`, `exit_code`, matching
/// `inspection`, monotonic `audit_seq` ordering, and for a Worker Arm
/// `WorkerStateV1::Terminal && !quota_held`). Unverified, running, `InDoubt`,
/// or pending-response observations strictly return `false`.
pub(crate) fn is_arm_acknowledged_terminal(
    supervision: &crate::broker::checkpoint::SupervisionCheckpointV1,
    worker: Option<&crate::control::WorkerV1>,
    arm: &crate::control::ArmV1,
    arm_receipt: &crate::control::ArmReceiptV1,
) -> JournalResult<bool> {
    let operations = supervision.operations();
    match &arm.subject {
        crate::control::ArmSubjectV1::Worker => {
            let Some(worker) = worker else {
                return Ok(false);
            };
            if worker.worker_id != arm.worker_id
                || worker.attempt.attempt_id != arm.attempt_id
                || worker.state != crate::control::WorkerStateV1::Terminal
                || worker.quota_held
            {
                return Ok(false);
            }
            let mut claim_audit_seq: Option<i64> = None;
            for operation in operations {
                if let SupervisionOperationV1::WorkerClaim {
                    request,
                    response: Some(result),
                } = operation
                    && request.worker_id == arm.worker_id
                    && request.attempt_id == arm.attempt_id
                    && result.receipt.audit_seq > arm_receipt.audit_seq
                    && equal(&request.arm_receipt, arm_receipt)?
                {
                    claim_audit_seq =
                        Some(claim_audit_seq.map_or(result.receipt.audit_seq, |prev| {
                            prev.min(result.receipt.audit_seq)
                        }));
                }
            }
            let Some(claim_audit_seq) = claim_audit_seq else {
                return Ok(false);
            };
            let observed = operations.iter().any(|operation| match operation {
                SupervisionOperationV1::WorkerMutation {
                    request,
                    response: Some(result),
                } if request.worker_id == arm.worker_id
                    && request.attempt_id == arm.attempt_id
                    && result.worker.worker_id == arm.worker_id
                    && result.worker.attempt.attempt_id == arm.attempt_id
                    && result.worker.state == crate::control::WorkerStateV1::Terminal
                    && !result.worker.quota_held
                    && result.receipt.audit_seq > claim_audit_seq =>
                {
                    matches!(
                        &request.transition,
                        crate::control::WorkerTransitionV1::Observe { observation }
                            if is_exited_observation(observation, arm)
                    )
                }
                _ => false,
            });
            Ok(observed)
        }
        crate::control::ArmSubjectV1::Helper { helper_id, .. } => {
            let mut claim_audit_seq: Option<i64> = None;
            for operation in operations {
                if let SupervisionOperationV1::HelperClaim {
                    request,
                    response: Some(result),
                } = operation
                    && request.helper_id == *helper_id
                    && result.receipt.audit_seq > arm_receipt.audit_seq
                    && equal(&request.arm_receipt, arm_receipt)?
                {
                    claim_audit_seq =
                        Some(claim_audit_seq.map_or(result.receipt.audit_seq, |prev| {
                            prev.min(result.receipt.audit_seq)
                        }));
                }
            }
            let Some(claim_audit_seq) = claim_audit_seq else {
                return Ok(false);
            };
            for operation in operations {
                if let SupervisionOperationV1::HelperObservation {
                    request,
                    response: Some(receipt),
                } = operation
                    && request.helper_id == *helper_id
                    && receipt.audit_seq > claim_audit_seq
                    && is_exited_observation(&request.observation, arm)
                    && equal(&request.arm_receipt, arm_receipt)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

pub(crate) fn ensure_acknowledged_terminal(
    outbox: &BrokerCheckpointV4,
    arm: &crate::control::ArmV1,
    arm_receipt: &crate::control::ArmReceiptV1,
) -> JournalResult<()> {
    let broker = outbox.lifecycle().broker();
    let confirmed = is_arm_acknowledged_terminal(
        broker.supervision(),
        broker.runner().broker_context().worker,
        arm,
        arm_receipt,
    )?;
    require(confirmed)
}
fn is_abandon_signal(event: &OutboxEventV1, identity: &RetirementIdentityV1) -> bool {
    let value = event.event();
    *identity.reason() == crate::broker::retirement::RetirementReasonV1::UnusedPrepareRevoked
        && value.kind == "broker.abandon-before-claim.requested"
        && value.source == "ai-guard-broker"
        && value.provenance == "observed"
        && value.coverage == "native"
        && value.data
            == serde_json::json!({"version":1,"operation_id":identity.job_operation_id(),"arm_id":identity.arm().operation_id,
            "expected_epoch":identity.original_epoch(),"generation":identity.generation(),"command_id":identity.retirement_id()})
}
