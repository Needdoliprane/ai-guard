//! Observation-only convergence for an owned worker's terminal.
use super::*;

pub(super) enum WorkerTerminalSource<'a> {
    DurableCancellation,
    JoinedPrearmedStop {
        runtime: &'a ManagedRuntime,
        interruption: &'a crate::runtime::JoinedPrearmedStop,
    },
}

impl BatchExecutor {
    /// A native reconciliation never gains the ability to continue a launch.
    pub(crate) fn needs_owned_cancel_observation(job: &AcceptedJobV1) -> bool {
        if job.intent().native_launch().is_none()
            || !job.broker_checkpoint_v3().is_some_and(|checkpoint| {
                checkpoint.commands().iter().any(|command| {
                    matches!(command.request(), LocalCommandRequestV1::CancelRequested)
                })
            })
        {
            return false;
        }
        let Some(worker) = job.checkpoint().broker_context().worker else {
            return false;
        };
        match worker.state {
            WorkerStateV1::Running | WorkerStateV1::Stopping => worker.quota_held,
            WorkerStateV1::Terminal if !worker.quota_held => {
                !job.broker_checkpoint_v5().is_some_and(|checkpoint| {
                    checkpoint.retirements().iter().any(|entry| {
                        let identity = entry.request().identity();
                        entry.finalized().is_some()
                            && *identity.reason()
                                == crate::broker::retirement::RetirementReasonV1::ObservedTerminal
                            && matches!(identity.arm().subject, ArmSubjectV1::Worker)
                            && identity.arm().worker_id == worker.worker_id
                            && identity.arm().attempt_id == worker.attempt.attempt_id
                    })
                })
            }
            _ => false,
        }
    }

    pub(crate) async fn observe_owned_cancellation(
        &self,
        operation: Uuid,
        context: &AuthenticatedBatchContext,
    ) -> Result<()> {
        let full = self
            .enforcer
            .full3()
            .context("native cancellation requires Full3")?;
        full.require_admission_ready().await?;
        let execution = boxed_execution_phase(|| Execution::open(self, operation, context)).await?;
        boxed_execution_phase(|| execution.settle_owned_cancellation()).await
    }
}

/// A missing reply authorizes only the original terminal observation, including its
/// frozen input, attempt and revision. Inspect the entire outbox before sending anything.
pub(super) fn pending_terminal_observation<'a>(
    operations: &'a [Operation],
    worker: &WorkerV1,
) -> Result<Option<(&'a Operation, &'a RuntimeObservationV1)>> {
    let mut pending = operations.iter().filter(|op| !op.has_response());
    let Some(operation) = pending.next() else {
        return Ok(None);
    };
    ensure!(
        pending.next().is_none(),
        "multiple operations require reconciliation"
    );
    let Operation::WorkerMutation {
        request,
        response: None,
    } = operation
    else {
        anyhow::bail!("unconfirmed operation requires reconciliation")
    };
    let WorkerTransitionV1::Observe { observation } = &request.transition else {
        anyhow::bail!("unconfirmed operation is not a terminal observation")
    };
    ensure!(
        matches!(
            observation.status,
            RuntimeStatusV1::Exited | RuntimeStatusV1::Dead
        ) && observation.running == Some(false),
        "pending observation is not terminal"
    );
    let expected = crate::audit::expected_worker_transition(worker, request)?;
    ensure!(
        expected.state == WorkerStateV1::Terminal
            && !expected.quota_held
            && !expected.allocation_inconsistent,
        "terminal observation diverges from original worker"
    );
    Ok(Some((operation, observation)))
}

struct RetainedWorker<'a> {
    binding: &'a crate::runtime::RuntimeAuthority,
    owned: &'a OwnedContainerSnapshot,
    arm: &'a ArmV1,
    receipt: &'a ArmReceiptV1,
    claim: &'a ArmedStartClaimV1,
    started: chrono::DateTime<chrono::FixedOffset>,
}

impl Execution<'_> {
    async fn settle_owned_cancellation(&self) -> Result<()> {
        let (job, draft) = self.load().await?;
        ensure!(
            BatchExecutor::needs_owned_cancel_observation(&job) && draft.cancelled(),
            "worker has no local cancellation to settle"
        );
        ensure!(
            !job.checkpoint().broker_context().legacy_pending,
            "legacy execution has unconfirmed operations"
        );
        let worker = draft.worker()?;
        let checkpoint = job
            .broker_checkpoint_v5()
            .context("native Full3 checkpoint missing")?;
        let subject = self
            .control
            .owned_reservation_subject()
            .context("native broker subject missing")?;
        ensure!(!worker.allocation_inconsistent && results::has_acknowledged_running(&draft, worker)
            && draft.operations.iter().any(|op| matches!(op, Operation::Admission {
                owned_subject: Some(retained), response: Some(admitted), ..
            } if retained == subject && admitted.accepted && admitted.worker.as_ref().is_some_and(|reserved|
                reserved.worker_id == worker.worker_id && reserved.attempt.attempt_id == worker.attempt.attempt_id))),
            "native running admission differs from the enrolled subject");
        let RetainedWorker {
            binding,
            owned,
            arm,
            receipt,
            ..
        } = self.retained_worker(&draft, worker)?;
        ensure!(
            self.control.enrolled_authority() == Some(binding.authority_id),
            "runtime differs from the enrolled authority"
        );
        let full = self
            .executor
            .enforcer
            .full3()
            .context("Full3 guardian missing")?;
        let arm_id = Uuid::parse_str(&arm.operation_id)?;
        let assignment = checkpoint
            .bindings()
            .iter()
            .find(|bound| bound.arm_id() == arm_id)
            .context("native guardian assignment missing")?;
        let registration = RegistrationV1::new(
            hex::encode(Sha256::digest(job.scope().gateway_origin().as_bytes())),
            job.scope().tenant_id().to_owned(),
            arm.clone(),
            receipt.clone(),
            binding.clone(),
            owned.clone(),
        )?;
        full.validate_registration_binding(&registration, assignment)?;
        ensure!(
            full.has_local_slot(&arm.operation_id)?
                || checkpoint.retirements().iter().any(|entry| entry
                    .request()
                    .identity()
                    .arm()
                    .operation_id
                    == arm.operation_id),
            "original Full3 worker slot missing"
        );
        self.generation_current()?;
        if let Some((pending, observation)) =
            pending_terminal_observation(&draft.operations, worker)?
        {
            // A second sample may have a later inspection timestamp. All runtime
            // facts, including start, finish, exit, restarts and ownership, must agree.
            let runtime = ManagedRuntime::reopen_with_runtime(
                binding.clone(),
                self.context.runtime().clone(),
            )
            .await?;
            let terminal = runtime.resume_terminal(&owned.handle).await?;
            terminal.validate_terminal(binding.kind, &owned.observation)?;
            let observed = managed::observation_dto(worker, &terminal)?;
            ensure!(
                crate::broker::cold_terminal::corroborates_terminal_sample(
                    Some(observation),
                    &observed
                ),
                "pending terminal differs from the original runtime instance"
            );
            self.generation_current()?;
            boxed_execution_phase(|| self.rpc(pending.clone())).await?;
        } else if matches!(
            worker.state,
            WorkerStateV1::Running | WorkerStateV1::Stopping
        ) {
            return boxed_execution_phase(|| {
                self.reconcile_retained_worker_terminal(WorkerTerminalSource::DurableCancellation)
            })
            .await;
        }
        // Reload the exact reply from the writer. STOP by itself supplies no terminal state.
        let (confirmed, latest) = self.load().await?;
        let worker = latest.worker()?;
        let cp = confirmed
            .broker_checkpoint_v5()
            .context("Full3 checkpoint missing")?;
        crate::broker::retirement_checkpoint::ensure_acknowledged_terminal(
            cp.outbox(),
            arm,
            receipt,
        )?;
        self.generation_current()?;
        if latest
            .run
            .plan
            .managed
            .as_ref()
            .is_none_or(|m| m.output_event.is_none())
        {
            let runtime = ManagedRuntime::reopen_with_runtime(
                binding.clone(),
                self.context.runtime().clone(),
            )
            .await?;
            boxed_execution_phase(|| self.save_corroborated_full3_result(worker, owned, &runtime))
                .await?;
        }
        boxed_execution_phase(|| self.post_worker_result()).await?;
        boxed_execution_phase(|| self.retire_observed_terminal_worker()).await
    }

    fn retained_worker<'a>(
        &self,
        draft: &'a Draft,
        worker: &WorkerV1,
    ) -> Result<RetainedWorker<'a>> {
        let checkpoint = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("managed state is missing")?;
        let binding = checkpoint
            .binding
            .as_ref()
            .context("retained runtime authority is missing")?;
        let owned = checkpoint
            .owned
            .as_ref()
            .context("retained worker ownership is missing")?;
        let created = worker
            .attempt
            .created_inspection
            .as_ref()
            .context("created inspection is missing")?;
        ensure!(
            binding.kind == self.context.runtime().kind
                && binding.invocation.as_ref() == Some(self.context.runtime().invocation())
                && binding.authority_id.to_string() == worker.launch.authority_id
                && owned.handle.operation_id() == self.operation
                && owned.handle.session_id() == draft.run.session()
                && owned.handle.authority_fingerprint() == binding.fingerprint()
                && worker.attempt.container_id.as_deref() == Some(owned.handle.id())
                && created.container_id == owned.handle.id()
                && created.stable_name == owned.handle.name(),
            "retained worker authority or ownership changed"
        );
        let (parent, armed_owned, arm, armed) = draft
            .operations
            .iter()
            .find_map(|operation| match operation {
                Operation::Arm {
                    parent,
                    owned,
                    request,
                    response: Some(response),
                } if matches!(request.subject, ArmSubjectV1::Worker)
                    && request.worker_id == worker.worker_id
                    && request.attempt_id == worker.attempt.attempt_id =>
                {
                    Some((parent, owned, request, response))
                }
                _ => None,
            })
            .context("acknowledged worker arm is missing")?;
        arm.validate_for_parent(parent)?;
        ensure!(
            same(armed_owned, owned)?
                && arm.inspection == *created
                && arm.authority_binding_hash == binding.fingerprint()
                && same(&armed.arm, arm)?
                && armed.receipt.arm_id == arm.operation_id
                && armed.receipt.worker_id == worker.worker_id
                && armed.receipt.attempt_id == worker.attempt.attempt_id
                && armed.receipt.control_namespace_uuid
                    == self.context.scope().control_namespace_uuid().to_string(),
            "retained worker arm differs from its ownership"
        );
        let (claim, claimed) = draft
            .operations
            .iter()
            .find_map(|operation| match operation {
                Operation::WorkerClaim {
                    request,
                    response: Some(response),
                } if request.worker_id == worker.worker_id
                    && request.attempt_id == worker.attempt.attempt_id
                    && worker.attempt.start_operation_id.as_deref()
                        == Some(request.operation_id.as_str()) =>
                {
                    Some((request, response))
                }
                _ => None,
            })
            .context("acknowledged historical worker claim is missing")?;
        claim.validate_for_arm(arm)?;
        ensure!(
            same(&claim.arm_receipt, &armed.receipt)?
                && worker.attempt.start_emitter_id.as_deref() == Some(claim.emitter_id.as_str())
                && claimed.disposition.is_some()
                && claimed.receipt.operation_id == claim.operation_id
                && claimed.worker.worker_id == worker.worker_id
                && claimed.worker.attempt.attempt_id == worker.attempt.attempt_id
                && claimed.worker.attempt.start_operation_id == worker.attempt.start_operation_id,
            "historical worker claim does not match the allocation"
        );
        let started = chrono::DateTime::parse_from_rfc3339(
            worker
                .observed_started_at
                .as_deref()
                .context("historical worker start is unknown")?,
        )?;
        ensure!(
            started.timestamp() > 0,
            "historical worker start is invalid"
        );

        Ok(RetainedWorker {
            binding,
            owned,
            arm,
            receipt: &armed.receipt,
            claim,
            started,
        })
    }

    pub(super) async fn reconcile_retained_worker_terminal(
        &self,
        source: WorkerTerminalSource<'_>,
    ) -> Result<()> {
        self.stage(LocalFailurePhaseV1::Worker);
        let (_, draft) = self.load().await?;
        match &source {
            WorkerTerminalSource::DurableCancellation => {
                ensure!(draft.cancelled(), "durable cancellation is missing");
            }
            WorkerTerminalSource::JoinedPrearmedStop { .. } => {
                self.generation_current()?;
                ensure!(
                    !draft.cancelled(),
                    "durable cancellation owns reconciliation"
                );
            }
        }
        let worker = draft.worker()?;
        ensure!(
            matches!(
                worker.state,
                WorkerStateV1::Running | WorkerStateV1::Stopping
            ) && worker.quota_held
                && !worker.allocation_inconsistent,
            "worker has no reconcilable running allocation"
        );
        let RetainedWorker {
            binding,
            owned,
            claim,
            started,
            ..
        } = self.retained_worker(&draft, worker)?;
        let reopened;
        let runtime = match source {
            WorkerTerminalSource::DurableCancellation => {
                reopened = ManagedRuntime::reopen_with_runtime(
                    binding.clone(),
                    self.context.runtime().clone(),
                )
                .await?;
                &reopened
            }
            WorkerTerminalSource::JoinedPrearmedStop {
                runtime,
                interruption,
            } => {
                ensure!(
                    runtime.binding() == binding && interruption.matches_target(binding, owned),
                    "joined transport differs from the retained worker"
                );
                if self.executor.enforcer.full3().is_some() {
                    ensure!(
                        interruption.matches_worker_claim(claim, self.generation),
                        "joined transport differs from the confirmed worker start claim"
                    );
                }
                runtime
            }
        };
        let terminal = runtime.resume_terminal(&owned.handle).await?;
        terminal.validate_terminal(binding.kind, &owned.observation)?;
        let observed_start = terminal
            .process
            .started_at
            .context("terminal start is unknown")?;
        ensure!(
            observed_start.with_timezone(&chrono::Utc) == started.with_timezone(&chrono::Utc),
            "runtime start differs from the centrally observed allocation"
        );

        if !draft.cancelled() || self.control.owned_reservation_subject().is_some() {
            self.generation_current()?;
        }
        let terminal = Box::pin(self.save_observed_result(&terminal)).await?;
        let acknowledged = Box::pin(self.mutate(WorkerTransitionV1::Observe {
            observation: managed::observation_dto(worker, &terminal)?,
        }))
        .await?;
        ensure!(
            acknowledged.worker_id == worker.worker_id
                && acknowledged.attempt.attempt_id == worker.attempt.attempt_id
                && acknowledged.state == WorkerStateV1::Terminal
                && !acknowledged.quota_held,
            "worker terminal is not centrally acknowledged"
        );
        Box::pin(self.post_worker_result()).await?;
        Box::pin(self.retire_observed_terminal_worker()).await
    }
}
