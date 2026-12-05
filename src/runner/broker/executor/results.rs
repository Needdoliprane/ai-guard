//! Private batch results operations.
use super::journal::same;
use super::*;
use crate::broker::terminal_facts::{
    BatchResultFactsV1, CaptureFactsV1, CoverageFactsV1, TransportFactsV1,
};
use crate::runtime::RuntimeAuthority;
use futures_util::FutureExt;

enum EventDelivery {
    Ready,
    AwaitTerminal,
    AfterTerminal(i64),
}

/// Broker-private Full3 preparation. Nothing in this record is eligible for
/// delivery until the original Worker Observe has a confirmed terminal receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedCaptureV1 {
    full3_capture_v1: Vec<crate::model::Event>,
}

impl PreparedCaptureV1 {
    fn validate(&self, job: &AcceptedJobV1, draft: &Draft) -> Result<()> {
        use crate::broker::outbox::{BrokerCheckpointV4, OutboxEventV1};
        let (result, before) = self
            .full3_capture_v1
            .split_last()
            .context("missing prepared result")?;
        let (coverage_event, normalized) =
            before.split_last().context("missing prepared coverage")?;
        validate_result_scope(draft, result)?;
        let facts: BatchResultFactsV1 = serde_json::from_value(result.data.clone())?;
        let transport = facts.transport.context("missing prepared capture")?;
        let coverage: CoverageFactsV1 = serde_json::from_value(coverage_event.data.clone())?;
        let worker = draft.worker()?;
        ensure!(
            facts.version == 1
                && facts.worker_id == worker.worker_id
                && facts.attempt_id == worker.attempt.attempt_id
                && result.command.as_ref() == Some(&draft.run.plan.request.command)
                && coverage_event.kind == "observer.coverage"
                && coverage_event.coverage == "partial"
                && coverage_event.source == "runner"
                && coverage_event.provenance == "observed"
                && coverage_event.agent_id == draft.run.plan.request.agent_id
                && coverage_event.parent_agent_id.is_none()
                && coverage_event.decision.is_none()
                && coverage_event.command.is_none()
                && coverage_event.result.is_none()
                && coverage.version == 1
                && coverage.normalized_events == Some(normalized.len())
                && !coverage.nested_authorization
                && coverage.raw_output_capture == worker.launch.capture_output
                && transport.stdout.text.is_some() == coverage.raw_output_capture
                && transport.stdout.text_clipped.is_some() == coverage.raw_output_capture
                && transport.stderr.text.is_some() == coverage.raw_output_capture
                && transport.stderr.text_clipped.is_some() == coverage.raw_output_capture
                && coverage.maximum_events == crate::adapters::MAX_EVENTS_PER_CAPTURE
                && normalized.len() <= coverage.maximum_events
                && coverage.event_limit_reached
                    == Some(normalized.len() == coverage.maximum_events)
                && coverage.stdout_truncated == Some(transport.stdout.truncated)
                && coverage.unterminated_final_line_omitted.is_some()
                && normalized.iter().all(|event| !matches!(
                    event.kind.as_str(),
                    "broker.batch.result" | "observer.coverage"
                )),
            "prepared capture coverage differs from its recorded events"
        );
        // Use the outbox's original item/count/byte and scope checks before
        // admitting this bounded, already-redacted batch to the private checkpoint.
        let entries = self
            .full3_capture_v1
            .iter()
            .cloned()
            .map(|event| OutboxEventV1::new(job.operation_id(), job.intent_hash(), event))
            .collect::<crate::broker::journal::JournalResult<_>>()?;
        BrokerCheckpointV4::new(
            draft.checkpoint(job.scope().control_namespace_uuid())?,
            entries,
        )?
        .validate_context(job.intent())?;
        Ok(())
    }
}

fn retained_result(value: &serde_json::Value) -> Result<&serde_json::Value> {
    if let Some(batch) = value.get("full3_capture_v1") {
        ensure!(
            value.as_object().is_some_and(|object| object.len() == 1),
            "unexpected fields on the prepared capture"
        );
        return batch
            .as_array()
            .and_then(|events| events.last())
            .filter(|event| event["kind"] == "broker.batch.result")
            .context("prepared result event is missing");
    }
    Ok(value)
}

fn full3_recovered_observation(
    worker: &WorkerV1,
    owned: &OwnedContainerSnapshot,
    binding: &RuntimeAuthority,
    terminal: &ContainerObservation,
) -> Result<RuntimeObservationV1> {
    terminal.validate_terminal(binding.kind, &owned.observation)?;
    let observed = managed::observation_dto(worker, terminal)?;
    let started = chrono::DateTime::parse_from_rfc3339(
        worker
            .observed_started_at
            .as_deref()
            .context("acknowledged worker start is missing")?,
    )?;
    ensure!(
        started.timestamp() > 0
            && terminal.process.started_at == Some(started)
            && owned.handle.authority_fingerprint() == binding.fingerprint()
            && owned.handle.operation_id().to_string() == worker.admission_operation_id
            && owned.handle.session_id().to_string() == worker.launch.session_id
            && worker.launch.authority_id == binding.authority_id.to_string()
            && worker.attempt.container_id.as_deref() == Some(owned.handle.id())
            && worker.attempt.created_inspection.as_ref() == Some(&observed.inspection)
            && terminal.configuration_fingerprint == owned.observation.configuration_fingerprint,
        "recovered terminal differs from the acknowledged worker or its original start"
    );
    Ok(observed)
}

/// An acknowledged Running on the original claim remains evidence after the terminal ACK.
pub(super) fn has_acknowledged_running(draft: &Draft, worker: &WorkerV1) -> bool {
    draft.operations.iter().any(|operation| {
        let Operation::WorkerMutation {
            request,
            response: Some(response),
        } = operation
        else {
            return false;
        };
        let WorkerTransitionV1::Observe { observation } = &request.transition else {
            return false;
        };
        request.worker_id == worker.worker_id
            && request.attempt_id == worker.attempt.attempt_id
            && response.receipt.operation_id == request.operation_id
            && matches!(
                response.worker.state,
                WorkerStateV1::Running | WorkerStateV1::Stopping
            )
            && response.worker.quota_held
            && response.worker.worker_id == worker.worker_id
            && response.worker.attempt == worker.attempt
            && response.worker.last_observation.as_ref() == Some(observation)
            && response.worker.observed_started_at == worker.observed_started_at
            && worker.observed_started_at.is_some()
            && worker.attempt.start_operation_id.is_some()
            && observation.status == RuntimeStatusV1::Running
            && observation.running == Some(true)
            && worker.attempt.created_inspection.as_ref() == Some(&observation.inspection)
    })
}

fn matches_terminal_ack(worker: &WorkerV1, observed: RuntimeObservationV1) -> bool {
    worker.state == WorkerStateV1::Terminal
        && !worker.quota_held
        && crate::broker::cold_terminal::corroborates_terminal_sample(
            worker.last_observation.as_ref(),
            &observed,
        )
}

fn observation_only_coverage(draft: &Draft) -> Result<crate::model::Event> {
    let coverage = CoverageFactsV1 {
        version: 1,
        normalized_events: None,
        maximum_events: crate::adapters::MAX_EVENTS_PER_CAPTURE,
        event_limit_reached: None,
        stdout_truncated: None,
        unterminated_final_line_omitted: None,
        nested_authorization: false,
        raw_output_capture: draft.run.options().capture_output,
    };
    let mut event: crate::model::Event = serde_json::from_value(crate::runner::event(
        &draft.run.plan,
        "observer.coverage",
        serde_json::to_value(coverage)?,
    ))?;
    event.coverage = "partial".into();
    Ok(event)
}

fn confirmed_result_observation(
    data: &serde_json::Value,
    worker_id: &str,
    attempt_id: &str,
    container_id: &str,
    terminal: &ContainerObservation,
) -> Result<ContainerObservation> {
    let facts: BatchResultFactsV1 = serde_json::from_value(data.clone())?;
    ensure!(
        facts.version == 1
            && facts.worker_id == worker_id
            && facts.attempt_id == attempt_id
            && facts.observation.id.as_deref() == Some(container_id)
            && terminal.id.as_deref() == Some(container_id),
        "batch result belongs to a different worker or container"
    );
    let observed = facts.observation;
    terminal.validate_identity_allocation(&observed)?;
    ensure!(
        observed.configuration_fingerprint == terminal.configuration_fingerprint
            && observed.process.status == terminal.process.status
            && observed.process.running == terminal.process.running
            && observed.process.started_at == terminal.process.started_at
            && observed.process.finished_at == terminal.process.finished_at
            && observed.process.exit_code == terminal.process.exit_code
            && observed.process.oom_killed == terminal.process.oom_killed,
        "retained batch result differs from terminal observation"
    );
    // The matching retained observation supplies the sample time for Observe.
    Ok(observed)
}

fn validate_result_scope(draft: &Draft, event: &crate::model::Event) -> Result<()> {
    event.validate()?;
    let request = &draft.run.plan.request;
    ensure!(
        event.kind == "broker.batch.result"
            && event.source == "runner"
            && event.provenance == "observed"
            && event.coverage == "observed"
            && event.session_id == request.session_id
            && event.project_id == request.project_id
            && event.sandbox_id == request.sandbox_id
            && event.agent_id == request.agent_id
            && event.correlation_id == request.correlation_id
            && event.trace_id == request.trace_id,
        "batch result differs from the retained request"
    );
    Ok(())
}

impl Execution<'_> {
    pub(super) async fn confirm_recovered_full3_result(
        &self,
        draft: &Draft,
        owned: &OwnedContainerSnapshot,
        runtime: &ManagedRuntime,
        terminal: &ContainerObservation,
    ) -> Result<()> {
        let worker = draft.worker()?;
        if worker.state == WorkerStateV1::Terminal {
            // The first Started callback can already observe a finished short worker.
            let observed = full3_recovered_observation(worker, owned, runtime.binding(), terminal)?;
            ensure!(
                matches_terminal_ack(worker, observed),
                "capture differs from the acknowledged terminal"
            );
            return Ok(());
        }
        ensure!(
            matches!(
                worker.state,
                WorkerStateV1::Running | WorkerStateV1::Stopping | WorkerStateV1::InDoubt
            ) && worker.quota_held
                && !worker.allocation_inconsistent
                && has_acknowledged_running(draft, worker),
            "recovered worker lacks an acknowledged running allocation"
        );
        // A capture prepared before the terminal exchange supplies the original
        // sample time. Reinspect the same outcome before submitting that sample.
        let retained = draft
            .run
            .plan
            .managed
            .as_ref()
            .and_then(|managed| managed.output_event.as_ref())
            .map(|event| {
                confirmed_result_observation(
                    &retained_result(event)?["data"],
                    &worker.worker_id,
                    &worker.attempt.attempt_id,
                    owned.handle.id(),
                    terminal,
                )
            })
            .transpose()?;
        let observation = full3_recovered_observation(
            worker,
            owned,
            runtime.binding(),
            retained.as_ref().unwrap_or(terminal),
        )?;
        self.generation_current()?;
        let acknowledged = self
            .mutate(WorkerTransitionV1::Observe {
                observation: observation.clone(),
            })
            .await
            .context(diagnostics::BrokerStep::TerminalObservationAck)?;
        ensure!(
            acknowledged.worker_id == worker.worker_id
                && acknowledged.attempt == worker.attempt
                && acknowledged.state == WorkerStateV1::Terminal
                && !acknowledged.quota_held
                && acknowledged.last_observation.as_ref() == Some(&observation),
            anyhow!("recovered worker terminal is not centrally acknowledged")
                .context(diagnostics::BrokerStep::TerminalObservationAck)
        );
        self.save_observed_result(terminal).await?;
        Ok(())
    }

    /// A lost terminal reply can be replayed by the Full writer before a result exists.
    /// Corroborate the retained observation before publishing fresh, observation-only evidence.
    pub(super) async fn recover_missing_full3_result(
        &self,
        draft: &Draft,
        runtime: &ManagedRuntime,
    ) -> Result<()> {
        let managed = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("managed state is missing")?;
        let worker = draft.worker()?;
        if managed.output_event.is_some() || worker.cleanup_removed == Some(true) {
            return Ok(());
        }
        if !has_acknowledged_running(draft, worker) {
            return Ok(());
        }
        let owned = managed
            .owned
            .as_ref()
            .context("retained worker ownership is missing")?;
        self.restore_claimed_worker_slot(draft, runtime, owned)
            .await?;
        self.save_corroborated_full3_result(worker, owned, runtime)
            .await
    }

    pub(super) async fn save_corroborated_full3_result(
        &self,
        worker: &WorkerV1,
        owned: &OwnedContainerSnapshot,
        runtime: &ManagedRuntime,
    ) -> Result<()> {
        let terminal = runtime.resume_terminal(&owned.handle).await?;
        let observed = full3_recovered_observation(worker, owned, runtime.binding(), &terminal)?;
        ensure!(
            matches_terminal_ack(worker, observed),
            "runtime differs from the acknowledged terminal observation"
        );
        self.generation_current()?;
        self.save_observed_result(&terminal).await?;
        Ok(())
    }

    pub(super) async fn save_worker_result(
        &self,
        terminal: &ContainerObservation,
        transport: &crate::runtime::PrearmedExecutionResult,
        live_activity: bool,
    ) -> Result<()> {
        let (job, draft) = self.load().await?;
        if draft
            .run
            .plan
            .managed
            .as_ref()
            .is_some_and(|m| m.output_event.is_some())
        {
            return Ok(());
        }
        let worker = draft.worker()?;
        let capture = |capture: &crate::runtime::Capture| {
            let masked = draft.run.options().capture_output.then(|| {
                self.control
                    .redactor()
                    .captured_text(&capture.bytes, capture.truncated)
            });
            CaptureFactsV1 {
                total_bytes: capture.total_bytes,
                truncated: capture.truncated,
                text_clipped: masked.as_ref().map(|text| text.len() > 8192),
                text: masked.map(|text| crate::redaction::clip(&text, 8192)),
            }
        };
        let facts = BatchResultFactsV1 {
            version: 1,
            worker_id: worker.worker_id.clone(),
            attempt_id: worker.attempt.attempt_id.clone(),
            observation: terminal.clone(),
            transport: Some(TransportFactsV1 {
                exit_code: transport.transport_exit_code,
                duration_ms_decimal: transport.duration_ms.to_string(),
                stdout: capture(&transport.stdout),
                stderr: capture(&transport.stderr),
            }),
        };
        let mut event = crate::runner::event(
            &draft.run.plan,
            "broker.batch.result",
            serde_json::to_value(&facts)?,
        );
        event["command"] = serde_json::to_value(&draft.run.plan.request.command)?;
        let event = self.control.redactor().value(&event);
        let typed: crate::model::Event = serde_json::from_value(event.clone())?;
        typed.validate()?;
        let request = &draft.run.plan.request;
        let adapter_context = crate::adapters::AdapterContext {
            session_id: draft.run.session().to_string(),
            project_id: request.project_id.clone().unwrap_or_default(),
            sandbox_id: request.sandbox_id.clone().unwrap_or_default(),
            agent_id: request.agent_id.clone().unwrap_or_default(),
            correlation_id: request.correlation_id.clone().unwrap_or_default(),
            trace_id: request.trace_id.clone().unwrap_or_default(),
        };
        // With live collection the stdout records were already spooled and
        // delivered as they arrived, with their own `activity.coverage`. The
        // terminal batch then carries no second copy of them: its historical
        // coverage counts zero post-run events, and the capture keeps only its
        // byte and truncation facts.
        let mut normalized = crate::adapters::parse_redacted_capture(
            &draft.run.options().provider,
            &transport.stdout.bytes,
            transport.stdout.truncated,
            &adapter_context,
            self.control.redactor(),
        );
        if live_activity {
            normalized.events.clear();
        }
        let mut events = Vec::with_capacity(normalized.events.len() + 2);
        for value in normalized.events {
            let mut event: crate::model::Event = serde_json::from_value(value)?;
            // Historical adapters use empty strings when context is absent.
            // V4 preserves the exact Option scope of the accepted intention.
            event.session_id = request.session_id.clone();
            event.project_id = request.project_id.clone();
            event.sandbox_id = request.sandbox_id.clone();
            event.correlation_id = request.correlation_id.clone();
            event.trace_id = request.trace_id.clone();
            events.push(event);
        }
        let coverage = CoverageFactsV1 {
            version: 1,
            normalized_events: Some(events.len()),
            maximum_events: crate::adapters::MAX_EVENTS_PER_CAPTURE,
            event_limit_reached: Some(events.len() == crate::adapters::MAX_EVENTS_PER_CAPTURE),
            stdout_truncated: Some(transport.stdout.truncated),
            unterminated_final_line_omitted: Some(normalized.unterminated_final_line_omitted),
            nested_authorization: false,
            raw_output_capture: draft.run.options().capture_output,
        };
        let mut coverage: crate::model::Event = serde_json::from_value(crate::runner::event(
            &draft.run.plan,
            "observer.coverage",
            serde_json::to_value(coverage)?,
        ))?;
        coverage.coverage = "partial".into();
        events.push(coverage);
        let full3 = self.executor.enforcer.full3().is_some();
        events.push(typed);
        let events = events
            .into_iter()
            .map(|event| {
                Ok(serde_json::from_value(
                    self.control.redactor().value(&serde_json::to_value(event)?),
                )?)
            })
            .collect::<Result<Vec<crate::model::Event>>>()?;
        let private = if full3 {
            let prepared = PreparedCaptureV1 {
                full3_capture_v1: events,
            };
            prepared.validate(&job, &draft)?;
            serde_json::to_value(prepared)?
        } else {
            self.executor
                .writer
                .enqueue_events(self.operation, events)
                .await?;
            event
        };
        self.patch(|draft| {
            let managed = draft
                .run
                .plan
                .managed
                .as_mut()
                .context("managed result disappeared")?;
            if let Some(previous) = &managed.output_event {
                ensure!(same(previous, &private)?, "terminal result already differs");
            }
            managed.output_event = Some(private.clone());
            managed.output_acknowledged = false;
            managed.result = None;
            Ok(())
        })
        .await
    }

    pub(super) async fn save_observed_result(
        &self,
        terminal: &ContainerObservation,
    ) -> Result<ContainerObservation> {
        let (job, draft) = self.load().await?;
        let worker = draft.worker()?;
        let container_id = worker
            .attempt
            .container_id
            .as_deref()
            .context("worker has no retained container")?;
        let confirm = |event: &crate::model::Event| {
            validate_result_scope(&draft, event)?;
            confirmed_result_observation(
                &event.data,
                &worker.worker_id,
                &worker.attempt.attempt_id,
                container_id,
                terminal,
            )
        };
        let mut results = job
            .broker_checkpoint_v4()
            .into_iter()
            .flat_map(|checkpoint| checkpoint.events())
            .map(|entry| entry.event())
            .filter(|event| event.kind == "broker.batch.result");
        let outbox_result = results.next();
        ensure!(results.next().is_none(), "multiple retained batch results");
        if let Some(event) = draft
            .run
            .plan
            .managed
            .as_ref()
            .and_then(|managed| managed.output_event.as_ref())
        {
            let event = serde_json::from_value(retained_result(event)?.clone())?;
            let observed = confirm(&event)?;
            if let Some(outbox) = outbox_result {
                ensure!(
                    same(&event, outbox)?,
                    "checkpoint and outbox retain different batch results"
                );
            }
            return Ok(observed);
        }
        let (event, observed) = if let Some(event) = outbox_result {
            (event.clone(), confirm(event)?)
        } else {
            let facts = BatchResultFactsV1 {
                version: 1,
                worker_id: worker.worker_id.clone(),
                attempt_id: worker.attempt.attempt_id.clone(),
                observation: terminal.clone(),
                transport: None,
            };
            let event: crate::model::Event =
                serde_json::from_value(self.control.redactor().value(&crate::runner::event(
                    &draft.run.plan,
                    "broker.batch.result",
                    serde_json::to_value(facts)?,
                )))?;
            let observed = confirm(&event)?;
            if self.executor.enforcer.full3().is_none() {
                let coverage = observation_only_coverage(&draft)?;
                self.executor
                    .writer
                    .enqueue_events(self.operation, vec![coverage, event.clone()])
                    .await?;
            }
            (event, observed)
        };
        let event = serde_json::to_value(event)?;
        self.patch(|draft| {
            let managed = draft
                .run
                .plan
                .managed
                .as_mut()
                .context("managed state disappeared")?;
            ensure!(
                managed.output_event.is_none(),
                "terminal event appeared concurrently"
            );
            managed.output_event = Some(event.clone());
            managed.output_acknowledged = false;
            Ok(())
        })
        .await?;
        Ok(observed)
    }

    fn full3_result_deliverable(
        &self,
        draft: &Draft,
        event: &crate::model::Event,
    ) -> Result<EventDelivery> {
        if event.kind != "broker.batch.result" || self.executor.enforcer.full3().is_none() {
            return Ok(EventDelivery::Ready);
        }
        validate_result_scope(draft, event)?;
        let worker = draft.worker()?;
        if worker.state != WorkerStateV1::Terminal || worker.quota_held {
            return Ok(EventDelivery::AwaitTerminal);
        }
        let managed = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("managed result is missing")?;
        if let Some(private) = &managed.output_event {
            ensure!(
                same(retained_result(private)?, event)?,
                "private and pending worker results differ"
            );
        }
        let facts: BatchResultFactsV1 = serde_json::from_value(event.data.clone())?;
        let owned = managed
            .owned
            .as_ref()
            .context("retained worker ownership is missing")?;
        let binding = managed
            .binding
            .as_ref()
            .context("retained worker binding is missing")?;
        let observed = full3_recovered_observation(worker, owned, binding, &facts.observation)?;
        let retained = worker
            .last_observation
            .as_ref()
            .context("terminal observation is missing")?;
        ensure!(
            facts.version == 1
                && facts.worker_id == worker.worker_id
                && facts.attempt_id == worker.attempt.attempt_id
                && matches_terminal_ack(worker, observed),
            "worker result differs from the terminal observation"
        );
        // The strict checkpoint read has already verified each receipt's input hash,
        // operation, revision and exact projected worker. Select the matching Observe.
        for operation in draft.operations.iter().rev() {
            let Operation::WorkerMutation {
                request,
                response: Some(ack),
            } = operation
            else {
                continue;
            };
            if let WorkerTransitionV1::Observe { observation } = &request.transition
                && observation == retained
                && ack.worker.worker_id == worker.worker_id
                && ack.worker.attempt == worker.attempt
                && ack.worker.state == WorkerStateV1::Terminal
                && !ack.worker.quota_held
            {
                return Ok(EventDelivery::AfterTerminal(ack.receipt.audit_seq));
            }
        }
        Err(anyhow!(
            "worker result lacks its exact terminal acknowledgement"
        ))
    }

    pub(super) async fn post_worker_result(&self) -> Result<()> {
        let (job, draft) = self.load().await?;
        let managed = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("managed state is missing")?;
        if managed.output_acknowledged {
            return Ok(());
        }
        let Some(private) = managed.output_event.as_ref() else {
            // Attach output lost across a process crash is unknown. A later
            // terminal observation cannot reconstruct historical captures.
            return Ok(());
        };
        let event = retained_result(private)?;
        let typed: crate::model::Event = serde_json::from_value(event.clone())?;
        ensure!(
            typed.kind == "broker.batch.result",
            "private worker result has a different event kind"
        );
        let delivery = self.full3_result_deliverable(&draft, &typed)?;
        ensure!(
            !matches!(delivery, EventDelivery::AwaitTerminal),
            "worker result awaits its terminal acknowledgement"
        );
        let coverage_missing = self.executor.enforcer.full3().is_some()
            && !job
                .broker_checkpoint_v4()
                .into_iter()
                .flat_map(|v4| v4.events())
                .any(|entry| entry.event().kind == "observer.coverage");
        let event_id = Uuid::parse_str(&typed.id)?;
        if private.get("full3_capture_v1").is_some() {
            ensure!(
                self.executor.enforcer.full3().is_some(),
                "prepared Full3 capture requires its Full writer"
            );
            let prepared: PreparedCaptureV1 = serde_json::from_value(private.clone())?;
            prepared.validate(&job, &draft)?;
            let mut records = prepared.full3_capture_v1;
            let pair = records.split_off(records.len() - 2);
            // The restricted cold owner can acknowledge only the coverage/result pair.
            // Finish any normalized records first; replay uses their frozen IDs/bodies.
            if !records.is_empty() {
                self.executor
                    .writer
                    .enqueue_events(self.operation, records)
                    .await?;
                self.replay_events().await?;
            }
            self.executor
                .writer
                .enqueue_events(self.operation, pair)
                .await?;
        } else if coverage_missing {
            let facts: BatchResultFactsV1 = serde_json::from_value(typed.data.clone())?;
            ensure!(
                facts.transport.is_none(),
                "captured result is missing its measured coverage"
            );
            let coverage = observation_only_coverage(&draft)?;
            self.executor
                .writer
                .enqueue_events(self.operation, vec![coverage, typed])
                .await?;
        } else {
            self.executor
                .writer
                .enqueue_event(self.operation, typed)
                .await?;
        }
        self.replay_events().await?;
        if let EventDelivery::AfterTerminal(terminal_seq) = delivery {
            let (confirmed, _) = self.load().await?;
            ensure!(
                confirmed
                    .broker_checkpoint_v4()
                    .into_iter()
                    .flat_map(|v4| v4.events())
                    .any(|entry| entry.event_id() == event_id
                        && entry.audit_seq().is_some_and(|seq| seq > terminal_seq)),
                "worker result delivery acknowledgement is missing"
            );
        }
        self.patch(|draft| {
            let managed = draft
                .run
                .plan
                .managed
                .as_mut()
                .context("managed result disappeared")?;
            ensure!(
                managed
                    .output_event
                    .as_ref()
                    .is_some_and(|current| current == private
                        || current == event && managed.output_acknowledged),
                "pending event changed"
            );
            managed.output_event = Some(event.clone());
            managed.output_acknowledged = true;
            Ok(())
        })
        .await
    }

    pub(super) async fn replay_events(&self) -> Result<()> {
        let (job, draft) = self.load().await?;
        let pending = job
            .broker_checkpoint_v4()
            .map(|cp| {
                cp.events()
                    .iter()
                    .filter(|entry| entry.audit_seq().is_none())
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let worker = draft
            .worker()
            .ok()
            .map(|worker| (worker.worker_id.clone(), worker.attempt.attempt_id.clone()));
        let worker_ref = worker
            .as_ref()
            .map(|(worker_id, attempt_id)| (worker_id.as_str(), attempt_id.as_str()));
        let mut acknowledgements = Vec::with_capacity(pending.len());
        for entry in pending {
            let delivery = self.full3_result_deliverable(&draft, entry.event())?;
            if matches!(delivery, EventDelivery::AwaitTerminal) {
                continue;
            }
            let control_only = self.retirement_control_delivery(&job, &entry)?;
            let seq = self
                .control
                .post_worker_event(worker_ref, entry.event(), control_only)
                .await?;
            if let EventDelivery::AfterTerminal(terminal_seq) = delivery {
                ensure!(
                    seq > terminal_seq,
                    "worker result audit entry precedes its terminal acknowledgement"
                );
            }
            acknowledgements.push((entry.event_id(), seq));
        }
        if !acknowledgements.is_empty() {
            self.executor
                .writer
                .acknowledge_events(self.operation, acknowledgements)
                .await?;
        }
        Ok(())
    }

    fn redact_for_outbox(&self, event: serde_json::Value) -> Result<crate::model::Event> {
        // Freeze redaction before the outbox entry. POST uses exactly these
        // bytes/UUID/timestamp again after a lost HTTP or writer ACK.
        let event: crate::model::Event =
            serde_json::from_value(self.control.redactor().value(&event))?;
        event.validate()?;
        Ok(event)
    }

    pub(super) async fn emit_event(&self, event: crate::model::Event) -> Result<()> {
        let event = self.redact_for_outbox(serde_json::to_value(event)?)?;
        self.executor
            .writer
            .enqueue_event(self.operation, event.clone())
            .await?;
        let worker = if self.control.owned_client().is_some() {
            self.load().await.ok().and_then(|(_, draft)| {
                draft
                    .worker()
                    .ok()
                    .map(|worker| (worker.worker_id.clone(), worker.attempt.attempt_id.clone()))
            })
        } else {
            None
        };
        let worker_ref = worker
            .as_ref()
            .map(|(worker_id, attempt_id)| (worker_id.as_str(), attempt_id.as_str()));
        let seq = self
            .control
            .post_worker_event(worker_ref, &event, false)
            .await?;
        self.executor
            .writer
            .acknowledge_event(self.operation, Uuid::parse_str(&event.id)?, seq)
            .await?;
        Ok(())
    }

    pub(super) async fn fact_event(&self, kind: &str, data: &impl Serialize) -> Result<()> {
        let (_, draft) = self.load().await?;
        let event = crate::runner::event(&draft.run.plan, kind, serde_json::to_value(data)?);
        self.emit_event(serde_json::from_value(event)?).await
    }

    pub(super) async fn final_scan(&self, runtime: &ManagedRuntime) -> Result<BatchStep<usize>> {
        self.stage(LocalFailurePhaseV1::FinalScan);
        let (job, draft) = self.load().await?;
        if let Some(checkpoint) = job.broker_checkpoint_v4() {
            for entry in checkpoint.events().iter().rev() {
                if entry.event().kind == "broker.batch.scan" {
                    let facts: ScanFactsV1 = serde_json::from_value(entry.event().data.clone())?;
                    ensure!(
                        entry.audit_seq().is_some()
                            && facts.version == 1
                            && facts.worker_id == draft.worker()?.worker_id,
                        "scan result context differs"
                    );
                    return Ok(ControlFlow::Continue(facts.changed_files));
                }
            }
        }
        let receipt = self.admission_receipt().await?;
        // A final scan whose transport bytes were lost can be repeated under a
        // new helper identity. Import, worker and existing claims are untouched.
        let completion = continue_step!(
            self.helper(
                runtime,
                HelperPurposeV1::FinalScan,
                HelperPermissionV1::Admission { receipt },
                Some(Uuid::new_v4()),
            )
            .await?
        );
        let manifest = completion
            .manifest
            .context("final scan bytes are unavailable")?;
        let checkpoint = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("source manifest is missing")?;
        let changes = workspace::diff_manifests(&checkpoint.before, &manifest);
        let changed_files = changes.len();
        let mut facts = ScanFactsV1 {
            version: 1,
            worker_id: draft.worker()?.worker_id.clone(),
            helper_id: completion.policy.helper_id,
            manifest_digest: content_hash("ai-guard:workspace-manifest:v1", &manifest)?,
            changed_files,
            truncated: changed_files > 200,
            changes: changes
                .into_iter()
                .take(200)
                .map(|change| ChangeFactsV1 {
                    path: change.path,
                    change: match change.change {
                        "created" => ChangeKindV1::Created,
                        "deleted" => ChangeKindV1::Deleted,
                        _ => ChangeKindV1::Modified,
                    },
                    before: change.before,
                    after: change.after,
                })
                .collect(),
        };
        // Paths may themselves be long. Bound after redaction as well as by
        // count; the total count and the explicit truncated flag stay true.
        while serde_json::to_vec(
            &self
                .control
                .redactor()
                .value(&serde_json::to_value(&facts)?),
        )?
        .len()
            > 110 * 1024
        {
            ensure!(
                facts.changes.pop().is_some(),
                "scan metadata exceeds its bound"
            );
            facts.truncated = true;
        }
        self.fact_event("broker.batch.scan", &facts).await?;
        Ok(ControlFlow::Continue(changed_files))
    }

    pub(super) async fn export(
        &self,
        target: ValidatedExportTarget,
    ) -> Result<BatchStep<ExportCompletion>> {
        self.stage(LocalFailurePhaseV1::Export);
        self.replay_events().await?;
        self.reconcile_pending().await?;
        self.generation_current()?;
        let (job, draft) = self.load().await?;
        if let Some(checkpoint) = job.broker_checkpoint_v4() {
            for entry in checkpoint.events().iter().rev() {
                if entry.event().kind == "broker.batch.export" {
                    let facts: ExportFactsV1 = serde_json::from_value(entry.event().data.clone())?;
                    if facts.request_id == target.request_id() {
                        ensure!(
                            facts.version == 1
                                && facts.destination_ref == target.destination_ref()
                                && facts.destination_intent_hash
                                    == target.destination_intent_hash(),
                            "export request conflicts with its result"
                        );
                        return Ok(ControlFlow::Continue(ExportCompletion {
                            request_id: facts.request_id,
                            manifest_digest: facts.manifest_digest,
                            files: facts.files,
                        }));
                    }
                }
            }
        }
        let worker = draft.worker()?.clone();
        ensure!(
            worker.state == WorkerStateV1::Terminal && !worker.quota_held,
            "export requires an acknowledged runtime terminal"
        );
        let checkpoint = draft
            .run
            .plan
            .managed
            .as_ref()
            .context("managed preparation is missing")?;
        let runtime = managed::broker_runtime(
            checkpoint,
            self.context.runtime(),
            draft.run.options().allow_rootful_runtime,
            self.launch_profile.as_ref(),
        )
        .await?;
        let request = ExportRequestV1 {
            version: 1,
            operation_id: target.request_id().to_string(),
            worker_id: worker.worker_id,
            attempt_id: worker.attempt.attempt_id,
            destination_ref: target.destination_ref().into(),
            destination_intent_hash: target.destination_intent_hash().into(),
        };
        let (response, _) = self
            .rpc(Operation::Export {
                request,
                response: None,
            })
            .await?;
        let Operation::Export {
            response: Some(receipt),
            ..
        } = response
        else {
            return Err(anyhow!("export permission acknowledgement is missing"));
        };
        let permission = HelperPermissionV1::Export {
            receipt,
            destination_ref: target.destination_ref().into(),
            destination_intent_hash: target.destination_intent_hash().into(),
        };
        let completion = continue_step!(
            self.helper(
                &runtime,
                HelperPurposeV1::Export,
                permission,
                Some(target.request_id()),
            )
            .boxed()
            .await?
        );
        let bytes = completion
            .bytes
            .context("export transport bytes are unavailable; destination was not recreated")?;
        self.publish_export(target, bytes)
            .await
            .map(ControlFlow::Continue)
    }

    pub(super) async fn publish_export(
        &self,
        target: ValidatedExportTarget,
        bytes: Vec<u8>,
    ) -> Result<ExportCompletion> {
        let (_, draft) = self.load().await?;
        self.generation_current()?;
        let name = target
            .destination()
            .file_name()
            .context("export destination has no component")?
            .to_os_string();
        let request_id = target.request_id();
        let destination_ref = target.destination_ref().to_owned();
        let destination_intent_hash = target.destination_intent_hash().to_owned();
        let known_secrets = self.control.redactor().secret_literals().to_vec();
        let report = tokio::task::spawn_blocking(move || {
            target.parent().extract_with_report_checking_secrets(
                bytes.as_slice(),
                &name,
                Limits::default(),
                &known_secrets,
            )
        })
        .await??;
        let manifest_digest = content_hash("ai-guard:workspace-manifest:v1", &report.manifest)?;
        // Keep the closed export V1 fact and IPC acknowledgement unchanged.
        // This separate descriptive event extends the generic audit stream;
        // its absence in historical exports means unknown, never zero.
        let policy = ExportPolicyFactsV1 {
            version: 1,
            request_id,
            manifest_digest: manifest_digest.clone(),
            omitted_entries: report.omitted_entries,
        };
        let files = report.manifest.len();
        let result = ExportFactsV1 {
            version: 1,
            request_id,
            destination_ref,
            destination_intent_hash,
            manifest_digest: manifest_digest.clone(),
            files,
        };
        let event =
            |kind, data| self.redact_for_outbox(crate::runner::event(&draft.run.plan, kind, data));
        let events = vec![
            event("workspace.export.policy", serde_json::to_value(policy)?)?,
            event("broker.batch.export", serde_json::to_value(result)?)?,
        ];
        // Publish both observations in one revision before either POST so a
        // lost response can replay the same audit facts and export receipt.
        self.executor
            .writer
            .enqueue_events(self.operation, events)
            .await?;
        self.replay_events().await?;
        Ok(ExportCompletion {
            request_id,
            manifest_digest,
            files,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ChangeKindV1 {
    Created,
    Modified,
    Deleted,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeFactsV1 {
    path: String,
    change: ChangeKindV1,
    before: Option<workspace::Fingerprint>,
    after: Option<workspace::Fingerprint>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanFactsV1 {
    version: u32,
    worker_id: String,
    helper_id: String,
    manifest_digest: String,
    changed_files: usize,
    truncated: bool,
    changes: Vec<ChangeFactsV1>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportFactsV1 {
    version: u32,
    request_id: Uuid,
    destination_ref: String,
    destination_intent_hash: String,
    manifest_digest: String,
    files: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPolicyFactsV1 {
    version: u32,
    request_id: Uuid,
    manifest_digest: String,
    omitted_entries: u64,
}

#[cfg(test)]
mod observed_result_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retained_result_reuses_its_sample_only_for_the_same_terminal_facts() -> Result<()> {
        const WORKER: &str = "00000000-0000-4000-8000-000000000001";
        const ATTEMPT: &str = "00000000-0000-4000-8000-000000000002";
        let container = "a".repeat(64);
        let retained = json!({
            "version": 1,
            "worker_id": WORKER,
            "attempt_id": ATTEMPT,
            "observation": {
                "id": container,
                "name": "retained-worker",
                "image_id": "b".repeat(64),
                "restart_count": 0,
                "process": {
                    "status": "exited",
                    "running": false,
                    "started_at": "2026-11-27T12:00:00Z",
                    "finished_at": "2026-11-27T12:00:02Z",
                    "exit_code": 0,
                    "oom_killed": false,
                },
                "allocation": {
                    "cpu": {"quota": 1, "period": 1},
                    "memory_bytes": 1073741824_u64,
                    "pids_limit": 256,
                },
                "configuration_fingerprint": "c".repeat(64),
                "observed_at": "2026-11-27T12:00:03Z",
                "diagnostics": [],
            },
            "transport": {
                "exit_code": 125,
                "duration_ms_decimal": "2000",
                "stdout": {"total_bytes": 0, "truncated": false, "text_clipped": null, "text": null},
                "stderr": {"total_bytes": 0, "truncated": false, "text_clipped": null, "text": null},
            },
        });
        let original: ContainerObservation =
            serde_json::from_value(retained["observation"].clone())?;
        let mut terminal = original.clone();
        terminal.observed_at += chrono::Duration::seconds(3);
        terminal.configuration_fingerprint_version = Some(1);
        let confirm = |data: &serde_json::Value| {
            confirmed_result_observation(data, WORKER, ATTEMPT, &container, &terminal)
        };
        assert!(same(&confirm(&retained)?, &original)?);
        let mut observation_only = retained.clone();
        observation_only["transport"] = serde_json::Value::Null;
        assert!(same(&confirm(&observation_only)?, &original)?);

        for (field, changed) in [
            ("/version", json!(2)),
            ("/worker_id", json!(ATTEMPT)),
            ("/attempt_id", json!(WORKER)),
            ("/observation/id", json!("d".repeat(64))),
            ("/observation/name", json!("other-worker")),
            ("/observation/image_id", json!("e".repeat(64))),
            ("/observation/restart_count", json!(1)),
            ("/observation/allocation/pids_limit", json!(257)),
            (
                "/observation/configuration_fingerprint",
                json!("f".repeat(64)),
            ),
            ("/observation/process/status", json!("running")),
            ("/observation/process/running", json!(true)),
            (
                "/observation/process/started_at",
                json!("2026-11-27T12:00:01Z"),
            ),
            (
                "/observation/process/finished_at",
                json!("2026-11-27T12:00:04Z"),
            ),
            ("/observation/process/exit_code", json!(7)),
            ("/observation/process/oom_killed", json!(true)),
        ] {
            let mut different = retained.clone();
            *different.pointer_mut(field).unwrap() = changed;
            assert!(confirm(&different).is_err(), "accepted divergence {field}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod export_report_compatibility_tests {
    use super::{ExportFactsV1, ExportPolicyFactsV1};

    const LEGACY: &str = r#"{"version":1,"request_id":"00000000-0000-4000-8000-000000000001","destination_ref":"synthetic-export","destination_intent_hash":"synthetic-intent","manifest_digest":"synthetic-manifest","files":2}"#;

    #[test]
    fn legacy_export_fact_keeps_unknown_omissions_and_identical_bytes() {
        let facts: ExportFactsV1 = serde_json::from_str(LEGACY).unwrap();
        // Rewriting a historical fact with a fabricated zero would change the
        // retained event bytes and its hash during reconciliation.
        assert_eq!(serde_json::to_string(&facts).unwrap(), LEGACY);
    }

    #[test]
    fn observed_export_omissions_survive_fact_serialization() {
        for observed in [0, 3] {
            let legacy: ExportFactsV1 = serde_json::from_str(LEGACY).unwrap();
            let facts = ExportPolicyFactsV1 {
                version: 1,
                request_id: legacy.request_id,
                manifest_digest: legacy.manifest_digest,
                omitted_entries: observed,
            };
            let bytes = serde_json::to_vec(&facts).unwrap();
            let replay: ExportPolicyFactsV1 = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(replay.omitted_entries, observed);
            assert_eq!(serde_json::to_vec(&replay).unwrap(), bytes);
        }
    }
}
