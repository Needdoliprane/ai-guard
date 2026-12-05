//! The native owned broker is the sole writer on the original engine attach.
//! The private journal contains only scoped identifiers and bounded evidence.
//! Reading a journal can replay observations, never a worker input frame.
#[path = "conversation_journal.rs"]
mod journal;

use super::Execution;
use crate::{
    broker::{enforcer::CancelGeneration, journal::AcceptedJobV1},
    control::{WorkerV1, owned_conversation::*, session_message::peer},
    control_fs::Directory,
    runner::broker::OwnedExecutionClient,
    runtime::conversation::{ConversationOwner, ConversationPipes, WriteFence},
};
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use journal::{Destination, Journal, Record, Reservation};
#[cfg(test)]
use journal::{JOURNAL_BOUND, JournalPage};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep, timeout, timeout_at},
};
use uuid::Uuid;

const CALL_BOUND: Duration = Duration::from_secs(12);
const POLL: Duration = Duration::from_millis(650);

pub(super) struct Owner {
    destination: Destination,
    root: Directory,
    client: Arc<OwnedExecutionClient>,
    cancel: CancelGeneration,
    generation: u64,
}

impl Execution<'_> {
    pub(super) fn conversation_owner(
        &self,
        job: &AcceptedJobV1,
        worker: &WorkerV1,
    ) -> Result<Option<Owner>> {
        let Some(selection) = worker.launch.conversation.as_ref() else {
            return Ok(None);
        };
        let launch = job
            .intent()
            .native_launch()
            .context("conversation requires a committed native launch")?;
        let subject = self
            .control
            .owned_reservation_subject()
            .context("conversation requires an enrolled broker")?;
        ensure!(
            self.executor.enforcer.full3().is_some()
                && launch.conversation.as_ref() == Some(selection)
                && self.context.scope().tenant_id() == subject.tenant_id,
            "conversation launch scope differs"
        );
        selection.validate()?;
        Ok(Some(Owner {
            destination: Destination {
                namespace: self.context.scope().control_namespace_uuid(),
                operation: job.operation_id(),
                launch: launch.launch_operation_id,
                incarnation: Uuid::parse_str(&subject.incarnation_id)?,
                session: Uuid::parse_str(&worker.launch.session_id)?,
                worker: Uuid::parse_str(&worker.worker_id)?,
                attempt: Uuid::parse_str(&worker.attempt.attempt_id)?,
                selection: selection.clone(),
            },
            root: self
                .executor
                .activity_root
                .clone()
                .context("conversation journal root unavailable")?,
            client: self
                .control
                .owned_client()
                .context("owned conversation transport unavailable")?,
            cancel: self.context.cancel_generation().clone(),
            generation: self.generation,
        }))
    }

    pub(super) async fn recover_conversation(
        &self,
        job: &AcceptedJobV1,
        worker: &WorkerV1,
    ) -> Result<()> {
        if let Some(owner) = self.conversation_owner(job, worker)? {
            let runtime_instance = worker
                .attempt
                .container_id
                .clone()
                .context("conversation instance unknown")?;
            let initial = owner.record(runtime_instance, String::new());
            if let Some(mut journal) = Journal::acquire(owner.root.clone(), initial, false).await? {
                owner.finish_lost_channel(&mut journal).await?;
            }
        }
        Ok(())
    }
}

impl Owner {
    fn record(&self, runtime_instance: String, handshake_hash: String) -> Record {
        let dst = &self.destination;
        Record {
            destination: dst.clone(),
            link: None,
            reservation: None,
            close: None,
            settled: false,
            open: ConversationOpenV2 {
                operation_id: Uuid::new_v4(),
                session_id: dst.session,
                launch_operation_id: dst.launch,
                attempt_id: dst.attempt,
                incarnation_id: dst.incarnation,
                runtime_instance,
                expected_input_epoch: 0,
                selection: dst.selection.clone(),
                handshake_hash,
            },
        }
    }

    async fn exchange(
        &self,
        request: OwnedConversationRequestV2,
    ) -> Result<OwnedConversationReplyV2> {
        let reply = timeout(
            CALL_BOUND,
            self.client
                .conversation(&self.destination.worker.to_string(), &request),
        )
        .await
        .context("conversation control timed out")??;
        ensure!(
            reply.receipt.link.session_id == self.destination.session,
            "conversation session changed"
        );
        if let OwnedConversationRequestV2::Reserve(request) = request {
            ensure!(
                reply
                    .receipt
                    .intent_id
                    .is_none_or(|id| id == request.operation_id),
                "conversation intent differs from the reservation"
            );
        }
        Ok(reply)
    }

    async fn state(
        &self,
        link: &ConversationLinkV2,
        close: Option<ConversationCloseReasonV2>,
    ) -> Result<ConversationReceiptV2> {
        let request = OwnedConversationRequestV2::State(ConversationStateV2 {
            operation_id: Uuid::new_v4(),
            link: link.clone(),
            close,
        });
        Ok(self.exchange(request).await?.receipt)
    }

    async fn report(
        &self,
        journal: &mut Journal,
        evidence: ConversationObservationV2,
    ) -> Result<()> {
        let req = journal.prepare_observation(evidence).await?;
        self.exchange(OwnedConversationRequestV2::Observe(req))
            .await?;
        Ok(())
    }

    /// Reopen solely for facts. An unacknowledged prepare is queried on the
    /// original link; recovery cannot create an intent or touch worker input.
    async fn settle(&self, journal: &mut Journal) -> Result<()> {
        let link = match journal.record.link.clone() {
            Some(link) => link,
            None => {
                let lookup = ConversationLinkV2 {
                    session_id: self.destination.session,
                    binding_id: journal.record.open.operation_id,
                    input_epoch: 0,
                };
                let confirmed = self.state(&lookup, None).await?.link;
                journal.record.link = Some(confirmed.clone());
                journal.persist().await?;
                confirmed
            }
        };
        let Some(turn) = journal.record.reservation.clone() else {
            return Ok(());
        };
        ensure!(turn.observations.len() <= 4, "invalid conversation journal");
        for observation in &turn.observations {
            ensure!(
                observation.link == link
                    && observation.intent_id == turn.intent
                    && observation.message_operation_id == turn.message,
                "conversation evidence scope differs"
            );
            self.exchange(OwnedConversationRequestV2::Observe(observation.clone()))
                .await?;
        }
        if turn.observations.iter().any(|r| {
            matches!(
                r.observation,
                ConversationObservationV2::Acknowledged { .. }
                    | ConversationObservationV2::TurnResult { .. }
                    | ConversationObservationV2::DeliveryUncertain
            )
        }) {
            return Ok(());
        }
        let state = self.state(&link, None).await?;
        if state.last_observation.as_ref().is_some_and(|fact| {
            fact.intent_id == turn.intent
                && fact.message_operation_id == turn.message
                && matches!(
                    fact.observation,
                    ConversationObservationV2::Acknowledged { .. }
                        | ConversationObservationV2::TurnResult { .. }
                        | ConversationObservationV2::DeliveryUncertain
                )
        }) {
            return Ok(());
        }
        ensure!(
            state.intent_id.is_none_or(|id| id == turn.intent),
            "unrelated intention on the retained conversation link"
        );
        if state.intent_id == Some(turn.intent) {
            let committed = state
                .message_operation_id
                .context("missing committed conversation message")?;
            ensure!(
                !turn.writing || turn.message == committed,
                "conversation intent changed"
            );
            journal
                .record
                .reservation
                .as_mut()
                .context("missing conversation intent")?
                .message = committed;
        }
        // The pre-write journal itself proves the grant. If a read ever loses
        // its in-flight pointer, report against the known grant anyway: the
        // Store verifies its immutable identity and predecessor before commit.
        if turn.writing || state.intent_id == Some(turn.intent) {
            self.report(journal, ConversationObservationV2::DeliveryUncertain)
                .await?;
        }
        Ok(())
    }

    async fn finish_lost_channel(&self, journal: &mut Journal) -> Result<()> {
        ensure!(
            journal.synchronized,
            "conversation journal requires reopening"
        );
        let observations = self.settle(journal).await;
        // A missing binding cannot be closed by guessing an epoch. If resolve
        // succeeded but an observation failed, closure still gets its chance.
        let link = journal.link()?.clone();
        let current = self.state(&link, None).await?;
        let reason = current
            .closed
            .unwrap_or(ConversationCloseReasonV2::ChannelLost);
        if journal
            .record
            .close
            .as_ref()
            .is_none_or(|old| old.close != Some(reason))
        {
            journal.record.close = Some(ConversationStateV2 {
                operation_id: Uuid::new_v4(),
                link: link.clone(),
                close: Some(reason),
            });
            journal.persist().await?;
        }
        let close = journal
            .record
            .close
            .clone()
            .context("missing conversation closure")?;
        self.exchange(OwnedConversationRequestV2::State(close))
            .await?;
        observations?;
        journal.record.settled = true;
        journal.persist().await?;
        Ok(())
    }

    async fn drive_turn(
        &self,
        journal: &mut Journal,
        pipes: &mut ConversationPipes,
        fence: &WriteFence,
        state: ConversationReceiptV2,
        rpc_id: u64,
        open_deadline: Instant,
    ) -> Result<()> {
        let state_deadline = open_deadline.min(expiry(&state)?);
        before_expiry(state_deadline)?;
        let link = journal.link()?.clone();
        let intent = Uuid::new_v4();
        let expected = state
            .message_operation_id
            .context("missing pending message")?;
        journal.record.reservation = Some(Reservation {
            intent,
            message: expected,
            writing: false,
            observations: Vec::new(),
        });
        journal.persist().await?;
        fence.check()?;
        before_expiry(state_deadline)?;
        let reply = timeout_at(
            state_deadline,
            self.exchange(OwnedConversationRequestV2::Reserve(ConversationReserveV2 {
                operation_id: intent,
                link: link.clone(),
            })),
        )
        .await??;
        let Some(message) = reply.receipt.message_operation_id else {
            return Ok(());
        };
        ensure!(
            reply.receipt.closed.is_none() && reply.receipt.intent_id == Some(intent),
            "conversation authority was closed"
        );
        let text = reply
            .content
            .context("conversation content was already handed off")?;
        let frame = peer::turn(message, intent, rpc_id, &text)?;
        drop(text);
        // Durable local attempt precedes even the first byte. The exclusive
        // physical channel has one task and the journal has one scoped lease.
        journal.record.reservation = Some(Reservation {
            intent,
            message,
            writing: true,
            observations: Vec::new(),
        });
        journal.persist().await?;
        // A central STOP, revocation or loss of the authority since Reserve
        // prevents a write that can still be avoided.
        // UTC may move backwards after Open. No later receipt may extend
        // a monotonic horizon that this owner has already established.
        let grant_deadline = state_deadline.min(expiry(&reply.receipt)?);
        let reauthorize = || async {
            before_expiry(grant_deadline)?;
            let current = timeout_at(grant_deadline, self.state(&link, None)).await??;
            ensure!(
                current.closed.is_none()
                    && current.intent_id == Some(intent)
                    && current.message_operation_id == Some(message),
                "conversation intention closed before write"
            );
            let deadline = grant_deadline.min(expiry(&current)?);
            before_expiry(deadline)?;
            Ok(deadline)
        };
        let checked_deadline = reauthorize().await?;
        fence.check()?;
        let deadline = pipes
            .write(
                &frame,
                fence,
                checked_deadline,
                Instant::now() + CALL_BOUND,
                reauthorize,
            )
            .await?;
        let written = ConversationObservationV2::FrameWritten {
            rpc_id,
            frame_hash: hex::encode(Sha256::digest(frame.as_bytes())),
        };
        // A lost HTTP observation reply cannot discard proof still available
        // on the owned stream. Collect and durably retain it independently of
        // publication, whose FIFO preserves the Store's predecessor order.
        let (ready, mut pending) = tokio::sync::mpsc::channel(3);
        let collect = async move {
            let frame = journal.prepare_observation(written).await?;
            let _ = ready.try_send(frame);
            let ack = pipes
                .read(deadline.min(Instant::now() + CALL_BOUND))
                .await?;
            let turn = peer::acknowledge(message, intent, rpc_id, &ack)?;
            let ack = journal
                .prepare_observation(ConversationObservationV2::Acknowledged {
                    rpc_id,
                    turn_id: turn.to_string(),
                })
                .await?;
            let _ = ready.try_send(ack);
            let result = pipes
                .read(deadline.min(Instant::now() + CALL_BOUND))
                .await?;
            peer::completed(message, intent, turn, &result)?;
            let result = journal
                .prepare_observation(ConversationObservationV2::TurnResult {
                    turn_id: turn.to_string(),
                    result: ConversationTurnResultV2::Completed,
                })
                .await?;
            let _ = ready.try_send(result);
            Ok::<_, anyhow::Error>(())
        };
        let publish = async {
            while let Some(observation) = pending.recv().await {
                self.exchange(OwnedConversationRequestV2::Observe(observation))
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (received, published) = tokio::join!(collect, publish);
        received?;
        published
    }

    async fn supervise(
        &self,
        pipes: &mut ConversationPipes,
        container_id: String,
        stop: watch::Receiver<bool>,
    ) -> Result<()> {
        let challenge = Uuid::new_v4();
        let fence = WriteFence {
            cancel: self.cancel.clone(),
            generation: self.generation,
            stop,
        };
        let deadline = Instant::now() + CALL_BOUND;
        pipes
            .write(
                &peer::hello(challenge),
                &fence,
                deadline,
                deadline,
                || async { Ok(deadline) },
            )
            .await?;
        let handshake = peer::handshake_digest(challenge, &pipes.read(deadline).await?)?;
        let initial = self.record(container_id, handshake);
        let mut journal = Journal::acquire(self.root.clone(), initial, true)
            .await?
            .context("conversation journal missing")?;
        fence.check()?;
        let request = OwnedConversationRequestV2::Open(journal.record.open.clone());
        let opened = match self.exchange(request).await {
            Ok(reply) => reply.receipt,
            Err(error) => {
                self.finish_lost_channel(&mut journal).await?;
                return Err(error);
            }
        };
        ensure!(opened.closed.is_none(), "conversation link closed");
        let expires = expiry(&opened)?;
        journal.record.link = Some(opened.link.clone());
        journal.persist().await?;
        let mut rpc_id = 0u64;
        let result: Result<()> = async {
            loop {
                fence.check()?;
                before_expiry(expires)?;
                let state = match timeout_at(expires, self.state(&opened.link, None)).await? {
                    Ok(state) => state,
                    Err(error) if retry_idle_read(&error) => {
                        // Only the read is retried. No grant survives a lost
                        // control connection; the next turn still needs Reserve.
                        let mut stop = fence.stop.clone();
                        tokio::select! {
                            biased;
                            _ = stop.wait_for(|requested| *requested) => return Ok(()),
                            ended = pipes.idle_output() => return ended,
                            _ = sleep(Duration::from_secs(2)) => continue,
                        }
                    }
                    Err(error) => return Err(error),
                };
                if state.closed.is_some() {
                    return Ok(());
                }
                if state.message_operation_id.is_some() && state.intent_id.is_none() {
                    rpc_id = rpc_id
                        .checked_add(1)
                        .context("conversation RPC sequence exhausted")?;
                    self.drive_turn(&mut journal, pipes, &fence, state, rpc_id, expires)
                        .await?;
                } else {
                    let mut stop = fence.stop.clone();
                    tokio::select! {
                        biased;
                        _ = stop.wait_for(|requested| *requested) => return Ok(()),
                        ended = pipes.idle_output() => return ended,
                        _ = sleep(POLL) => (),
                    }
                }
            }
        }
        .await;
        // A failure has no delivery semantics of its own. Only retained
        // observations of this exact attempt can repair central evidence.
        self.finish_lost_channel(&mut journal).await?;
        result
    }
}

fn retry_idle_read(error: &anyhow::Error) -> bool {
    use crate::{
        broker_registry::owned_supervision::OwnedRetryClassV2 as Retry,
        runner::broker::OwnedExecutionRefusal,
    };
    error.is::<tokio::time::error::Elapsed>()
        || error
            .downcast_ref::<OwnedExecutionRefusal>()
            .is_some_and(|error| {
                matches!(
                    error.failure.retry(),
                    Retry::RetrySameOperation
                        | Retry::ReconcileSameOperation
                        | Retry::WaitForOperator
                )
            })
}

fn before_expiry(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "conversation monotonic deadline elapsed"
    );
    Ok(())
}

fn expiry(receipt: &ConversationReceiptV2) -> Result<Instant> {
    let time = chrono::DateTime::parse_from_rfc3339(&receipt.expires_at)?;
    let remaining = (time.with_timezone(&chrono::Utc) - chrono::Utc::now())
        .to_std()
        .context("conversation grant expired")?;
    ensure!(
        remaining <= Duration::from_secs(86401),
        "conversation grant exceeds launch bound"
    );
    Ok(Instant::now() + remaining)
}

impl ConversationOwner for Owner {
    fn run<'a>(
        self: Box<Self>,
        pipes: &'a mut ConversationPipes,
        container_id: String,
        stop: watch::Receiver<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.supervise(pipes, container_id, stop).await.is_err() {
                eprintln!("owned conversation channel requires reconciliation");
            }
        })
    }
}

impl super::BatchExecutor {
    /// This entry cannot obtain pipes, open a link, reserve content or run a
    /// job. The on-disk lease excludes the original stdio owner.
    pub(crate) async fn settle_lost_conversation(
        &self,
        job: &AcceptedJobV1,
        context: &crate::broker::service::AuthenticatedBatchContext,
    ) -> Result<()> {
        let execution = Execution::open(self, job.operation_id(), context).await?;
        let (_, draft) = execution.load().await?;
        let worker = draft.worker()?;
        ensure!(
            worker.attempt.start_operation_id.is_some(),
            "conversation has no original start"
        );
        execution.recover_conversation(job, worker).await
    }
}

#[cfg(test)]
#[path = "conversation_tests.rs"]
mod tests;
