//! Deliver spooled activity to the control plane in bounded, idempotent
//! batches.
//!
//! Delivery never removes spooled events. A batch carries each event with its
//! spool position; because each event id derives from that position, a replay
//! after an interruption returns the stored rows instead of appending
//! duplicates. Each refusal has a closed class:
//! - temporary: the same batch is retried with a bounded backoff;
//! - waiting for the operator (for example an exhausted audit): reported once,
//!   then retried at a slow cadence until the operator restores the audit or
//!   the run's drain ends;
//! - deterministic (forbidden, invalid, conflicting, outside the contract):
//!   reported once, then the run stops. The spool keeps the batch and its
//!   marker; the backlog bound then makes the gated hooks refuse.
//!
//! What remains in the spool after a run's drain is replayed only when the
//! broker drives the same unsettled job to its terminal phase again without a
//! live session (the terminal replay); nothing else redelivers it.
use super::{
    collector::{ActivityCollector, DeliveryCursor},
    spool::SpooledEvent,
};
use crate::model::Event;
use std::{fmt, io, time::Duration};
use tokio::{sync::watch, time::Instant};

/// Batch bounds. They stay within the owned request bound, envelope included.
pub const MAX_BATCH_EVENTS: usize = 64;
pub const MAX_BATCH_BYTES: usize = 200 * 1024;
const _: () = assert!(
    MAX_BATCH_EVENTS <= super::wire::MAX_OWNED_PROVIDER_ACTIVITY_EVENTS
        && MAX_BATCH_BYTES + 32 * 1024 <= super::wire::MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES
);
const IDLE_POLL: Duration = Duration::from_millis(200);
const MIN_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Slow cadence while the control plane waits for its operator.
const OPERATOR_RETRY: Duration = Duration::from_secs(30);

/// Where delivered activity goes: the owned control plane
/// (`owned_sink::OwnedActivitySink`) or the legacy runner batch route. The
/// batch keeps every event's spool position.
pub trait ActivitySink: Send + Sync {
    fn deliver(&self, batch: &[SpooledEvent]) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// What a refusal leaves possible for this batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryClass {
    /// Temporary: retry the same batch after a bounded backoff.
    Retry,
    /// The control plane waits for its operator: report, retry slowly.
    Wait,
    /// Deterministic: the same batch cannot be accepted; stop and report.
    Blocked,
}

/// Closed reason of a refusal, as reported on the owner's standard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryReason {
    /// A status-only refusal of the legacy runner route.
    GatewayRefused,
    /// No answer, a broken or timed-out exchange: the outcome is unknown.
    TransportUnavailable,
    /// A recognized temporary refusal.
    Temporary,
    WaitForOperator,
    /// A recognized deterministic refusal (forbidden, invalid, conflict).
    Stop,
    /// The batch does not match the owned contract; it never left the broker.
    LocalContract,
    /// A 200 that does not acknowledge every submitted position in order.
    Unacknowledged,
    /// A refusal or response outside the closed vocabulary.
    Unrecognized,
}
impl DeliveryReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayRefused => "gateway_refused",
            Self::TransportUnavailable => "transport_unavailable",
            Self::Temporary => "temporary",
            Self::WaitForOperator => "wait_for_operator",
            Self::Stop => "stop",
            Self::LocalContract => "local_contract",
            Self::Unacknowledged => "unacknowledged",
            Self::Unrecognized => "unrecognized",
        }
    }
}

/// A batch the control plane did not acknowledge. The spool keeps it; only
/// the HTTP status (when one was received), a closed reason and a closed
/// execution code (when present) are reported, never a remote body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeliveryRefusal {
    status: Option<u16>,
    class: DeliveryClass,
    reason: DeliveryReason,
    code: Option<&'static str>,
}
impl DeliveryRefusal {
    /// A temporary status-only refusal of the legacy runner route.
    pub(crate) fn status(status: u16) -> Self {
        Self::new(
            Some(status),
            DeliveryClass::Retry,
            DeliveryReason::GatewayRefused,
        )
    }
    /// No answer, a broken or timed-out exchange: the outcome is unknown.
    pub(crate) fn unavailable() -> Self {
        Self::new(
            None,
            DeliveryClass::Retry,
            DeliveryReason::TransportUnavailable,
        )
    }
    pub(crate) fn new(status: Option<u16>, class: DeliveryClass, reason: DeliveryReason) -> Self {
        Self {
            status,
            class,
            reason,
            code: None,
        }
    }
    /// Attach the closed `owned_execution_*` code from a classified execution
    /// refusal; never pass remote prose.
    pub(crate) const fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }
    pub(crate) fn http_status(self) -> Option<u16> {
        self.status
    }
    pub(crate) fn class(self) -> DeliveryClass {
        self.class
    }
    pub(crate) fn reason(self) -> DeliveryReason {
        self.reason
    }
    pub(crate) fn code(self) -> Option<&'static str> {
        self.code
    }
}
impl fmt::Display for DeliveryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = self.reason.as_str();
        match (self.status, self.code) {
            (Some(status), Some(code)) => write!(
                f,
                "provider activity batch refused (HTTP {status}, {reason}, {code})"
            ),
            (Some(status), None) => write!(
                f,
                "provider activity batch refused (HTTP {status}, {reason})"
            ),
            (None, Some(code)) => {
                write!(f, "provider activity delivery refused ({reason}, {code})")
            }
            (None, None) => write!(f, "provider activity delivery refused ({reason})"),
        }
    }
}
impl std::error::Error for DeliveryRefusal {}

/// Removal debt: the legacy runner route, retired with the Legacy runner.
impl ActivitySink for crate::runner::AuditClient {
    async fn deliver(&self, batch: &[SpooledEvent]) -> anyhow::Result<()> {
        let events: Vec<Event> = batch.iter().map(|spooled| spooled.event.clone()).collect();
        self.post_events_batch(&events)
            .await
            .map_err(
                |error| match error.downcast_ref::<crate::runner::EventPostFailure>() {
                    Some(crate::runner::EventPostFailure::Rejected(status)) => {
                        DeliveryRefusal::status(status.as_u16()).into()
                    }
                    _ => error,
                },
            )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardOutcome {
    /// Last delivery marker verified in this invocation.
    pub delivered_through: u64,
    pub failed_attempts: u64,
    pub last_error: Option<String>,
    /// Events without a local delivery marker at shutdown. An unavailable
    /// cursor or an unconfirmed marker leaves this count unknown.
    pub undelivered: Option<u64>,
    /// Closed reason of a deterministic refusal that stopped this run.
    pub blocked: Option<&'static str>,
}

trait ForwardSpool: Sync {
    fn batch(&self) -> Vec<SpooledEvent>;
    fn persist_delivery(&self, through: u64) -> anyhow::Result<()>;
    fn delivery_cursor(&self) -> anyhow::Result<DeliveryCursor>;
}

impl ForwardSpool for ActivityCollector {
    fn batch(&self) -> Vec<SpooledEvent> {
        self.pending(MAX_BATCH_EVENTS, MAX_BATCH_BYTES)
    }

    fn persist_delivery(&self, through: u64) -> anyhow::Result<()> {
        self.mark_delivered(through)
    }

    fn delivery_cursor(&self) -> anyhow::Result<DeliveryCursor> {
        ActivityCollector::delivery_cursor(self)
    }
}

/// Forward until the spool drains after stop, or a delivery confirmation
/// becomes unavailable. Stop starts a deadline for asynchronous waits.
/// The spool retains its events for a later recovery run.
pub async fn forward<S: ActivitySink>(
    collector: ActivityCollector,
    sink: &S,
    stop: watch::Receiver<bool>,
    drain: Duration,
) -> ForwardOutcome {
    forward_spool(&collector, sink, stop, drain, io::stderr()).await
}

async fn forward_spool(
    spool: &impl ForwardSpool,
    sink: &impl ActivitySink,
    mut stop: watch::Receiver<bool>,
    drain: Duration,
    mut diagnostics: impl io::Write,
) -> ForwardOutcome {
    let mut outcome = ForwardOutcome::default();
    let mut backoff = MIN_BACKOFF;
    let mut drain_until: Option<Instant> = None;
    let mut reported_refusal = false;
    let mut reported_wait = false;
    loop {
        if drain_until.is_none() && (*stop.borrow() || stop.has_changed().is_err()) {
            drain_until = Some(Instant::now() + drain);
        }
        if drain_until.is_some_and(|until| Instant::now() >= until) {
            break;
        }
        let batch = spool.batch();
        if batch.is_empty() {
            if drain_until.is_some() {
                break;
            }
            // A dropped owner is a stop: drain, never spin on a closed channel.
            if tokio::time::timeout(IDLE_POLL, wait_for_stop(&mut stop))
                .await
                .is_ok()
            {
                drain_until = Some(Instant::now() + drain);
            }
            continue;
        }
        let through = batch.last().map_or(0, |event| event.seq);
        let attempt = wait_with_drain(
            async { sink.deliver(&batch).await },
            &mut stop,
            &mut drain_until,
            drain,
        )
        .await
        .unwrap_or_else(|| Err(anyhow::anyhow!("activity drain deadline reached")));
        match attempt {
            Ok(()) => {
                let marker = spool.persist_delivery(through).and_then(|()| {
                    let cursor = spool.delivery_cursor()?;
                    anyhow::ensure!(
                        cursor.delivered >= through && cursor.delivered <= cursor.spooled,
                        "provider activity delivery marker did not advance"
                    );
                    Ok(())
                });
                if let Err(error) = marker {
                    outcome.failed_attempts += 1;
                    outcome.last_error = Some(crate::redaction::clip(&format!("{error:#}"), 300));
                    // The gateway already acknowledged this batch. Leave the
                    // spool available for replay from a reopened cursor.
                    return outcome;
                }
                outcome.delivered_through = through;
                backoff = MIN_BACKOFF;
            }
            Err(error) => {
                outcome.failed_attempts += 1;
                outcome.last_error = Some(crate::redaction::clip(&format!("{error:#}"), 300));
                let refusal = error.downcast_ref::<DeliveryRefusal>().copied();
                let class = refusal.map_or(DeliveryClass::Retry, DeliveryRefusal::class);
                match class {
                    // A deterministic refusal stops this run after its report:
                    // the head batch would be refused again, never accepted.
                    DeliveryClass::Blocked => {
                        if let Some(refusal) = refusal {
                            report(&mut diagnostics, spool, ReportState::Blocked, refusal);
                            outcome.blocked = Some(refusal.reason().as_str());
                            break;
                        }
                    }
                    DeliveryClass::Wait => {
                        if let Some(refusal) = refusal
                            && !reported_wait
                        {
                            reported_wait = true;
                            report(&mut diagnostics, spool, ReportState::Waiting, refusal);
                        }
                    }
                    // Report the first temporary or transport refusal once
                    // while the owner can still observe it. A terminal drain
                    // can cancel a forwarder that never recovers.
                    DeliveryClass::Retry => {
                        if let Some(refusal) = refusal
                            && !reported_refusal
                        {
                            reported_refusal = true;
                            report(&mut diagnostics, spool, ReportState::Retained, refusal);
                        }
                    }
                }
                let delay = match class {
                    DeliveryClass::Wait => OPERATOR_RETRY,
                    DeliveryClass::Retry | DeliveryClass::Blocked => backoff,
                };
                if wait_with_drain(
                    tokio::time::sleep(delay),
                    &mut stop,
                    &mut drain_until,
                    drain,
                )
                .await
                .is_none()
                {
                    break;
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
    match spool
        .delivery_cursor()
        .and_then(DeliveryCursor::unconfirmed)
    {
        Ok(count) => outcome.undelivered = Some(count),
        Err(error) => {
            outcome.last_error = Some(crate::redaction::clip(&format!("{error:#}"), 300));
        }
    }
    outcome
}

/// State named by one diagnostic line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportState {
    /// First temporary refusal; `unknown` when the count is unverified.
    Retained,
    /// The control plane waits for its operator.
    Waiting,
    /// A deterministic refusal ended the run.
    Blocked,
}

/// One diagnostic line on the owner's standard error: the state, the closed
/// reason (omitted only for a legacy status-only refusal), the closed execution
/// code when present, the HTTP status when one was received and the verified
/// count of events without a delivery marker (omitted when unverified).
fn report(
    diagnostics: &mut impl io::Write,
    spool: &impl ForwardSpool,
    state: ReportState,
    refusal: DeliveryRefusal,
) {
    let unconfirmed = spool
        .delivery_cursor()
        .and_then(DeliveryCursor::unconfirmed);
    // A verified count, zero included, keeps its state; only an unverified
    // retention is unknown.
    let mut line = format!(
        "provider_activity phase=delivery state={}",
        match (state, &unconfirmed) {
            (ReportState::Retained, Err(_)) => "unknown",
            (ReportState::Retained, Ok(_)) => "retained",
            (ReportState::Waiting, _) => "waiting",
            (ReportState::Blocked, _) => "blocked",
        }
    );
    if state != ReportState::Retained || refusal.reason() != DeliveryReason::GatewayRefused {
        line.push_str(&format!(" reason={}", refusal.reason().as_str()));
    }
    if let Some(code) = refusal.code() {
        line.push_str(&format!(" code={code}"));
    }
    if let Some(status) = refusal.http_status() {
        line.push_str(&format!(" gateway_http={status}"));
    }
    if let Ok(count) = unconfirmed {
        line.push_str(&format!(" unconfirmed_events={count}"));
    }
    let _ = writeln!(diagnostics, "{line}");
}

async fn wait_for_stop(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Start the drain budget while keeping the same request or backoff in flight.
async fn wait_with_drain<T>(
    work: impl Future<Output = T>,
    stop: &mut watch::Receiver<bool>,
    drain_until: &mut Option<Instant>,
    drain: Duration,
) -> Option<T> {
    let mut work = std::pin::pin!(work);
    let until = match *drain_until {
        Some(until) => until,
        None => tokio::select! {
            biased;
            _ = wait_for_stop(stop) => *drain_until.insert(Instant::now() + drain),
            result = &mut work => return Some(result),
        },
    };
    if Instant::now() >= until {
        return None;
    }
    let result = tokio::time::timeout_at(until, &mut work).await.ok()?;
    (Instant::now() < until).then_some(result)
}

#[cfg(test)]
#[path = "forwarder_tests.rs"]
mod tests;
