//! Deliver spooled activity to the control plane in bounded, idempotent
//! batches.
//!
//! Delivery never removes spooled events. A batch carries each event with its
//! spool position; because each event id derives from that position, a replay
//! after an interruption returns the stored rows instead of appending
//! duplicates. A temporary refusal is retried with backoff. A deterministic
//! refusal (the batch can never be accepted as it is) stops this run once
//! reported: the spool keeps the batch and its marker, the backlog bound then
//! makes the gated hooks refuse, and the operator recovers from the report.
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

/// Where delivered activity goes: the owned control plane
/// (`owned_sink::OwnedActivitySink`) or the legacy runner batch route. The
/// batch keeps every event's spool position.
pub trait ActivitySink: Send + Sync {
    fn deliver(&self, batch: &[SpooledEvent]) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// What a refusal leaves possible for this batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryClass {
    /// Temporary: retry the same batch after a bounded backoff.
    Retry,
    /// Deterministic: the same batch cannot be accepted; stop and report.
    Blocked,
}

/// A batch the control plane did not acknowledge. The spool keeps it; only
/// the HTTP status (when one was received) and a closed reason are reported,
/// never a remote body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryRefusal {
    status: Option<u16>,
    class: DeliveryClass,
    reason: &'static str,
}
impl DeliveryRefusal {
    /// A temporary refusal carrying the received HTTP status.
    pub fn status(status: u16) -> Self {
        Self::new(Some(status), DeliveryClass::Retry, "gateway_refused")
    }
    /// No answer, a broken or timed-out exchange: the outcome is unknown.
    pub fn unavailable() -> Self {
        Self::new(None, DeliveryClass::Retry, "transport_unavailable")
    }
    /// A deterministic refusal of this batch.
    pub fn blocked(status: Option<u16>, reason: &'static str) -> Self {
        Self::new(status, DeliveryClass::Blocked, reason)
    }
    pub fn new(status: Option<u16>, class: DeliveryClass, reason: &'static str) -> Self {
        Self {
            status,
            class,
            reason,
        }
    }
    pub fn http_status(self) -> Option<u16> {
        self.status
    }
    pub fn class(self) -> DeliveryClass {
        self.class
    }
    pub fn reason(self) -> &'static str {
        self.reason
    }
}
impl fmt::Display for DeliveryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(
                f,
                "provider activity batch refused (HTTP {status}, {})",
                self.reason
            ),
            None => write!(f, "provider activity delivery refused ({})", self.reason),
        }
    }
}
impl std::error::Error for DeliveryRefusal {}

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
                // A deterministic refusal stops this run after its report: the
                // head batch would be refused again, never accepted.
                if let Some(refusal) =
                    refusal.filter(|refusal| refusal.class() == DeliveryClass::Blocked)
                {
                    report(&mut diagnostics, spool, "blocked", refusal);
                    outcome.blocked = Some(refusal.reason());
                    break;
                }
                // Report the first refusal while the owner can still observe it.
                // A terminal drain can cancel a forwarder that never recovers.
                if !reported_refusal
                    && let Some(refusal) = refusal.filter(|refusal| refusal.http_status().is_some())
                {
                    reported_refusal = true;
                    report(&mut diagnostics, spool, "retained", refusal);
                }
                if wait_with_drain(
                    tokio::time::sleep(backoff),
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

/// One diagnostic line on the owner's standard error: the state, the closed
/// reason, the HTTP status when one was received and the verified count of
/// events without a delivery marker (omitted when unverified).
fn report(
    diagnostics: &mut impl io::Write,
    spool: &impl ForwardSpool,
    state: &str,
    refusal: DeliveryRefusal,
) {
    let mut line = String::from("provider_activity phase=delivery state=");
    let unconfirmed = spool
        .delivery_cursor()
        .and_then(DeliveryCursor::unconfirmed);
    match (state, &unconfirmed) {
        ("retained", Ok(count)) if *count == 0 => line.push_str("unknown"),
        ("retained", Err(_)) => line.push_str("unknown"),
        _ => line.push_str(state),
    }
    if state == "blocked" {
        line.push_str(&format!(" reason={}", refusal.reason()));
    }
    if let Some(status) = refusal.http_status() {
        line.push_str(&format!(" gateway_http={status}"));
    }
    if let Ok(count) = unconfirmed
        && count > 0
    {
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
