use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

#[derive(Clone, Copy)]
enum MarkerFault {
    Error,
    NoAdvance,
}

struct FixtureSpool {
    event: Option<SpooledEvent>,
    delivered: AtomicU64,
    marker_fault: Mutex<Option<MarkerFault>>,
    cursor_unavailable: AtomicBool,
}

impl FixtureSpool {
    fn with_event() -> Self {
        Self {
            event: Some(SpooledEvent {
                seq: 1,
                bytes: 128,
                event: Event::new("activity.channel"),
            }),
            delivered: AtomicU64::new(0),
            marker_fault: Mutex::new(None),
            cursor_unavailable: AtomicBool::new(false),
        }
    }
}

impl ForwardSpool for FixtureSpool {
    fn batch(&self) -> Vec<SpooledEvent> {
        self.event
            .iter()
            .filter(|event| event.seq > self.delivered.load(Ordering::SeqCst))
            .cloned()
            .collect()
    }

    fn persist_delivery(&self, through: u64) -> anyhow::Result<()> {
        match self.marker_fault.lock().unwrap().take() {
            Some(MarkerFault::Error) => anyhow::bail!("synthetic delivery marker write failure"),
            Some(MarkerFault::NoAdvance) => Ok(()),
            None => {
                self.delivered.store(through, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    fn delivery_cursor(&self) -> anyhow::Result<DeliveryCursor> {
        anyhow::ensure!(
            !self.cursor_unavailable.load(Ordering::SeqCst),
            "synthetic spool cursor unavailable"
        );
        Ok(DeliveryCursor {
            spooled: u64::from(self.event.is_some()),
            delivered: self.delivered.load(Ordering::SeqCst),
        })
    }
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<String>>);

impl ActivitySink for RecordingSink {
    async fn deliver(&self, batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap()
            .extend(batch.iter().map(|spooled| spooled.event.id.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn marker_fault_does_not_repost_an_acknowledged_batch() {
    for fault in [MarkerFault::Error, MarkerFault::NoAdvance] {
        let spool = FixtureSpool::with_event();
        *spool.marker_fault.lock().unwrap() = Some(fault);
        let sink = RecordingSink::default();
        let (_stop, stopped) = watch::channel(true);

        let result =
            forward_spool(&spool, &sink, stopped, Duration::from_secs(1), io::sink()).await;

        assert_eq!(
            sink.0.lock().unwrap().len(),
            1,
            "a missing marker requires recovery, not an immediate repost"
        );
        assert_eq!(result.delivered_through, 0);
        assert_eq!(result.undelivered, None);
        assert_eq!(result.failed_attempts, 1);
        assert!(result.last_error.is_some());
        assert_eq!(spool.delivery_cursor().unwrap().delivered, 0);

        let (_stop, stopped) = watch::channel(true);
        let replayed =
            forward_spool(&spool, &sink, stopped, Duration::from_secs(1), io::sink()).await;
        assert_eq!(replayed.delivered_through, 1);
        assert_eq!(replayed.undelivered, Some(0));
        let id = &spool.event.as_ref().unwrap().event.id;
        assert_eq!(sink.0.lock().unwrap().as_slice(), [id.clone(), id.clone()]);
    }
}

#[tokio::test]
async fn an_unavailable_cursor_does_not_report_zero_or_advance_the_confirmed_marker() {
    for pending in [false, true] {
        let mut spool = FixtureSpool::with_event();
        if !pending {
            spool.event = None;
        }
        spool.cursor_unavailable.store(true, Ordering::SeqCst);
        let sink = RecordingSink::default();
        let (_stop, stopped) = watch::channel(true);

        let result =
            forward_spool(&spool, &sink, stopped, Duration::from_secs(1), io::sink()).await;

        assert_eq!(sink.0.lock().unwrap().len(), usize::from(pending));
        assert_eq!(result.undelivered, None);
        assert_eq!(result.delivered_through, 0);
        assert!(result.last_error.is_some());
    }
}

struct RefusingSink;

impl ActivitySink for RefusingSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        Err(DeliveryRefusal::status(503).into())
    }
}

#[tokio::test]
async fn gateway_refusal_reports_retained_unconfirmed_events() -> anyhow::Result<()> {
    use crate::{
        control_fs::{Directory, absolute_path},
        provider_activity::{ActivityClient, ActivityContext, ActivityLimits, ActivitySpool},
        redaction::Redactor,
    };
    use std::os::unix::fs::PermissionsExt;

    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = Directory::open_existing(&absolute_path(temporary.path())?)?;
    let session = uuid::Uuid::new_v4();
    let mut spool = ActivitySpool::create(&root, session)?;
    spool.append(vec![Event::new("activity.channel")])?;
    let event_id = spool.events()[0].event.id.clone();
    let context = ActivityContext {
        session,
        session_id: Some(session.to_string()),
        project_id: None,
        sandbox_id: None,
        agent_id: None,
        correlation_id: None,
        trace_id: None,
        worker_id: None,
        attempt_id: None,
        client: ActivityClient::ClaudeCode,
        interactive: false,
        client_version_label: None,
    };
    let collector = ActivityCollector::new(
        spool,
        context,
        Redactor::new(Vec::new()),
        ActivityLimits::default(),
    )?;
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(
        &collector,
        &RefusingSink,
        stopped,
        Duration::from_secs(1),
        &mut diagnostics,
    )
    .await;
    assert_eq!(outcome.undelivered, Some(1));
    assert_eq!(outcome.delivered_through, 0);
    assert_eq!(
        std::str::from_utf8(&diagnostics)?,
        "provider_activity phase=delivery state=retained gateway_http=503 unconfirmed_events=1\n"
    );
    drop(collector);

    let (spool, _) = ActivitySpool::reopen(&root, session)?;
    assert_eq!(spool.delivered_through(), 0);
    assert_eq!(spool.pending(1, usize::MAX)[0].event.id, event_id);
    Ok(())
}

#[tokio::test]
async fn gateway_refusal_leaves_unverified_count_unknown() -> anyhow::Result<()> {
    let spool = FixtureSpool::with_event();
    spool.cursor_unavailable.store(true, Ordering::SeqCst);
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(
        &spool,
        &RefusingSink,
        stopped,
        Duration::from_secs(1),
        &mut diagnostics,
    )
    .await;
    assert_eq!(outcome.undelivered, None);
    assert_eq!(outcome.delivered_through, 0);
    assert_eq!(
        std::str::from_utf8(&diagnostics)?,
        "provider_activity phase=delivery state=unknown gateway_http=503\n"
    );
    Ok(())
}

#[derive(Default)]
struct HeldSink {
    started: tokio::sync::Notify,
    attempts: AtomicU64,
}

impl ActivitySink for HeldSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn stop_bounds_an_in_flight_gateway_await_without_reposting() {
    for drop_owner in [false, true] {
        let spool = FixtureSpool::with_event();
        let sink = HeldSink::default();
        let (stop, stopped) = watch::channel(false);
        let mut forward = std::pin::pin!(forward_spool(
            &spool,
            &sink,
            stopped,
            Duration::from_millis(30),
            io::sink(),
        ));
        tokio::select! {
            _ = sink.started.notified() => {}
            _ = &mut forward => panic!("the gateway await must still be in flight"),
        };
        if drop_owner {
            drop(stop);
        } else {
            stop.send(true).unwrap();
        }

        let result = tokio::time::timeout(Duration::from_secs(1), forward)
            .await
            .unwrap();

        assert_eq!(sink.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(result.undelivered, Some(1));
        assert_eq!(result.delivered_through, 0);
        assert_eq!(spool.batch().len(), 1);
    }
}

#[derive(Default)]
struct BlockingSink {
    attempts: AtomicU64,
}

impl ActivitySink for BlockingSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(DeliveryRefusal::new(Some(403), DeliveryClass::Blocked, DeliveryReason::Stop).into())
    }
}

#[tokio::test]
async fn a_deterministic_refusal_stops_after_one_report_and_keeps_the_batch() {
    let spool = FixtureSpool::with_event();
    let sink = BlockingSink::default();
    // Not stopping: without the blocked state this run would retry until a
    // drain that never comes.
    let (_stop, stopped) = watch::channel(false);
    let mut diagnostics = Vec::new();
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        forward_spool(
            &spool,
            &sink,
            stopped,
            Duration::from_secs(1),
            &mut diagnostics,
        ),
    )
    .await
    .expect("a blocked batch ends the run");
    assert_eq!(sink.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.blocked, Some("stop"));
    assert_eq!(outcome.delivered_through, 0);
    assert_eq!(outcome.undelivered, Some(1));
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=blocked reason=stop gateway_http=403 unconfirmed_events=1\n"
    );
    assert_eq!(spool.batch().len(), 1);
}

#[derive(Default)]
struct WaitingSink {
    attempts: AtomicU64,
}

impl ActivitySink for WaitingSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(DeliveryRefusal::new(
            Some(503),
            DeliveryClass::Wait,
            DeliveryReason::WaitForOperator,
        )
        .into())
    }
}

#[derive(Default)]
struct RetryingSink {
    attempts: AtomicU64,
}

impl ActivitySink for RetryingSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(DeliveryRefusal::new(Some(503), DeliveryClass::Retry, DeliveryReason::Temporary).into())
    }
}

#[tokio::test]
async fn waiting_for_the_operator_is_reported_once_and_never_ends_the_run_early() {
    // The same two-second drain: a temporary refusal is retried with the
    // bounded backoff, a wait for the operator only at the slow cadence.
    let drain = Duration::from_secs(2);
    let retried = RetryingSink::default();
    let (_stop, stopped) = watch::channel(true);
    let contrast = forward_spool(
        &FixtureSpool::with_event(),
        &retried,
        stopped,
        drain,
        &mut Vec::new(),
    )
    .await;
    assert!(contrast.failed_attempts >= 3, "{contrast:?}");

    let spool = FixtureSpool::with_event();
    let sink = WaitingSink::default();
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    // One attempt and one report, then the run waits until its drain ends
    // instead of stopping as blocked.
    let outcome = forward_spool(&spool, &sink, stopped, drain, &mut diagnostics).await;
    assert_eq!(sink.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.failed_attempts, 1);
    assert_eq!(outcome.blocked, None);
    assert_eq!(outcome.undelivered, Some(1));
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=waiting reason=wait_for_operator gateway_http=503 unconfirmed_events=1\n"
    );
    assert_eq!(spool.batch().len(), 1);
}

#[test]
fn a_verified_zero_count_is_reported_and_an_unverified_one_is_omitted() {
    let spool = FixtureSpool::with_event();
    spool.delivered.store(1, Ordering::SeqCst);
    let refusal = DeliveryRefusal::new(Some(403), DeliveryClass::Blocked, DeliveryReason::Stop);
    let mut diagnostics = Vec::new();
    report(&mut diagnostics, &spool, ReportState::Blocked, refusal);
    report(
        &mut diagnostics,
        &spool,
        ReportState::Retained,
        DeliveryRefusal::status(503),
    );
    spool.cursor_unavailable.store(true, Ordering::SeqCst);
    report(
        &mut diagnostics,
        &spool,
        ReportState::Retained,
        DeliveryRefusal::status(503),
    );
    report(
        &mut diagnostics,
        &spool,
        ReportState::Waiting,
        DeliveryRefusal::unavailable(),
    );
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=blocked reason=stop gateway_http=403 unconfirmed_events=0\n\
         provider_activity phase=delivery state=retained gateway_http=503 unconfirmed_events=0\n\
         provider_activity phase=delivery state=unknown gateway_http=503\n\
         provider_activity phase=delivery state=waiting reason=transport_unavailable\n"
    );
}

struct RepeatingRefusalSink {
    refusal: DeliveryRefusal,
    attempts: AtomicU64,
}

impl RepeatingRefusalSink {
    fn new(refusal: DeliveryRefusal) -> Self {
        Self {
            refusal,
            attempts: AtomicU64::new(0),
        }
    }
}

impl ActivitySink for RepeatingRefusalSink {
    async fn deliver(&self, _batch: &[SpooledEvent]) -> anyhow::Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(self.refusal.into())
    }
}

#[tokio::test]
async fn transport_unavailable_reports_retained_once_across_retries() {
    let drain = Duration::from_secs(2);
    let spool = FixtureSpool::with_event();
    let sink = RepeatingRefusalSink::new(DeliveryRefusal::unavailable());
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(&spool, &sink, stopped, drain, &mut diagnostics).await;
    assert!(sink.attempts.load(Ordering::SeqCst) >= 3, "{outcome:?}");
    assert_eq!(
        outcome.failed_attempts,
        sink.attempts.load(Ordering::SeqCst)
    );
    assert_eq!(outcome.blocked, None);
    assert_eq!(outcome.undelivered, Some(1));
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=retained reason=transport_unavailable unconfirmed_events=1\n"
    );

    let spool = FixtureSpool::with_event();
    spool.cursor_unavailable.store(true, Ordering::SeqCst);
    let sink = RepeatingRefusalSink::new(DeliveryRefusal::unavailable());
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(&spool, &sink, stopped, drain, &mut diagnostics).await;
    assert!(sink.attempts.load(Ordering::SeqCst) >= 3, "{outcome:?}");
    assert_eq!(outcome.blocked, None);
    assert_eq!(outcome.undelivered, None);
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=unknown reason=transport_unavailable\n"
    );
}

#[tokio::test]
async fn execution_code_is_reported_only_when_present_across_delivery_states() {
    // Retained temporary execution refusal: reported once with its closed code.
    let drain = Duration::from_secs(2);
    let spool = FixtureSpool::with_event();
    let sink = RepeatingRefusalSink::new(
        DeliveryRefusal::new(Some(503), DeliveryClass::Retry, DeliveryReason::Temporary)
            .with_code("owned_execution_unavailable"),
    );
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(&spool, &sink, stopped, drain, &mut diagnostics).await;
    assert!(sink.attempts.load(Ordering::SeqCst) >= 3, "{outcome:?}");
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=retained reason=temporary code=owned_execution_unavailable gateway_http=503 unconfirmed_events=1\n"
    );

    // Waiting execution refusal: reported once with its closed code.
    let spool = FixtureSpool::with_event();
    let sink = RepeatingRefusalSink::new(
        DeliveryRefusal::new(
            Some(503),
            DeliveryClass::Wait,
            DeliveryReason::WaitForOperator,
        )
        .with_code("owned_execution_audit_unavailable"),
    );
    let (_stop, stopped) = watch::channel(true);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(
        &spool,
        &sink,
        stopped,
        Duration::from_millis(50),
        &mut diagnostics,
    )
    .await;
    assert_eq!(outcome.blocked, None);
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=waiting reason=wait_for_operator code=owned_execution_audit_unavailable gateway_http=503 unconfirmed_events=1\n"
    );

    // Blocked execution refusal carries its closed code; broker-side blocks do not.
    let spool = FixtureSpool::with_event();
    let sink = RepeatingRefusalSink::new(
        DeliveryRefusal::new(Some(403), DeliveryClass::Blocked, DeliveryReason::Stop)
            .with_code("owned_execution_forbidden"),
    );
    let (_stop, stopped) = watch::channel(false);
    let mut diagnostics = Vec::new();
    let outcome = forward_spool(&spool, &sink, stopped, drain, &mut diagnostics).await;
    assert_eq!(outcome.blocked, Some("stop"));
    assert_eq!(
        std::str::from_utf8(&diagnostics).unwrap(),
        "provider_activity phase=delivery state=blocked reason=stop code=owned_execution_forbidden gateway_http=403 unconfirmed_events=1\n"
    );

    let mut local_diagnostics = Vec::new();
    for refusal in [
        DeliveryRefusal::new(None, DeliveryClass::Blocked, DeliveryReason::LocalContract),
        DeliveryRefusal::new(
            Some(200),
            DeliveryClass::Blocked,
            DeliveryReason::Unacknowledged,
        ),
        DeliveryRefusal::new(
            Some(500),
            DeliveryClass::Blocked,
            DeliveryReason::Unrecognized,
        ),
    ] {
        report(
            &mut local_diagnostics,
            &spool,
            ReportState::Blocked,
            refusal,
        );
    }
    assert_eq!(
        std::str::from_utf8(&local_diagnostics).unwrap(),
        "provider_activity phase=delivery state=blocked reason=local_contract unconfirmed_events=1\n\
         provider_activity phase=delivery state=blocked reason=unacknowledged gateway_http=200 unconfirmed_events=1\n\
         provider_activity phase=delivery state=blocked reason=unrecognized gateway_http=500 unconfirmed_events=1\n"
    );
}
