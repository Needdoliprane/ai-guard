//! Broker side of the worker hook channel: spool each hook payload, then
//! acknowledge it to the worker helper. A gated hook (PreToolUse,
//! UserPromptSubmit) receives `recorded` only when its complete payload
//! produced at least one durable event of the same hook type.
use super::collector::{ActivityChannel, ActivityCollector, Admission};
use crate::activity_channel::wire::EventV1;
use crate::adapters::RecordDisposition;
use std::time::Duration;

const LOSS_UNAVAILABLE_PACE: Duration = Duration::from_millis(25);

/// One frame received from the worker activity helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookFrame {
    Hook {
        seq: u64,
        event: EventV1,
        payload: String,
        truncated: bool,
    },
    /// Losses the helper counted inside the worker: worker declarations.
    Loss {
        seq: u64,
        count: u64,
        reason: String,
    },
}

#[derive(serde::Deserialize)]
struct HookPayloadKind {
    hook_event_name: EventV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookAck {
    Recorded,
    Refused,
}

/// The transport seam: the runtime exec channel in production, an in-memory
/// transport in tests. `next` returns `None` once the helper stream ended.
pub trait HookTransport: Send {
    fn next(&mut self) -> impl Future<Output = anyhow::Result<Option<HookFrame>>> + Send;
    fn ack(&mut self, seq: u64, ack: HookAck) -> impl Future<Output = anyhow::Result<()>> + Send;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HookPumpOutcome {
    pub hooks: u64,
    pub recorded: u64,
    pub refused: u64,
    /// Gated hooks refused because admission yielded no matching, complete record.
    pub unrecorded_gates: u64,
    pub declared_losses: u64,
    /// The helper skipped or repeated a sequence number: observed loss.
    pub sequence_gaps: u64,
    pub transport_error: bool,
}

async fn record_hook_channel_state(
    collector: &ActivityCollector,
    state_name: &'static str,
    reason: Option<String>,
) {
    let collector_ref = collector.clone();
    let _ = tokio::task::spawn_blocking(move || {
        collector_ref.channel_state(ActivityChannel::Hook, state_name, reason.as_deref())
    })
    .await;
}

/// Pump until the helper stream ends or fails. Helper sequence numbers are
/// worker-declared; a gap or repeat is reported as an observed anomaly.
pub async fn pump_hooks<T: HookTransport>(
    collector: ActivityCollector,
    mut transport: T,
) -> HookPumpOutcome {
    let mut outcome = HookPumpOutcome::default();
    let mut expected = 1_u64;
    record_hook_channel_state(&collector, "attached", None).await;
    loop {
        let frame = match transport.next().await {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) => {
                outcome.transport_error = true;
                break;
            }
        };
        let seq = match &frame {
            HookFrame::Hook { seq, .. } | HookFrame::Loss { seq, .. } => *seq,
        };
        if seq != expected {
            outcome.sequence_gaps += 1;
            record_hook_channel_state(
                &collector,
                "sequence_gap",
                Some(format!("expected {expected}, received {seq}")),
            )
            .await;
        }
        expected = seq.saturating_add(1);
        match frame {
            HookFrame::Hook {
                seq,
                event,
                payload,
                truncated,
            } => {
                outcome.hooks += 1;
                let collector_ref = collector.clone();
                let (admission, recorded) = tokio::task::spawn_blocking(move || {
                    let (admission, disposition) = collector_ref.hook_record(&payload, truncated);
                    let recorded = admission == Admission::Recorded
                        && (!event.is_gate()
                            || (disposition == RecordDisposition::Mapped
                                && !truncated
                                && serde_json::from_str::<HookPayloadKind>(&payload)
                                    .is_ok_and(|kind| kind.hook_event_name == event)));
                    (admission, recorded)
                })
                .await
                .unwrap_or((Admission::Unavailable, false));
                if admission == Admission::Recorded && !recorded {
                    outcome.unrecorded_gates += 1;
                }
                let ack = if recorded {
                    outcome.recorded += 1;
                    HookAck::Recorded
                } else {
                    outcome.refused += 1;
                    HookAck::Refused
                };
                if transport.ack(seq, ack).await.is_err() {
                    outcome.transport_error = true;
                    break;
                }
            }
            HookFrame::Loss { count, reason, .. } => {
                outcome.declared_losses = outcome.declared_losses.saturating_add(count);
                let collector_ref = collector.clone();
                let admission = tokio::task::spawn_blocking(move || {
                    collector_ref.declared_hook_loss(count, &reason)
                })
                .await
                .unwrap_or(Admission::Unavailable);
                if admission == Admission::Unavailable {
                    outcome.refused = outcome.refused.saturating_add(1);
                    tokio::time::sleep(LOSS_UNAVAILABLE_PACE).await;
                }
            }
        }
    }
    record_hook_channel_state(
        &collector,
        if outcome.transport_error {
            "failed"
        } else {
            "closed"
        },
        None,
    )
    .await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control_fs::Directory,
        provider_activity::{
            ActivityClient, ActivityContext, ActivityLimits, ActivitySpool,
            stdout::{pump as pump_stdout, stdout_tap_with_stall},
        },
        redaction::Redactor,
    };
    use std::collections::VecDeque;
    use uuid::Uuid;

    struct VecTransport(VecDeque<HookFrame>);
    impl HookTransport for VecTransport {
        async fn next(&mut self) -> anyhow::Result<Option<HookFrame>> {
            Ok(self.0.pop_front())
        }
        async fn ack(&mut self, _seq: u64, _ack: HookAck) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn test_collector(limits: ActivityLimits) -> (tempfile::TempDir, ActivityCollector) {
        let dir = tempfile::tempdir().unwrap();
        let root =
            Directory::open_or_create(&dir.path().canonicalize().unwrap().join("act")).unwrap();
        let session = Uuid::new_v4();
        let spool = ActivitySpool::create(&root, session).unwrap();
        let collector = ActivityCollector::new(
            spool,
            ActivityContext {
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
            },
            Redactor::new(vec![]),
            limits,
        )
        .unwrap();
        (dir, collector)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loss_and_oversized_storms_respect_backlog_cap_during_outage() {
        let limits = ActivityLimits {
            max_events: 200,
            max_bytes: 1024 * 1024,
            max_backlog_events: 4,
            max_backlog_bytes: 64 * 1024,
        };
        let (_dir, collector) = test_collector(limits);
        // Fill backlog to max_backlog_events (4) so audit_unavailable() is true.
        for index in 0..4 {
            assert_eq!(
                collector.declared_hook_loss(1, &format!("seed-{index}")),
                Admission::Recorded
            );
        }
        assert!(collector.audit_unavailable());
        assert_eq!(collector.pending(100, usize::MAX).len(), 4);

        // Stream 12 non-consecutive HookFrame::Loss frames (seq 2, 4, ..., 24)
        // to exercise BOTH declared_hook_loss AND sequence_gap channel_state
        // outage gating under a single failing-sink backlog saturation.
        let frames: VecDeque<HookFrame> = (1..=12)
            .map(|index| HookFrame::Loss {
                seq: index * 2,
                count: 1,
                reason: "worker_flood".into(),
            })
            .collect();
        let outcome = pump_hooks(collector.clone(), VecTransport(frames)).await;
        assert_eq!(outcome.declared_losses, 12);
        assert_eq!(outcome.sequence_gaps, 12);
        assert_eq!(outcome.refused, 12);
        // Only the two channel lifecycle markers ("attached" + "closed") may
        // have been added; neither Loss nor sequence_gap bypassed max_backlog_events.
        let after_hooks = collector.pending(100, usize::MAX).len();
        assert!(
            after_hooks <= 6,
            "HookFrame::Loss / sequence_gap storm bypassed max_backlog_events: pending={after_hooks}"
        );

        // Now verify stdout Framed::Oversized stalls on Unavailable instead of
        // growing the spool up to max_events during an outage.
        let (_dir2, stdout_collector) = test_collector(limits);
        for index in 0..4 {
            assert_eq!(
                stdout_collector.declared_hook_loss(1, &format!("seed-{index}")),
                Admission::Recorded
            );
        }
        assert!(stdout_collector.audit_unavailable());
        let (tap, receiver) = stdout_tap_with_stall(Duration::from_millis(50));
        let pump_task = tokio::spawn(pump_stdout(stdout_collector.clone(), receiver));
        let huge = vec![b'x'; crate::adapters::MAX_LINE_BYTES + 16];
        for _ in 0..4 {
            tap.send(&huge).await;
            tap.send(b"\n").await;
        }
        drop(tap);
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !stdout_collector.summary().unwrap().stalled
            && tokio::time::Instant::now() < wait_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(stdout_collector.summary().unwrap().stalled);
        // Must stay stalled at backlog cap (+1 single "stalled" marker), never
        // spooling the oversized storm.
        let stalled_pending = stdout_collector.pending(100, usize::MAX).len();
        assert!(
            stalled_pending <= 5,
            "Framed::Oversized bypassed max_backlog_events during outage: pending={stalled_pending}"
        );
        // Drain backlog so the stalled pump recovers and finishes cleanly.
        let last = stdout_collector
            .pending(100, usize::MAX)
            .last()
            .unwrap()
            .seq;
        stdout_collector.mark_delivered(last).unwrap();
        let pump_outcome = tokio::time::timeout(Duration::from_secs(3), pump_task)
            .await
            .unwrap()
            .unwrap();
        assert!(pump_outcome.stalled);
        assert!(pump_outcome.oversized >= 1);
    }
}
