//! Live provider activity for one supervised batch execution: the trusted
//! context of the plan, opened before the start control is emitted.
use super::{Execution, diagnostics::BrokerStep};
use crate::{
    control_fs::Directory,
    provider_activity::{
        ActivityClient, ActivityContext, ActivityLimits, ActivitySink, SpooledEvent,
        owned_sink::OwnedActivitySink, session::LiveSession,
    },
    runner::{AuditClient, broker::ExecutionControlV1},
};
use anyhow::{Context, Result};

const ACTIVITY_DIRECTORY: &str = "provider-activity";

/// Map the plan's provider option; other providers have no live channel.
pub(super) fn client(provider: &str) -> Option<ActivityClient> {
    match provider {
        "codex" => Some(ActivityClient::Codex),
        "claude" | "claude-code" => Some(ActivityClient::ClaudeCode),
        _ => None,
    }
}

fn activity_context(draft: &super::Draft) -> Option<ActivityContext> {
    let options = draft.run.options();
    let client = client(&options.provider)?;
    let request = &draft.run.plan.request;
    let worker = draft.worker().ok();
    Some(ActivityContext {
        session: draft.run.session(),
        session_id: request.session_id.clone(),
        project_id: request.project_id.clone(),
        sandbox_id: request.sandbox_id.clone(),
        agent_id: request.agent_id.clone(),
        correlation_id: request.correlation_id.clone(),
        trace_id: request.trace_id.clone(),
        worker_id: worker.map(|w| w.worker_id.clone()),
        attempt_id: worker.map(|w| w.attempt.attempt_id.clone()),
        client,
        interactive: options.interactive,
        client_version_label: None,
    })
}

enum ActivityChannelSink {
    Owned(OwnedActivitySink),
    Runner(AuditClient),
}

impl ActivitySink for ActivityChannelSink {
    async fn deliver(&self, batch: &[SpooledEvent]) -> Result<()> {
        match self {
            Self::Owned(sink) => sink.deliver(batch).await,
            Self::Runner(client) => client.deliver(batch).await,
        }
    }
}

/// Bind provider-activity delivery to the execution's control channel. An
/// owned execution requires its canonical admitted worker and attempt and
/// never falls back to the historical runner transport.
fn activity_sink(
    control: &ExecutionControlV1,
    context: &ActivityContext,
) -> Result<ActivityChannelSink> {
    if let Some(owned) = control.owned_client() {
        let worker_id = context
            .worker_id
            .as_deref()
            .context("owned provider activity requires a worker identity")?;
        let attempt_id = context
            .attempt_id
            .as_deref()
            .context("owned provider activity requires an attempt identity")?;
        return Ok(ActivityChannelSink::Owned(OwnedActivitySink::new(
            owned, worker_id, attempt_id,
        )?));
    }
    let runner = control
        .runner()
        .context("provider activity control channel is unavailable")?
        .clone();
    Ok(ActivityChannelSink::Runner(runner))
}

#[cfg(test)]
fn open_session(
    root: &Directory,
    context: ActivityContext,
    control: &ExecutionControlV1,
    limits: ActivityLimits,
) -> Result<LiveSession> {
    let sink = activity_sink(control, &context)?;
    LiveSession::open(
        root,
        context,
        control.redactor().clone(),
        sink,
        limits,
        true,
    )
}

async fn replay_session(
    directory: &Directory,
    context: ActivityContext,
    control: &ExecutionControlV1,
    limits: ActivityLimits,
) -> Result<()> {
    let sink = activity_sink(control, &context)?;
    LiveSession::replay_retained(
        directory,
        context,
        control.redactor().clone(),
        &sink,
        limits,
    )
    .await
}

impl Execution<'_> {
    /// Retain the exact private directory across fresh preparation and start.
    pub(super) async fn prepare_activity_directory(&self) -> Result<&Directory> {
        self.activity_directory
            .get_or_try_init(|| async {
                self.executor
                    .activity_root
                    .as_ref()
                    .context(BrokerStep::ActivitySpool)?
                    .child(ACTIVITY_DIRECTORY)
                    .context(BrokerStep::ActivitySpool)
            })
            .await
    }

    /// Open live activity before starting a supported provider client.
    /// Delivery is gated until durable `StartClaim` commits so owned activity
    /// never races `Preparing`/`Created` with `409 owned_execution_state_conflict`.
    pub(super) async fn open_activity(
        &self,
        draft: &super::Draft,
    ) -> Result<Option<(LiveSession, ActivityClient)>> {
        let Some(context) = activity_context(draft) else {
            return Ok(None);
        };
        let already_started = draft.worker().ok().is_some_and(|worker| {
            worker.attempt.start_operation_id.is_some()
                && !matches!(
                    worker.state,
                    crate::control::WorkerStateV1::Reserved
                        | crate::control::WorkerStateV1::Preparing
                        | crate::control::WorkerStateV1::Created
                        | crate::control::WorkerStateV1::Cancelled
                )
        });
        let client = context.client;
        let sink = activity_sink(&self.control, &context)?;
        let root = self.prepare_activity_directory().await?;
        let session = LiveSession::open_with_delivery_gate(
            root,
            context,
            self.control.redactor().clone(),
            sink,
            self.executor.activity_limits,
            true,
            already_started,
        )
        .context(BrokerStep::ActivitySpool)?;
        Ok(Some((session, client)))
    }

    /// Replay retained activity after the terminal result and scan.
    pub(super) async fn replay_terminal_activity(&self, draft: &super::Draft) -> Result<()> {
        if let (Some(root), Some(context)) = (&self.executor.activity_root, activity_context(draft))
        {
            let directory = root.open_existing_child(ACTIVITY_DIRECTORY)?;
            replay_session(
                &directory,
                context,
                &self.control,
                self.executor.activity_limits,
            )
            .await?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        control_fs::absolute_path,
        provider_activity::{
            ActivityChannel, ActivityCollector, ActivitySpool,
            wire::{
                OWNED_PROVIDER_ACTIVITY_VERSION_V1, OwnedProviderActivityRequestV1,
                OwnedProviderActivityResultV1, OwnedProviderActivityStoredV1,
            },
        },
        redaction::Redactor,
        runner::broker::{OwnedExecutionClient, OwnedExecutionTransport},
    };
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{Arc, Mutex},
    };
    use uuid::Uuid;

    const WORKER: &str = "5f607182-93a4-4b5c-8d6e-7f8091a2b3c4";
    const ATTEMPT: &str = "6071829a-a4b5-4c6d-8e7f-8091a2b3c4d5";
    const SESSION: &str = "718293a4-b5c6-4d7e-8f90-a1b2c3d4e5f6";
    const BROKER: &str = "8293a4b5-c6d7-4e8f-90a1-b2c3d4e5f607";
    const BEARER: &str = "aigw1_fixture-executor-activity-bearer-0123456789abcdef";
    const JOB_SECRET: &str = "fixture-executor-activity-secret-9876543210";

    struct AckTransport {
        calls: Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl OwnedExecutionTransport for AckTransport {
        fn send<'a>(
            &'a self,
            _method: reqwest::Method,
            path: &'a str,
            body: Option<Vec<u8>>,
            _limits: (u64, u64, u64),
        ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
            Box::pin(async move {
                let bytes = body.expect("provider activity POST body");
                let request: OwnedProviderActivityRequestV1 = serde_json::from_slice(&bytes)?;
                self.calls.lock().unwrap().push((path.to_owned(), bytes));
                let result = OwnedProviderActivityResultV1 {
                    version: OWNED_PROVIDER_ACTIVITY_VERSION_V1,
                    worker_id: WORKER.into(),
                    attempt_id: request.attempt_id,
                    session_id: SESSION.into(),
                    broker_id: BROKER.into(),
                    stored: request
                        .events
                        .iter()
                        .enumerate()
                        .map(|(index, entry)| OwnedProviderActivityStoredV1 {
                            seq: entry.seq,
                            id: entry.event.id.clone(),
                            audit_seq: index as i64 + 1,
                        })
                        .collect(),
                };
                Ok((200, serde_json::to_vec(&result)?))
            })
        }
    }

    fn owned_control() -> (Arc<AckTransport>, ExecutionControlV1) {
        let transport = Arc::new(AckTransport {
            calls: Mutex::new(Vec::new()),
        });
        let client = OwnedExecutionClient::new(
            Arc::clone(&transport) as Arc<dyn OwnedExecutionTransport>,
            Redactor::new(vec![BEARER.into()]),
            Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_0008),
        );
        let control =
            ExecutionControlV1::Owned(Arc::new(client)).with_secrets(vec![JOB_SECRET.into()]);
        (transport, control)
    }

    fn context(worker_id: Option<&str>, attempt_id: Option<&str>) -> ActivityContext {
        ActivityContext {
            session: Uuid::parse_str(SESSION).unwrap(),
            session_id: Some(SESSION.into()),
            project_id: None,
            sandbox_id: None,
            agent_id: None,
            correlation_id: None,
            trace_id: None,
            worker_id: worker_id.map(str::to_owned),
            attempt_id: attempt_id.map(str::to_owned),
            client: ActivityClient::ClaudeCode,
            interactive: false,
            client_version_label: None,
        }
    }

    #[tokio::test]
    async fn owned_execution_activity_opens_and_replays_through_post_worker() -> Result<()> {
        let base = std::fs::canonicalize(std::env::temp_dir())?;
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&base)?;
        let root = Directory::open_existing(&absolute_path(temporary.path())?)?;
        let (transport, control) = owned_control();
        let ctx = context(Some(WORKER), Some(ATTEMPT));

        // Live session opened on the owned channel delivers masked activity
        // to the exact worker ProviderActivity route.
        let mut live = open_session(&root, ctx.clone(), &control, ActivityLimits::default())?;
        let tap = live.take_tap().expect("batch session stdout tap");
        let line = format!(
            "{{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"carrying {BEARER} and {JOB_SECRET}\"}}]}}}}\n"
        );
        tap.send(line.as_bytes()).await;
        drop(tap);
        live.finish_terminal(true).await;

        let expected_path = format!("/api/v1/owned/brokers/workers/{WORKER}/provider-activity");
        {
            let calls = transport.calls.lock().unwrap();
            assert!(
                !calls.is_empty(),
                "live session forwarded through owned sink"
            );
            for (path, body) in calls.iter() {
                assert_eq!(path, &expected_path);
                let text = std::str::from_utf8(body)?;
                assert!(!text.contains(BEARER));
                assert!(!text.contains(JOB_SECRET));
            }
        }
        let (spool, _) = ActivitySpool::reopen(&root, ctx.session)?;
        assert_eq!(spool.delivered_through(), spool.len());
        drop(spool);

        // Terminal replay over a separate spool with an undelivered record
        // also posts through the owned execution channel.
        let replay_dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&base)?;
        let replay_root = Directory::open_existing(&absolute_path(replay_dir.path())?)?;
        let spool = ActivitySpool::create(&replay_root, ctx.session)?;
        let collector = ActivityCollector::new(
            spool,
            ctx.clone(),
            control.redactor().clone(),
            ActivityLimits::default(),
        )?;
        collector.channel_state(ActivityChannel::Stdout, "opened", None);
        drop(collector);
        let before_calls = transport.calls.lock().unwrap().len();
        replay_session(
            &replay_root,
            ctx.clone(),
            &control,
            ActivityLimits::default(),
        )
        .await?;
        let after_calls = transport.calls.lock().unwrap().len();
        assert!(after_calls > before_calls);
        let (spool, _) = ActivitySpool::reopen(&replay_root, ctx.session)?;
        assert_eq!(spool.delivered_through(), spool.len());
        Ok(())
    }

    #[test]
    fn owned_execution_activity_fails_closed_without_a_canonical_worker_attempt() -> Result<()> {
        let base = std::fs::canonicalize(std::env::temp_dir())?;
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&base)?;
        let root = Directory::open_existing(&absolute_path(temporary.path())?)?;
        let (transport, control) = owned_control();
        for bad in [
            context(None, Some(ATTEMPT)),
            context(Some(WORKER), None),
            context(Some(&WORKER.to_uppercase()), Some(ATTEMPT)),
            context(Some(WORKER), Some("not-a-uuid")),
        ] {
            assert!(open_session(&root, bad, &control, ActivityLimits::default()).is_err());
        }
        assert!(transport.calls.lock().unwrap().is_empty());
        assert!(
            std::fs::read_dir(temporary.path())?.next().is_none(),
            "refused opening creates no spool file"
        );
        Ok(())
    }
}
