//! Polling of the two owned inboxes of every owned execution profile
//! (decisions H1/T7 of 29 November 2026). A human STOP becomes the durable
//! cancellation of its job; an open launch becomes its native execution, as
//! the local command would. Each entry is settled, refused (recorded once and
//! not retried) or deferred (kept and retried on a later poll): one entry
//! never holds back the entries behind it. While the service is fenced or
//! stopping, the STOPs are still polled, since cancellation is then the only
//! operation left; launches are not. A recovery-only service reads no
//! presence state and opens no owned channel, so it polls nothing: a human
//! STOP committed at the gateway stays in the StopInbox and is consumed once
//! the broker leaves recovery, and the local emergency STOP covers recovery.
use super::*;

#[path = "owned_conversation_recovery.rs"]
mod conversation_recovery;

/// Pause between two polls of the owned inboxes.
const OWNED_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// Pages read from one inbox in one poll, so one profile never starves another.
const OWNED_POLL_PAGES: usize = 8;
/// Deferred entries kept per inbox of a profile. When it is full, the cursor
/// stays before the entry that could not be kept, a diagnostic names the
/// backlog, and that entry is read again on a later poll: nothing is dropped.
pub(super) const MAX_DEFERRED_ENTRIES: usize = 64;

/// What one inbox entry became in one poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EntryOutcome {
    /// Its durable effect exists, or nothing was due.
    Settled,
    /// A final refusal, recorded once; the entry is not retried in this run.
    Refused(BrokerErrorCodeV1),
    /// A temporary refusal; the entry is retried on a later poll.
    Deferred(BrokerErrorCodeV1),
}

/// The two owned inboxes of an execution profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Inbox {
    Stop,
    Launch,
}

impl Inbox {
    const fn label(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Launch => "launch",
        }
    }
}

/// One entry kept for a later poll.
pub(super) enum Pending {
    Stop(OwnedStopInboxEntryV1),
    Launch(Uuid),
}

/// Poll state of one inbox of one profile, in memory only: a restart rescans
/// both inboxes from the start and every step replays from the journal.
pub(super) struct InboxCursor {
    pub(super) after: Option<i64>,
    pub(super) deferred: BTreeMap<i64, Pending>,
    pub(super) last_failure: Option<BrokerErrorCodeV1>,
    /// Whether the current full deferral list was already reported.
    pub(super) backlog_reported: bool,
    limit: usize,
}

impl Default for InboxCursor {
    fn default() -> Self {
        Self::with_limit(MAX_DEFERRED_ENTRIES)
    }
}

impl InboxCursor {
    /// A cursor keeping at most `limit` deferred entries.
    pub(super) fn with_limit(limit: usize) -> Self {
        Self {
            after: None,
            deferred: BTreeMap::new(),
            last_failure: None,
            backlog_reported: false,
            limit,
        }
    }
}

/// A refusal worth retrying on a later poll for a launch; any other one is
/// final for this run. An interrupted reservation or a job that needs
/// reconciliation has no owned recovery yet, so retrying it cannot succeed.
fn launch_retry(code: BrokerErrorCodeV1) -> bool {
    matches!(
        code,
        BrokerErrorCodeV1::Busy | BrokerErrorCodeV1::Unavailable
    )
}

/// A STOP is never given up while it may still apply: every refusal that
/// could clear is retried; only a refusal of its identity or input is final.
fn stop_retry(code: BrokerErrorCodeV1) -> bool {
    matches!(
        code,
        BrokerErrorCodeV1::Busy
            | BrokerErrorCodeV1::Unavailable
            | BrokerErrorCodeV1::Interrupted
            | BrokerErrorCodeV1::NeedsReconciliation
            | BrokerErrorCodeV1::LimitExceeded
    )
}

impl Service {
    /// Poll the StopInbox and the launch inbox of every owned execution
    /// profile until shutdown.
    pub(in crate::broker::service) async fn owned_poll_loop(
        self: Arc<Self>,
        shutdown: watch::Receiver<bool>,
    ) {
        tokio::join!(
            Arc::clone(&self).poll_owned_inboxes(shutdown.clone()),
            self.conversation_recovery_loop(shutdown),
        );
    }

    async fn poll_owned_inboxes(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let Some(channels) = self.registry.owned_executions.get() else {
            return;
        };
        if channels.is_empty() {
            return;
        }
        let mut cursors: BTreeMap<String, [InboxCursor; 2]> = BTreeMap::new();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(OWNED_POLL_INTERVAL) => {}
            }
            for (profile, owned) in channels {
                let [stops, launches] = cursors.entry(profile.clone()).or_default();
                self.poll_inbox(profile, owned, Inbox::Stop, stops).await;
                if self.polls_launches() {
                    self.poll_inbox(profile, owned, Inbox::Launch, launches)
                        .await;
                }
            }
        }
    }

    /// Launches are polled only by a service that may start them.
    pub(super) fn polls_launches(&self) -> bool {
        !(self.recovery_only()
            || self.fenced.load(Ordering::SeqCst)
            || self.stopping.load(Ordering::SeqCst))
    }

    /// One poll of one inbox: the deferred entries first, each once, then
    /// up to `OWNED_POLL_PAGES` pages after the cursor.
    pub(super) async fn poll_inbox(
        self: &Arc<Self>,
        profile: &str,
        owned: &OwnedProfileExecution,
        inbox: Inbox,
        cursor: &mut InboxCursor,
    ) {
        for (seq, pending) in std::mem::take(&mut cursor.deferred) {
            let outcome = self.settle(profile, &pending).await;
            if self.kept(profile, &pending, outcome).is_some() {
                cursor.deferred.insert(seq, pending);
            }
        }
        // A full list is reported once until room frees up again.
        if cursor.deferred.len() < cursor.limit {
            cursor.backlog_reported = false;
        }
        for _ in 0..OWNED_POLL_PAGES {
            let (entries, next) = match self.read_page(owned, inbox, cursor.after).await {
                Ok(page) => {
                    cursor.last_failure = None;
                    page
                }
                Err(code) => {
                    // Once per change, so a revoked grant is visible without
                    // repeating the same line every poll.
                    if cursor.last_failure != Some(code) {
                        cursor.last_failure = Some(code);
                        self.inbox_diagnostic("owned_inbox_unavailable", profile, inbox, code);
                    }
                    return;
                }
            };
            for (seq, pending) in entries {
                if cursor.deferred.contains_key(&seq) {
                    cursor.after = Some(seq);
                    continue;
                }
                let outcome = self.settle(profile, &pending).await;
                if let Some(code) = self.kept(profile, &pending, outcome) {
                    if cursor.deferred.len() >= cursor.limit {
                        if !cursor.backlog_reported {
                            cursor.backlog_reported = true;
                            self.inbox_diagnostic("owned_inbox_backlog_full", profile, inbox, code);
                        }
                        return;
                    }
                    cursor.deferred.insert(seq, pending);
                }
                cursor.after = Some(seq);
            }
            match next {
                Some(next) => cursor.after = Some(next),
                None => return,
            }
        }
    }

    /// The entries of one page after `after`, with their audit sequences.
    async fn read_page(
        &self,
        owned: &OwnedProfileExecution,
        inbox: Inbox,
        after: Option<i64>,
    ) -> Result<(Vec<(i64, Pending)>, Option<i64>), BrokerErrorCodeV1> {
        let client = owned.client();
        match inbox {
            Inbox::Stop => {
                let request = OwnedStopInboxRequestV1 {
                    version: 1,
                    after_seq: after,
                    limit: MAX_STOP_INBOX_PAGE,
                };
                let page: OwnedStopInboxPageV1 =
                    inbox_exchange(client, Member::StopInbox, &request).await?;
                Ok((
                    page.entries
                        .into_iter()
                        .map(|entry| (entry.stop_audit_seq, Pending::Stop(entry)))
                        .collect(),
                    page.next_after_seq,
                ))
            }
            Inbox::Launch => {
                let request = OwnedLaunchInboxRequestV1 {
                    version: 1,
                    after_seq: after,
                    limit: MAX_LAUNCH_INBOX_PAGE,
                };
                let page: OwnedLaunchInboxPageV1 =
                    inbox_exchange(client, Member::LaunchInbox, &request).await?;
                Ok((
                    page.entries
                        .into_iter()
                        .map(|entry| {
                            (
                                entry.launch_audit_seq,
                                Pending::Launch(entry.launch_operation_id),
                            )
                        })
                        .collect(),
                    page.next_after_seq,
                ))
            }
        }
    }

    /// Records a final refusal once; the code of a deferred entry, which must
    /// be kept for a later poll.
    fn kept(
        &self,
        profile: &str,
        pending: &Pending,
        outcome: EntryOutcome,
    ) -> Option<BrokerErrorCodeV1> {
        match outcome {
            EntryOutcome::Settled => None,
            EntryOutcome::Deferred(code) => Some(code),
            EntryOutcome::Refused(code) => {
                let entry = match pending {
                    Pending::Stop(entry) => json!({
                        "event": "native_stop_refused",
                        "operation_id": native_job_operation(
                            self.registry.data.installation_id,
                            profile,
                            entry.launch_operation_id,
                        ),
                        "stop_operation_id": entry.stop_operation_id,
                    }),
                    Pending::Launch(launch) => json!({
                        "event": "native_launch_refused",
                        "launch_operation_id": launch,
                    }),
                };
                let mut line = json!({
                    "version": 1,
                    "component": "broker",
                    "profile": self.profile_label(profile),
                    "reason_code": code,
                });
                if let (Some(line), Some(entry)) = (line.as_object_mut(), entry.as_object()) {
                    line.extend(entry.clone());
                }
                write_bounded_broker_diagnostic(&line);
                None
            }
        }
    }

    async fn settle(self: &Arc<Self>, profile: &str, pending: &Pending) -> EntryOutcome {
        match pending {
            Pending::Stop(entry) => self.native_stop(profile, entry).await,
            Pending::Launch(launch) => self.native_execute(profile, *launch).await,
        }
    }

    /// One human STOP: the durable cancellation of its job, if the launch was
    /// accepted here. A launch never reserved, rejected or interrupted before
    /// its acceptance needs nothing, since its material is closed; one still
    /// being reserved in this process is retried.
    pub(super) async fn native_stop(
        self: &Arc<Self>,
        profile: &str,
        entry: &OwnedStopInboxEntryV1,
    ) -> EntryOutcome {
        let Ok(profile) = self.registry.profile(profile).cloned() else {
            return EntryOutcome::Refused(BrokerErrorCodeV1::IncompatibleControl);
        };
        let operation = native_job_operation(
            self.registry.data.installation_id,
            &profile.id,
            entry.launch_operation_id,
        );
        let Ok(scope) = crate::broker::service::profile_journal_scope(&self.registry, &profile)
        else {
            return EntryOutcome::Refused(BrokerErrorCodeV1::IncompatibleControl);
        };
        let writer = match self.writer(&profile.id, &scope).await {
            Ok(writer) => writer,
            Err(code) => return EntryOutcome::Deferred(code),
        };
        match writer.status(operation).await {
            Ok(None | Some(JournalStatusV1::Rejected(_) | JournalStatusV1::Interrupted)) => {
                return EntryOutcome::Settled;
            }
            Ok(Some(JournalStatusV1::ReservedInProcess)) => {
                return EntryOutcome::Deferred(BrokerErrorCodeV1::Busy);
            }
            Ok(Some(JournalStatusV1::Accepted(_))) => {}
            Err(error) => return EntryOutcome::Deferred(jobs::journal_error(error)),
        }
        let jobs = match self.profile_jobs(&profile.id) {
            Ok(jobs) => jobs,
            Err(code) => return EntryOutcome::Deferred(code),
        };
        let origin = crate::broker::lifecycle::CancelOriginV1::HumanStop {
            stop_operation_id: entry.stop_operation_id,
        };
        match self
            .cancel_for_profile_from(
                &profile,
                &scope,
                jobs,
                operation,
                native_stop_command(entry.stop_operation_id),
                Some(origin),
            )
            .await
        {
            Ok(response) => {
                if let Some(observation) = response.cancel_observation {
                    observation.start(self);
                }
                if matches!(
                    response.reply,
                    BrokerReplyV1::CancelAcknowledged {
                        delivery_status: CommandDeliveryStatusV1::NeedsReconciliation,
                        ..
                    }
                ) {
                    return EntryOutcome::Deferred(BrokerErrorCodeV1::NeedsReconciliation);
                }
                EntryOutcome::Settled
            }
            Err(code) if stop_retry(code) => EntryOutcome::Deferred(code),
            Err(code) => EntryOutcome::Refused(code),
        }
    }

    /// One open launch of the inbox, executed as the local command would.
    pub(super) async fn native_execute(
        self: &Arc<Self>,
        profile: &str,
        launch: Uuid,
    ) -> EntryOutcome {
        let envelope = EnvelopeV1 {
            version: OWNED_ENVELOPE_VERSION,
            profile_id: profile.to_owned(),
            credential: String::new(),
            request: BrokerCommandV1::ExecuteLaunch {
                launch_operation_id: launch,
            },
        };
        match self.owned_dispatch(envelope).await {
            Ok(response) => {
                if let Some(run) = response.run {
                    let _ = run.start();
                }
                EntryOutcome::Settled
            }
            Err(code) if launch_retry(code) => EntryOutcome::Deferred(code),
            Err(code) => EntryOutcome::Refused(code),
        }
    }

    fn inbox_diagnostic(
        &self,
        event: &'static str,
        profile: &str,
        inbox: Inbox,
        code: BrokerErrorCodeV1,
    ) {
        write_bounded_broker_diagnostic(&json!({
            "version": 1,
            "component": "broker",
            "event": event,
            "profile": self.profile_label(profile),
            "inbox": inbox.label(),
            "reason_code": code,
        }));
    }

    /// The profile identity as diagnostics show it, masked by the broker
    /// dictionary like every other broker line.
    pub(in crate::broker::service) fn profile_label(&self, profile: &str) -> String {
        Redactor::new(self.material.literals.clone()).text(profile)
    }
}

/// One bounded inbox page through the owned channel; a refusal keeps its
/// closed class.
async fn inbox_exchange<T: serde::de::DeserializeOwned>(
    client: &crate::runner::broker::OwnedExecutionClient,
    member: Member,
    request: &impl Serialize,
) -> Result<T, BrokerErrorCodeV1> {
    let target =
        OwnedExecutionTargetV1::broker(member).map_err(|_| BrokerErrorCodeV1::InvalidInput)?;
    let body = serde_json::to_vec(request).map_err(|_| BrokerErrorCodeV1::Unavailable)?;
    client
        .exchange(target, Some(body))
        .await
        .map_err(|error| material_refusal(&error))
}
