//! A bounded typed queue around the existing journal. Only the dedicated OS
//! thread performs journal work; a caller timeout never cancels queued work.
#[path = "writer_retirement.rs"]
mod retirement;
pub(crate) use retirement::{
    AuthorizedRetirement, BeginUnusedRetirement, FinalRetirementRecovery, PendingUnusedRetirement,
    RetirementContinuation, RetirementFailure,
};

use super::{
    checkpoint::{BrokerCheckpointV2, SupervisionCheckpointV1},
    journal::{
        AcceptedJobV1, CancelStopProjectionV1, CheckpointReceiptV1, ControlSecrets, FsExclusions,
        Journal, JournalError, JournalLimitsV1, JournalPageV1, JournalResult, JournalScopeV1,
        JournalStatusV1, RejectionCodeV1, RejectionPhaseV1, RejectionReceiptV1, ReservationMode,
        ReservationTicket, ReserveResult, RevisionRefV1, StopJobSnapshotV1, StopJournal,
        egress_release_fence::{EgressReleaseFenceIssuer, EgressReleaseHeadPermit},
        recovery::{
            StopRecoveryReaderV1, StopRecoveryReportV1,
            inventory::StopInventoryPageV1,
            legacy_worker_terminal::{
                ConfirmedLegacyWorkerTerminalObservationV1, LegacyWorkerTerminalEvidenceV1,
                LegacyWorkerTerminalRecoveryStateV1, ReservedLegacyWorkerTerminalObservationV1,
                RetainedLegacyWorkerTerminalObservationV1,
            },
        },
    },
    lifecycle::{BrokerCheckpointV3, LocalCommandReceiptV1, LocalCommandRequestV1, LocalCommandV1},
    outbox::{BrokerCheckpointV4, OutboxEventV1, OutboxReceiptV1},
};
#[cfg(test)]
use crate::control::egress_decision::EgressChannelOpeningReceiptV1;
use crate::{
    control::{MutationResultV1, WorkerMutationV1},
    control_fs::Directory,
    model::Event,
    runner::{broker::PreparedSubmission, egress_release::EgressReleaseIntentV1},
};
use std::{
    collections::HashSet,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};
#[cfg(test)]
use std::{sync::OnceLock, time::Instant};
use tokio::sync::oneshot;
use uuid::Uuid;

mod cold_audit;
mod legacy_named_admission;
#[allow(
    unused_imports,
    reason = "the named runtime caller consumes the one-shot Create authorization separately"
)]
pub(crate) use legacy_named_admission::AuthorizedLegacyNamedImportCreate;
#[allow(
    unused_imports,
    reason = "the verification Arm caller is composed separately"
)]
pub(in crate::broker) use legacy_named_admission::{
    LegacyNamedImportVerificationArmWrite, RecordedLegacyNamedImportVerificationArm,
};
#[allow(
    unused_imports,
    reason = "the named Presence caller is composed separately"
)]
pub(in crate::broker) use legacy_named_admission::{
    NamedImportArmWriteFailure, RecordedLegacyNamedImportArm,
    RecordedLegacyNamedImportVerificationPlan,
};
mod queue;
mod retirement_owners;
mod status_cache;
pub(crate) use status_cache::LastConfirmedHeads;
#[cfg(test)]
#[path = "writer/stops_handoff_test.rs"]
mod stops_handoff_test;
#[cfg(test)]
pub(in crate::broker) use stops_handoff_test::StopsHandoffForTest;

use cold_audit::ColdAuditCompletion;
pub(in crate::broker) use cold_audit::{ColdAuditWriterClient, ReservedColdAudit};

#[cfg(all(test, unix))]
#[path = "writer/cold_audit_tests.rs"]
mod cold_audit_tests;

type Reply<T> = oneshot::Sender<JournalResult<T>>;

/// Preserve where the call failed before mapping to the legacy journal error.
#[derive(Clone, Copy, Debug)]
pub(crate) enum WriterCallFailure {
    QueueFull,
    ReplyTimeout,
    Unavailable,
    Actor(JournalError),
}

impl WriterCallFailure {
    pub(crate) fn journal_error(self) -> JournalError {
        match self {
            Self::QueueFull => JournalError::Busy,
            Self::ReplyTimeout | Self::Unavailable => JournalError::Io,
            Self::Actor(error) => error,
        }
    }
}

impl fmt::Display for WriterCallFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::QueueFull => "writer command queue is full",
            Self::ReplyTimeout => "writer response deadline elapsed",
            Self::Unavailable => "writer call is unavailable",
            Self::Actor(_) => "writer returned a journal error",
        })
    }
}

enum WriterDispatchFailure {
    NotQueued(WriterCallFailure),
    Queued(WriterCallFailure),
}

impl WriterDispatchFailure {
    fn cause(self) -> WriterCallFailure {
        match self {
            Self::NotQueued(cause) | Self::Queued(cause) => cause,
        }
    }
}

pub(in crate::broker) enum LifecycleWriteFailure {
    BeforePublication(JournalError),
    PublicationUnconfirmed(JournalError),
}

impl LifecycleWriteFailure {
    fn from_dispatch(cause: WriterDispatchFailure, attempted: &AtomicBool) -> Self {
        match cause {
            WriterDispatchFailure::NotQueued(cause) => {
                Self::BeforePublication(cause.journal_error())
            }
            WriterDispatchFailure::Queued(WriterCallFailure::Actor(error))
                if !attempted.load(Ordering::Acquire) =>
            {
                Self::BeforePublication(error)
            }
            // A queued command with a missing reply can still publish later.
            WriterDispatchFailure::Queued(cause) => {
                Self::PublicationUnconfirmed(cause.journal_error())
            }
        }
    }

    fn journal_error(self) -> JournalError {
        match self {
            Self::BeforePublication(error) | Self::PublicationUnconfirmed(error) => error,
        }
    }
}

/// Owned by the queued scan, so a caller timeout cannot admit another scan.
struct InventoryPermit(Arc<AtomicBool>);
impl InventoryPermit {
    fn acquire(pending: &Arc<AtomicBool>) -> JournalResult<Self> {
        pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| JournalError::Busy)?;
        Ok(Self(Arc::clone(pending)))
    }
}
impl Drop for InventoryPermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub struct AcceptInput {
    ticket: ReservationTicket,
    prepared: Box<PreparedSubmission>,
}
impl AcceptInput {
    pub fn into_parts(self) -> (ReservationTicket, PreparedSubmission) {
        (self.ticket, *self.prepared)
    }
}
pub struct RejectInput {
    ticket: ReservationTicket,
    phase: RejectionPhaseV1,
    code: RejectionCodeV1,
}
impl RejectInput {
    pub fn into_parts(self) -> (ReservationTicket, RejectionPhaseV1, RejectionCodeV1) {
        (self.ticket, self.phase, self.code)
    }
}
/// A cancellation identity is data, never a business or start capability.
pub struct CancelInputV1 {
    operation_id: Uuid,
    command_id: Uuid,
    origin: Option<crate::broker::lifecycle::CancelOriginV1>,
}
impl CancelInputV1 {
    pub fn new(operation_id: Uuid, command_id: Uuid) -> JournalResult<Self> {
        if operation_id.is_nil() || command_id.is_nil() {
            return Err(JournalError::InvalidInput);
        }
        Ok(Self {
            operation_id,
            command_id,
            origin: None,
        })
    }
    /// The origin the recording path establishes; a replay must repeat it.
    pub fn with_origin(mut self, origin: crate::broker::lifecycle::CancelOriginV1) -> Self {
        self.origin = Some(origin);
        self
    }
    pub fn operation_id(&self) -> Uuid {
        self.operation_id
    }
    pub fn command_id(&self) -> Uuid {
        self.command_id
    }
}
/// Ownership is returned only when the completion never entered the queue.
/// An unknown outcome may already have committed and cannot return its input.
pub enum CompletionFailure<T> {
    NotQueued { error: JournalError, input: T },
    Unknown { error: JournalError },
}
impl<T> CompletionFailure<T> {
    pub fn error(&self) -> JournalError {
        match self {
            Self::NotQueued { error, .. } | Self::Unknown { error } => *error,
        }
    }
    pub fn into_input(self) -> Option<T> {
        match self {
            Self::NotQueued { input, .. } => Some(input),
            Self::Unknown { .. } => None,
        }
    }
}
impl<T> fmt::Debug for CompletionFailure<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotQueued { .. } => "CompletionFailure::NotQueued(<private>)",
            Self::Unknown { .. } => "CompletionFailure::Unknown(<private>)",
        })
    }
}
impl<T> fmt::Display for CompletionFailure<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotQueued { .. } => "journal completion was not queued",
            Self::Unknown { .. } => "journal completion outcome is unknown",
        })
    }
}
impl<T> std::error::Error for CompletionFailure<T> {}
macro_rules! opaque_input {
    ($kind:ty) => {
        impl fmt::Debug for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($kind), "(<private>)"))
            }
        }
    };
}
opaque_input!(AcceptInput);
opaque_input!(RejectInput);
opaque_input!(CancelInputV1);

// Bounded by-value writer command; keep value semantics across the queue.
#[allow(clippy::large_enum_variant)]
enum Command {
    CompleteColdAudit {
        input: ColdAuditCompletion,
        reply: Reply<super::journal::recovery::cold_audit::completion::ConfirmedColdAudit>,
    },
    PrepareColdAudit {
        operation_id: Uuid,
        reply: Reply<super::journal::recovery::cold_audit::PreparedColdAudit>,
    },
    RecoverColdAudit {
        operation_id: Uuid,
        reply: Reply<Option<super::journal::recovery::cold_audit::completion::ConfirmedColdAudit>>,
    },
    #[cfg(test)]
    TestPause {
        release: mpsc::Receiver<()>,
        active: Arc<std::sync::atomic::AtomicBool>,
        reply: Reply<()>,
    },
    #[cfg(test)]
    TestAdvanceReplyBarrier {
        barrier: ArmedAdvanceReplyBarrier,
        reply: Reply<()>,
    },
    PendingRetirementEvents {
        operation_id: Uuid,
        reply: Reply<Vec<OutboxEventV1>>,
    },
    AcknowledgeRetirementEvents {
        operation_id: Uuid,
        acknowledgements: Vec<(Uuid, String, i64)>,
        reply: Reply<Vec<OutboxReceiptV1>>,
    },
    BeginUnusedRetirement {
        owner: Arc<retirement_owners::Owner<BeginUnusedRetirement, PendingUnusedRetirement>>,
        reply: Reply<()>,
    },
    BeginObservedTerminal {
        operation_id: Uuid,
        witness: Box<super::enforcer::retirement::ObservedTerminalWitness>,
        intention_id: Uuid,
        final_id: Uuid,
        reply: Reply<(super::retirement_checkpoint::PendingRetirementV1, Event)>,
    },
    AuthorizeUnusedRetirement {
        owner: Arc<retirement_owners::Owner<PendingUnusedRetirement, AuthorizedRetirement>>,
        reply: Reply<()>,
    },
    AuthorizePendingObservedTerminal {
        operation_id: Uuid,
        witness: Box<super::enforcer::retirement::ObservedTerminalWitness>,
        reply: Reply<AuthorizedRetirement>,
    },
    BindFull3 {
        operation_id: Uuid,
        expected: RevisionRefV1,
        binding: Box<super::retirement_checkpoint::Full3RegistrationBindingV1>,
        reply: Reply<CheckpointReceiptV1>,
    },
    FinalizeRetirement {
        owner: Arc<
            retirement_owners::Owner<
                super::enforcer::retirement::VerifiedRetirementReceipt,
                CheckpointReceiptV1,
            >,
        >,
        reply: Reply<()>,
    },
    Reserve {
        operation_id: Uuid,
        submit: Vec<u8>,
        mode: ReservationMode,
        reply: Reply<ReserveResult>,
    },
    Reject {
        input: RejectInput,
        reply: Reply<RejectionReceiptV1>,
    },
    AcceptPrepared {
        input: AcceptInput,
        reply: Reply<AcceptedJobV1>,
    },
    Load {
        operation_id: Uuid,
        reply: Reply<Option<AcceptedJobV1>>,
    },
    FenceEgressReleaseHead {
        operation_id: Uuid,
        expected: RevisionRefV1,
        intent: Box<EgressReleaseIntentV1>,
        reply: Reply<EgressReleaseHeadPermit>,
    },
    Status {
        operation_id: Uuid,
        reply: Reply<Option<JournalStatusV1>>,
    },
    ReadResult {
        operation_id: Uuid,
        reply: Reply<Option<JournalStatusV1>>,
    },
    List {
        after: Option<Uuid>,
        limit: u32,
        reply: Reply<JournalPageV1>,
    },
    AdvanceLifecycle {
        operation_id: Uuid,
        expected: RevisionRefV1,
        next: Box<BrokerCheckpointV3>,
        publication_attempted: Option<Arc<AtomicBool>>,
        reply: Reply<CheckpointReceiptV1>,
    },
    AppendLocal {
        operation_id: Uuid,
        command_id: Uuid,
        request: Box<LocalCommandRequestV1>,
        reply: Reply<LocalCommandReceiptV1>,
    },
    CancelStopProjection {
        operation_id: Uuid,
        command_id: Uuid,
        reply: Reply<Option<CancelStopProjectionV1>>,
    },
    LegacyWorkerTerminalEvidence {
        operation_id: Uuid,
        command_id: Uuid,
        reply: Reply<LegacyWorkerTerminalEvidenceV1>,
    },
    LegacyWorkerTerminalObservation {
        operation_id: Uuid,
        reply: Reply<Option<RetainedLegacyWorkerTerminalObservationV1>>,
    },
    ReadConfirmedLegacyWorkerTerminalObservation {
        operation_id: Uuid,
        expected: Box<(JournalScopeV1, RevisionRefV1)>,
        reply: Reply<Option<ConfirmedLegacyWorkerTerminalObservationV1>>,
    },
    ReadLegacyWorkerTerminalRecoveryState {
        operation_id: Uuid,
        expected: Box<(JournalScopeV1, RevisionRefV1)>,
        reply: Reply<LegacyWorkerTerminalRecoveryStateV1>,
    },
    ReserveLegacyWorkerTerminalObservation {
        input: Box<(LegacyWorkerTerminalEvidenceV1, WorkerMutationV1)>,
        publication_attempted: Arc<AtomicBool>,
        reply: Reply<ReservedLegacyWorkerTerminalObservationV1>,
    },
    ConfirmLegacyWorkerTerminalObservation {
        input: Box<(RetainedLegacyWorkerTerminalObservationV1, MutationResultV1)>,
        publication_attempted: Arc<AtomicBool>,
        reply: Reply<ConfirmedLegacyWorkerTerminalObservationV1>,
    },
    AppendCancel {
        input: CancelInputV1,
        reply: Reply<CancelStopProjectionV1>,
    },
    RecoveryStatus {
        operation_id: Uuid,
        reply: Reply<Option<StopJobSnapshotV1>>,
    },
    RecoveryInventory {
        after: Option<Uuid>,
        limit: u32,
        reply: Reply<StopInventoryPageV1>,
        permit: InventoryPermit,
    },
    EnqueueEvents {
        operation_id: Uuid,
        events: Vec<Event>,
        reply: Reply<Vec<OutboxReceiptV1>>,
    },
    AcknowledgeEvents {
        operation_id: Uuid,
        acknowledgements: Vec<(Uuid, i64)>,
        reply: Reply<Vec<OutboxReceiptV1>>,
    },
}

struct ClientState {
    sender: queue::QueueSender<Command>,
    scope: JournalScopeV1,
    timeout: Duration,
    inventory_pending: Arc<AtomicBool>,
    retirements: Arc<retirement_owners::RetirementOwners>,
    status_cache: Arc<status_cache::StatusCache>,
    // Callers currently awaiting an actor reply. A scheduling signal only: it
    // is never evidence of a durable outcome, an empty queue or an idle actor.
    outstanding: Arc<AtomicUsize>,
}

/// Counts one caller awaiting its reply, including a cancelled waiter.
struct AwaitingReply<'a>(&'a AtomicUsize);
impl<'a> AwaitingReply<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}
impl Drop for AwaitingReply<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
enum Backend {
    Full(Journal),
    Stops(StopJournal),
}
impl Backend {
    fn projection_limits(&self) -> (u32, u64) {
        match self {
            Self::Full(journal) => journal.status_projection_limits(),
            Self::Stops(_) => (0, 0),
        }
    }
    fn scope(&self) -> &JournalScopeV1 {
        match self {
            Self::Full(journal) => journal.scope(),
            Self::Stops(journal) => journal.scope(),
        }
    }
    fn full(&self) -> JournalResult<&Journal> {
        match self {
            Self::Full(journal) => Ok(journal),
            // Even an incorrectly routed private message cannot turn a
            // retained cancellation lease into a business capability.
            Self::Stops(_) => Err(JournalError::InvalidInput),
        }
    }
}

fn validate_queue(capacity: u32, timeout: Duration) -> JournalResult<()> {
    if !(1..=256).contains(&capacity) || timeout.is_zero() || timeout > Duration::from_secs(60) {
        return Err(JournalError::InvalidInput);
    }
    Ok(())
}

impl ClientState {
    fn start(backend: Backend, capacity: u32, timeout: Duration) -> JournalResult<Arc<Self>> {
        validate_queue(capacity, timeout)?;
        let scope = backend.scope().clone();
        let (sender, receiver) =
            queue::bounded(capacity as usize).map_err(|_| JournalError::InvalidInput)?;
        let retirements = Arc::new(retirement_owners::RetirementOwners::new(
            capacity as usize,
            backend.clone(),
        ));
        let retained = Arc::clone(&retirements);
        let limits = backend.projection_limits();
        let status_cache = Arc::new(status_cache::StatusCache::new(limits.0, limits.1));
        let actor_status = Arc::clone(&status_cache);
        // Closing the queue is graceful. No client Drop joins a blocked fsync;
        // the actor owns its exact existing lease until queued work drains.
        let _thread = std::thread::Builder::new()
            .name("ai-guard-journal-writer".into())
            .spawn(move || serve_backend(backend, receiver, retained, actor_status))
            .map_err(|_| JournalError::Io)?;
        #[cfg(test)]
        retirements.retain_writer_join_for_test(_thread);
        Ok(Arc::new(Self {
            sender,
            scope,
            timeout,
            inventory_pending: Arc::new(AtomicBool::new(false)),
            retirements,
            status_cache,
            outstanding: Arc::new(AtomicUsize::new(0)),
        }))
    }
    async fn call<T: Send + 'static>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command + Send,
    ) -> JournalResult<T> {
        self.call_diagnosed(command)
            .await
            .map_err(WriterCallFailure::journal_error)
    }

    async fn call_diagnosed<T: Send + 'static>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command + Send,
    ) -> Result<T, WriterCallFailure> {
        self.call_tracking_enqueue(command)
            .await
            .map_err(WriterDispatchFailure::cause)
    }

    async fn call_tracking_enqueue<T: Send + 'static>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command + Send,
    ) -> Result<T, WriterDispatchFailure> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| WriterDispatchFailure::NotQueued(WriterCallFailure::Unavailable))?;
        let (reply, receive) = oneshot::channel();
        let command = command(reply);
        // These commands inspect durable state. The actor applies its
        // integrity checks even when the reader abandons the response.
        let retain_status_on_lost_reply = matches!(
            &command,
            Command::ReadResult { .. }
                | Command::PendingRetirementEvents { .. }
                | Command::FenceEgressReleaseHead { .. }
        );
        #[cfg(test)]
        let cost = {
            use super::journal::cost_measurement::{self, WriterKind};
            let context = self as *const Self as usize;
            match &command {
                Command::Load { operation_id, .. } => {
                    cost_measurement::caller(context, WriterKind::Load, *operation_id)
                }
                Command::Status { operation_id, .. } | Command::ReadResult { operation_id, .. } => {
                    cost_measurement::caller(context, WriterKind::Status, *operation_id)
                }
                _ => None,
            }
        };
        let sent = self.sender.try_send(command).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => WriterCallFailure::QueueFull,
            mpsc::TrySendError::Disconnected(_) => WriterCallFailure::Unavailable,
        });
        sent.map_err(WriterDispatchFailure::NotQueued)?;
        #[cfg(test)]
        if let Some(cost) = &cost {
            cost.sent();
        }

        // A lost reply never removes or cancels the actor's typed command.
        let completed = self
            .receive_reply(receive, retain_status_on_lost_reply)
            .await;
        #[cfg(test)]
        let received = completed.is_ok();
        let result = completed.and_then(|reply| reply.map_err(WriterCallFailure::Actor));
        #[cfg(test)]
        if let Some(cost) = cost {
            cost.finish(received, result.is_ok());
        }
        result.map_err(WriterDispatchFailure::Queued)
    }

    async fn receive<T>(&self, receive: oneshot::Receiver<JournalResult<T>>) -> JournalResult<T> {
        self.receive_reply(receive, false)
            .await
            .map_err(WriterCallFailure::journal_error)?
    }

    async fn receive_reply<T>(
        &self,
        receive: oneshot::Receiver<JournalResult<T>>,
        retain_status_on_lost_reply: bool,
    ) -> Result<JournalResult<T>, WriterCallFailure> {
        let mut waiter = (!retain_status_on_lost_reply)
            .then(|| status_cache::WaiterGuard::new(Arc::clone(&self.status_cache)));
        let result = {
            let _awaiting = AwaitingReply::enter(&self.outstanding);
            tokio::time::timeout(self.timeout, receive)
                .await
                .map_err(|_| WriterCallFailure::ReplyTimeout)?
                .map_err(|_| WriterCallFailure::Unavailable)?
        };
        if let Some(waiter) = &mut waiter {
            waiter.acknowledged();
        }
        Ok(result)
    }
}

/// A restricted facade over the same actor. It has no conversion to a full
/// writer, no business load, and no arbitrary mutation entry point.
#[derive(Clone)]
pub struct StopWriterClient(Arc<ClientState>);
opaque_input!(StopWriterClient);

/// Profile admission chooses a capability once without releasing its lease.
/// A stop-only profile never gains a full writer through this facade.
#[derive(Clone)]
pub struct ProfileWriterCapabilities {
    full: Option<WriterClient>,
    stops: StopWriterClient,
    cold_audit: Option<ColdAuditWriterClient>,
}
opaque_input!(ProfileWriterCapabilities);

impl ProfileWriterCapabilities {
    pub fn from_full(writer: WriterClient) -> Self {
        let stops = writer.stops();
        Self {
            full: Some(writer),
            stops,
            cold_audit: None,
        }
    }
    pub fn open_existing(
        root: &Directory,
        scope: JournalScopeV1,
        exclusions: &FsExclusions,
        limits: JournalLimitsV1,
        control: ControlSecrets,
        capacity: u32,
        timeout: Duration,
    ) -> JournalResult<Option<Self>> {
        validate_queue(capacity, timeout)?;
        let Some(reader) =
            StopRecoveryReaderV1::open_existing(root, scope, exclusions, limits, control)?
        else {
            return Ok(None);
        };
        let report = reader.scan();
        Self::from_recovery_report(&report, false, capacity, timeout).map(Some)
    }
    pub fn from_recovery_report(
        report: &StopRecoveryReportV1,
        force_stops: bool,
        capacity: u32,
        timeout: Duration,
    ) -> JournalResult<Self> {
        validate_queue(capacity, timeout)?;
        match super::journal::admit_recovery_report(report, force_stops)? {
            super::journal::ExistingProfileV1::Full(journal) => {
                WriterClient::start(journal, capacity, timeout).map(Self::from_full)
            }
            super::journal::ExistingProfileV1::Stops(journal) => {
                let state = ClientState::start(Backend::Stops(journal), capacity, timeout)?;
                Ok(Self {
                    full: None,
                    stops: StopWriterClient(Arc::clone(&state)),
                    cold_audit: Some(ColdAuditWriterClient::from_stops_actor(state)),
                })
            }
        }
    }
    pub fn full(&self) -> Option<WriterClient> {
        self.full.clone()
    }
    pub fn stops(&self) -> StopWriterClient {
        self.stops.clone()
    }
    pub fn is_stop_only(&self) -> bool {
        self.full.is_none()
    }
    pub(in crate::broker) fn cold_audit(&self) -> Option<ColdAuditWriterClient> {
        self.cold_audit.clone()
    }
}

impl StopWriterClient {
    pub fn scope(&self) -> &JournalScopeV1 {
        &self.0.scope
    }
    /// Callers of this shared actor currently awaiting a reply (see WriterClient).
    pub(crate) fn outstanding(&self) -> usize {
        self.0.outstanding.load(Ordering::SeqCst)
    }
    pub async fn append_cancel(
        &self,
        input: CancelInputV1,
    ) -> Result<CancelStopProjectionV1, CompletionFailure<CancelInputV1>> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(CompletionFailure::NotQueued {
                error: JournalError::Io,
                input,
            });
        }
        let (reply, receive) = oneshot::channel();
        match self
            .0
            .sender
            .try_send(Command::AppendCancel { input, reply })
        {
            Ok(()) => self
                .0
                .receive(receive)
                .await
                .map_err(|error| CompletionFailure::Unknown { error }),
            Err(mpsc::TrySendError::Full(Command::AppendCancel { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Busy,
                    input,
                })
            }
            Err(mpsc::TrySendError::Disconnected(Command::AppendCancel { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Io,
                    input,
                })
            }
            Err(_) => Err(CompletionFailure::Unknown {
                error: JournalError::Io,
            }),
        }
    }
    pub async fn cancel_stop_projection(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<Option<CancelStopProjectionV1>> {
        self.0
            .call(move |reply| Command::CancelStopProjection {
                operation_id,
                command_id,
                reply,
            })
            .await
    }
    /// Read the exact Legacy Worker and STOP proof from this actor's journal
    /// scope. The returned head describes the prefix checked by this read.
    #[allow(
        dead_code,
        reason = "the restricted Legacy terminal observer is composed separately"
    )]
    pub(in crate::broker) async fn legacy_worker_terminal_evidence(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<LegacyWorkerTerminalEvidenceV1> {
        self.0
            .call(move |reply| Command::LegacyWorkerTerminalEvidence {
                operation_id,
                command_id,
                reply,
            })
            .await
    }

    #[allow(
        dead_code,
        reason = "the Legacy terminal publisher is composed separately"
    )]
    pub(in crate::broker) async fn reserve_legacy_worker_terminal_observation(
        &self,
        evidence: LegacyWorkerTerminalEvidenceV1,
        request: WorkerMutationV1,
    ) -> Result<ReservedLegacyWorkerTerminalObservationV1, LifecycleWriteFailure> {
        let publication_attempted = Arc::new(AtomicBool::new(false));
        let actor_attempted = Arc::clone(&publication_attempted);
        self.0
            .call_tracking_enqueue(
                move |reply| Command::ReserveLegacyWorkerTerminalObservation {
                    input: Box::new((evidence, request)),
                    publication_attempted: actor_attempted,
                    reply,
                },
            )
            .await
            .map_err(|cause| LifecycleWriteFailure::from_dispatch(cause, &publication_attempted))
    }

    #[allow(
        dead_code,
        reason = "the Legacy terminal publisher is composed separately"
    )]
    pub(in crate::broker) async fn legacy_worker_terminal_observation(
        &self,
        operation_id: Uuid,
    ) -> JournalResult<Option<RetainedLegacyWorkerTerminalObservationV1>> {
        self.0
            .call(move |reply| Command::LegacyWorkerTerminalObservation {
                operation_id,
                reply,
            })
            .await
    }

    #[allow(
        dead_code,
        reason = "the Legacy terminal recovery caller is composed separately"
    )]
    pub(in crate::broker) async fn confirmed_legacy_worker_terminal_observation(
        &self,
        operation_id: Uuid,
        expected_scope: &JournalScopeV1,
        ancestor: &RevisionRefV1,
    ) -> JournalResult<Option<ConfirmedLegacyWorkerTerminalObservationV1>> {
        let expected = Box::new((expected_scope.clone(), ancestor.clone()));
        self.0
            .call(
                move |reply| Command::ReadConfirmedLegacyWorkerTerminalObservation {
                    operation_id,
                    expected,
                    reply,
                },
            )
            .await
    }

    #[allow(
        dead_code,
        reason = "the Legacy terminal recovery caller is composed separately"
    )]
    pub(in crate::broker) async fn legacy_worker_terminal_recovery_state(
        &self,
        operation_id: Uuid,
        expected_scope: &JournalScopeV1,
        ancestor: &RevisionRefV1,
    ) -> JournalResult<LegacyWorkerTerminalRecoveryStateV1> {
        let expected = Box::new((expected_scope.clone(), ancestor.clone()));
        self.0
            .call(
                move |reply| Command::ReadLegacyWorkerTerminalRecoveryState {
                    operation_id,
                    expected,
                    reply,
                },
            )
            .await
    }

    #[allow(
        dead_code,
        reason = "the Legacy terminal publisher is composed separately"
    )]
    pub(in crate::broker) async fn confirm_legacy_worker_terminal_observation(
        &self,
        pending: &RetainedLegacyWorkerTerminalObservationV1,
        response: MutationResultV1,
    ) -> Result<ConfirmedLegacyWorkerTerminalObservationV1, LifecycleWriteFailure> {
        let publication_attempted = Arc::new(AtomicBool::new(false));
        let actor_attempted = Arc::clone(&publication_attempted);
        let input = Box::new(((*pending).clone(), response));
        self.0
            .call_tracking_enqueue(
                move |reply| Command::ConfirmLegacyWorkerTerminalObservation {
                    input,
                    publication_attempted: actor_attempted,
                    reply,
                },
            )
            .await
            .map_err(|cause| LifecycleWriteFailure::from_dispatch(cause, &publication_attempted))
    }

    pub async fn recovery_status(
        &self,
        operation_id: Uuid,
    ) -> JournalResult<Option<StopJobSnapshotV1>> {
        self.0
            .call(move |reply| Command::RecoveryStatus {
                operation_id,
                reply,
            })
            .await
    }
    pub async fn recovery_inventory(
        &self,
        after: Option<Uuid>,
        limit: u32,
    ) -> JournalResult<StopInventoryPageV1> {
        if !(1..=100).contains(&limit) || after.is_some_and(|id| id.is_nil()) {
            return Err(JournalError::InvalidInput);
        }
        let permit = InventoryPermit::acquire(&self.0.inventory_pending)?;
        self.0
            .call(move |reply| Command::RecoveryInventory {
                after,
                limit,
                reply,
                permit,
            })
            .await
    }
}

/// Clones share one queue and one thread. Dropping the final client closes the
/// queue; the thread drains accepted commands before dropping its journal lease.
/// No Drop waits for a possibly blocked filesystem operation.
#[derive(Clone)]
pub struct WriterClient(Arc<ClientState>);

/// Controls only a test pause in the real actor, without acquiring its journal
/// mutex or replacing its backend, queue, or lease. Drop releases the actor.
#[cfg(test)]
pub(crate) struct WriterPauseGuard {
    release: mpsc::Sender<()>,
    active: Arc<std::sync::atomic::AtomicBool>,
}
#[cfg(test)]
impl WriterPauseGuard {
    pub(crate) fn is_paused(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }
}
#[cfg(test)]
impl Drop for WriterPauseGuard {
    fn drop(&mut self) {
        let _ = self.release.send(());
    }
}
#[cfg(test)]
struct ArmedAdvanceReplyBarrier {
    entered: oneshot::Sender<()>,
    release: mpsc::Receiver<()>,
    hold_limit: Duration,
    fail_before_ack: bool,
    trace: Option<Arc<AdvanceTrace>>,
    // Apply only to the first advance that publishes a claim acknowledgement.
    claim_ack_only: bool,
    // Fail that advance before `current.json` is published (not durable).
    fail_before_publication: bool,
}
#[cfg(test)]
impl ArmedAdvanceReplyBarrier {
    fn applies(&self, next: &BrokerCheckpointV3, matched_trace: bool) -> bool {
        use super::checkpoint::SupervisionOperationV1;
        if self.trace.as_ref().is_some_and(|trace| {
            matches!(
                trace.input,
                AdvanceTraceInput::Created(_) | AdvanceTraceInput::EgressRelease(_)
            )
        }) {
            return matched_trace;
        }
        !self.claim_ack_only
            || next
                .broker()
                .supervision()
                .operations()
                .iter()
                .any(|operation| {
                    matches!(
                        operation,
                        SupervisionOperationV1::HelperClaim {
                            response: Some(_),
                            ..
                        } | SupervisionOperationV1::WorkerClaim {
                            response: Some(_),
                            ..
                        }
                    )
                })
    }

    fn wait_for_release(self, trace: Option<&AdvanceTrace>) {
        let _ = self.entered.send(());
        let received = self.release.recv_timeout(self.hold_limit);
        if let Some(egress) = trace.and_then(AdvanceTrace::egress_release) {
            let _ = egress.received.set((Instant::now(), received));
        }
    }
}

#[cfg(test)]
enum AdvanceTraceInput {
    Cleanup(String),
    Created(String),
    EgressRelease(Box<EgressReleaseTrace>),
}

#[cfg(test)]
struct EgressReleaseTrace {
    opening: EgressChannelOpeningReceiptV1,
    sent: OnceLock<()>,
    received: OnceLock<(Instant, Result<(), mpsc::RecvTimeoutError>)>,
}

#[cfg(test)]
struct AdvanceTrace {
    operation: Uuid,
    expected: RevisionRefV1,
    input: AdvanceTraceInput,
    taken: OnceLock<Instant>,
    durable: Arc<OnceLock<Instant>>,
    returned: OnceLock<(Instant, Option<JournalError>)>,
    reply_returned: OnceLock<(Instant, bool)>,
}

#[cfg(test)]
impl AdvanceTrace {
    fn new(operation: Uuid, expected: RevisionRefV1, input: AdvanceTraceInput) -> Self {
        Self {
            operation,
            expected,
            input,
            taken: OnceLock::new(),
            durable: Arc::new(OnceLock::new()),
            returned: OnceLock::new(),
            reply_returned: OnceLock::new(),
        }
    }

    fn is_created(&self) -> bool {
        matches!(self.input, AdvanceTraceInput::Created(_))
    }

    fn egress_release(&self) -> Option<&EgressReleaseTrace> {
        match &self.input {
            AdvanceTraceInput::EgressRelease(trace) => Some(trace),
            _ => None,
        }
    }

    fn matches(
        &self,
        operation: Uuid,
        expected: &RevisionRefV1,
        next: &BrokerCheckpointV3,
    ) -> bool {
        use super::checkpoint::SupervisionOperationV1;
        self.operation == operation
            && &self.expected == expected
            && match (&self.input, next.broker().supervision().operations().last()) {
                (AdvanceTraceInput::EgressRelease(trace), _) => next
                    .broker()
                    .runner()
                    .broker_context()
                    .egress_release
                    .is_some_and(|intent| intent.opening_for_test() == &trace.opening),
                (
                    AdvanceTraceInput::Cleanup(input),
                    Some(SupervisionOperationV1::HelperCleanup {
                        request,
                        response: None,
                    }),
                ) => request.input_hash().is_ok_and(|hash| &hash == input),
                (
                    AdvanceTraceInput::Created(input),
                    Some(SupervisionOperationV1::WorkerMutation {
                        request,
                        response: None,
                    }),
                ) => {
                    matches!(
                        request.transition,
                        crate::control::WorkerTransitionV1::Created { .. }
                    ) && crate::control::content_hash("ai-guard:worker-mutation:v1", request)
                        .is_ok_and(|hash| &hash == input)
                }
                _ => false,
            }
    }

    fn report(&self, start: Instant, cutoff: Instant) -> String {
        let elapsed_ms = |at: Instant| {
            at.checked_duration_since(start)
                .filter(|_| at <= cutoff)
                .map(|elapsed| elapsed.as_millis())
        };
        let taken = self.taken.get().copied().and_then(elapsed_ms);
        let durable = self.durable.get().copied().and_then(elapsed_ms);
        let returned = self.returned.get().and_then(|(at, error)| {
            elapsed_ms(*at).map(|ms| match error {
                Some(error) => format!("{ms}:{error:?}"),
                None => format!("{ms}:ok"),
            })
        });
        let reply = self.reply_returned.get().and_then(|(at, sent)| {
            elapsed_ms(*at).map(|ms| {
                let outcome = if *sent { "accepted" } else { "receiver_closed" };
                format!("{ms}:{outcome}")
            })
        });
        format!(
            "actor_taken_ms={} current_durable_ms={} journal_return_ms_and_result={} reply_return_ms_and_result={}",
            taken
                .map(|ms| ms.to_string())
                .as_deref()
                .unwrap_or("UNKNOWN"),
            durable
                .map(|ms| ms.to_string())
                .as_deref()
                .unwrap_or("UNKNOWN"),
            returned.as_deref().unwrap_or("UNKNOWN"),
            reply.as_deref().unwrap_or("UNKNOWN"),
        )
    }
}

#[cfg(test)]
pub(crate) struct EgressReleaseAckWitness(Arc<AdvanceTrace>);

#[cfg(test)]
impl EgressReleaseAckWitness {
    pub(crate) fn require_explicit_release_and_ack(&self) -> Result<(), &'static str> {
        let trace = self.0.egress_release().ok_or("missing E3 release trace")?;
        let received = match trace.received.get() {
            Some((at, Ok(()))) => at,
            Some((_, Err(mpsc::RecvTimeoutError::Timeout))) => {
                return Err("Writer release barrier expired");
            }
            Some((_, Err(mpsc::RecvTimeoutError::Disconnected))) => {
                return Err("Writer release barrier disconnected");
            }
            None => return Err("Writer has not received the explicit release"),
        };
        if trace.sent.get().is_none() {
            return Err("explicit Writer release send was not confirmed");
        }
        if matches!(
            (self.0.durable.get(), self.0.returned.get(), self.0.reply_returned.get()),
            (Some(durable), Some((returned, None)), Some((sent, true)))
                if durable <= returned && returned <= received && received <= sent
        ) {
            Ok(())
        } else {
            Err("Writer did not acknowledge the exact durable release intent")
        }
    }
}

#[cfg(test)]
pub(crate) struct AdvanceReplyBarrier {
    entered: Option<oneshot::Receiver<()>>,
    release: Option<mpsc::Sender<()>>,
    trace: Option<Arc<AdvanceTrace>>,
}
#[cfg(test)]
impl AdvanceReplyBarrier {
    pub(crate) async fn entered(&mut self) {
        self.try_entered_for_test()
            .await
            .expect("actor reached its real reply barrier");
    }

    pub(crate) async fn try_entered_for_test(&mut self) -> Result<(), &'static str> {
        self.entered
            .take()
            .ok_or("missing owned barrier waiter")?
            .await
            .map_err(|_| "actor disconnected before reaching its reply barrier")
    }
    pub(crate) fn cleanup_trace_for_test(&self, start: Instant, cutoff: Instant) -> Option<String> {
        self.trace
            .as_ref()
            .filter(|trace| matches!(trace.input, AdvanceTraceInput::Cleanup(_)))
            .map(|trace| trace.report(start, cutoff))
    }

    pub(crate) fn release_for_test(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }

    pub(crate) fn release_egress_for_test(&mut self) -> Result<(), &'static str> {
        let trace = self
            .trace
            .as_deref()
            .and_then(AdvanceTrace::egress_release)
            .ok_or("missing E3 release trace")?;
        self.release
            .take()
            .ok_or("Writer release sender was already consumed")?
            .send(())
            .map_err(|_| "Writer did not accept the explicit release send")?;
        trace.sent.set(()).map_err(|_| "duplicate E3 release send")
    }

    pub(crate) fn assert_created_late_reply_for_test(
        &self,
        start: Instant,
        caller_returned: Instant,
    ) -> Result<(), String> {
        let trace = self
            .trace
            .as_ref()
            .filter(|trace| trace.is_created())
            .ok_or_else(|| "missing Created Writer trace".to_owned())?;
        if matches!(
            (trace.taken.get(), trace.durable.get(), trace.returned.get(), trace.reply_returned.get()),
            (Some(taken), Some(durable), Some((returned, None)), Some((reply, false)))
                if start <= *taken && taken <= durable && durable <= returned
                    && *returned <= caller_returned && caller_returned <= *reply
        ) {
            return Ok(());
        }
        Err(format!(
            "caller_return_ms={} {}",
            caller_returned.duration_since(start).as_millis(),
            trace.report(start, Instant::now())
        ))
    }
}
#[cfg(test)]
impl Drop for AdvanceReplyBarrier {
    fn drop(&mut self) {
        // An abandoned E3 oracle must disconnect, so only an explicit send
        // can satisfy its write witness. Other fixtures keep the drop release.
        if self
            .trace
            .as_deref()
            .and_then(AdvanceTrace::egress_release)
            .is_none()
        {
            self.release_for_test();
        }
    }
}

impl fmt::Debug for WriterClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WriterClient(<private>)")
    }
}

// Exercise the same existing actor pause after a genuine Full-to-Stops
// handoff. This test seam does not construct or convert a Full facade.
#[cfg(test)]
impl StopWriterClient {
    pub(crate) async fn pause_for_test(&self) -> JournalResult<WriterPauseGuard> {
        let (release, wait) = mpsc::channel();
        let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard = WriterPauseGuard {
            release,
            active: Arc::clone(&active),
        };
        self.0
            .call(move |reply| Command::TestPause {
                release: wait,
                active,
                reply,
            })
            .await?;
        Ok(guard)
    }
}

impl WriterClient {
    #[cfg(test)]
    pub(crate) async fn advance_reply_barrier_for_test(
        &self,
        fail_before_ack: bool,
    ) -> JournalResult<AdvanceReplyBarrier> {
        self.install_advance_reply_barrier_for_test(fail_before_ack, None)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn cleanup_advance_reply_barrier_for_test(
        &self,
        operation: Uuid,
        expected: RevisionRefV1,
        input_hash: String,
    ) -> JournalResult<AdvanceReplyBarrier> {
        let trace = AdvanceTrace::new(operation, expected, AdvanceTraceInput::Cleanup(input_hash));
        self.install_advance_reply_barrier_for_test(true, Some(Arc::new(trace)))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn created_pending_reply_barrier_for_test(
        &self,
        operation: Uuid,
        expected: RevisionRefV1,
        input_hash: String,
    ) -> JournalResult<AdvanceReplyBarrier> {
        let trace = AdvanceTrace::new(operation, expected, AdvanceTraceInput::Created(input_hash));
        self.install_advance_reply_barrier_for_test(false, Some(Arc::new(trace)))
            .await
    }

    /// Hold only the advance of this head that publishes the exact opening
    /// receipt. The witness records a successful reply from the real actor.
    #[cfg(test)]
    pub(crate) async fn egress_release_reply_barrier_for_test(
        &self,
        operation: Uuid,
        expected: RevisionRefV1,
        opening: EgressChannelOpeningReceiptV1,
    ) -> Result<(AdvanceReplyBarrier, EgressReleaseAckWitness), WriterCallFailure> {
        let trace = Arc::new(AdvanceTrace::new(
            operation,
            expected,
            AdvanceTraceInput::EgressRelease(Box::new(EgressReleaseTrace {
                opening,
                sent: OnceLock::new(),
                received: OnceLock::new(),
            })),
        ));
        let barrier = self
            .install_barrier_diagnosed_for_test(false, Some(Arc::clone(&trace)), false, false)
            .await?;
        Ok((barrier, EgressReleaseAckWitness(trace)))
    }

    /// The first advance that publishes a claim ACK becomes durable, then its
    /// reply is lost (`fail_before_ack`) or delayed until the guard is dropped.
    #[cfg(test)]
    pub(crate) async fn claim_ack_reply_barrier_for_test(
        &self,
        fail_before_ack: bool,
    ) -> JournalResult<AdvanceReplyBarrier> {
        self.install_barrier_for_test(fail_before_ack, None, true, false)
            .await
    }

    /// The first advance that publishes a claim ACK fails before its head is
    /// published: the writer reports an error and no ACK is durable.
    #[cfg(test)]
    pub(crate) async fn claim_ack_publication_failure_for_test(
        &self,
    ) -> JournalResult<AdvanceReplyBarrier> {
        self.install_barrier_for_test(false, None, true, true).await
    }

    #[cfg(test)]
    async fn install_advance_reply_barrier_for_test(
        &self,
        fail_before_ack: bool,
        trace: Option<Arc<AdvanceTrace>>,
    ) -> JournalResult<AdvanceReplyBarrier> {
        self.install_barrier_for_test(fail_before_ack, trace, false, false)
            .await
    }

    #[cfg(test)]
    async fn install_barrier_for_test(
        &self,
        fail_before_ack: bool,
        trace: Option<Arc<AdvanceTrace>>,
        claim_ack_only: bool,
        fail_before_publication: bool,
    ) -> JournalResult<AdvanceReplyBarrier> {
        self.install_barrier_diagnosed_for_test(
            fail_before_ack,
            trace,
            claim_ack_only,
            fail_before_publication,
        )
        .await
        .map_err(WriterCallFailure::journal_error)
    }

    #[cfg(test)]
    async fn install_barrier_diagnosed_for_test(
        &self,
        fail_before_ack: bool,
        trace: Option<Arc<AdvanceTrace>>,
        claim_ack_only: bool,
        fail_before_publication: bool,
    ) -> Result<AdvanceReplyBarrier, WriterCallFailure> {
        let (entered, observed) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let fallback = Duration::from_secs(10);
        // Arm the Created barrier past the actual fixture caller's deadline.
        // Other reply barriers keep their existing bounded hold.
        let hold_limit = if trace.as_ref().is_some_and(|trace| trace.is_created()) {
            self.0.timeout.saturating_add(fallback)
        } else {
            fallback
        };
        let guard = AdvanceReplyBarrier {
            entered: Some(observed),
            release: Some(release),
            trace: trace.clone(),
        };
        let barrier = ArmedAdvanceReplyBarrier {
            entered,
            release: wait,
            hold_limit,
            fail_before_ack,
            trace,
            claim_ack_only,
            fail_before_publication,
        };
        self.0
            .call_diagnosed(move |reply| Command::TestAdvanceReplyBarrier { barrier, reply })
            .await?;
        Ok(guard)
    }
    /// Last actor-acknowledged control facts only, never a fresh filesystem or
    /// engine observation. Cold entries use the existing strict writer path.
    pub(crate) async fn last_confirmed_status(
        &self,
        operation_id: Uuid,
    ) -> JournalResult<Option<super::journal::status_projection::LastConfirmedStatus>> {
        if let Some(status) = self.0.status_cache.read(operation_id)? {
            return Ok(Some(status));
        }
        let strict = self.status(operation_id).await?;
        // Observe closure/taint after the cold read too. An unknown or fenced
        // writer never turns into a known-empty diagnostic response.
        if let Some(status) = self.0.status_cache.read(operation_id)? {
            return Ok(Some(status));
        }
        Ok(strict.as_ref().map(|status| {
            super::journal::status_projection::LastConfirmedStatus::from_status(
                operation_id,
                status,
            )
        }))
    }
    /// Sorted metadata from the retained last-ACK cache window only. No strict
    /// read, FIFO request or fallback is performed. Cold/empty is unknown, and
    /// even has_more=false never establishes complete journal coverage.
    pub(crate) fn last_confirmed_heads(&self, limit: usize) -> JournalResult<LastConfirmedHeads> {
        self.0.status_cache.read_heads(limit)
    }
    pub(crate) fn invalidate_status_projection(&self) {
        self.0.status_cache.invalidate();
    }
    pub(crate) fn bind_status_service(&self, fenced: &Arc<AtomicBool>, stopping: &Arc<AtomicBool>) {
        self.0
            .status_cache
            .bind_service(Arc::downgrade(fenced), Arc::downgrade(stopping));
    }
    #[cfg(test)]
    pub(crate) async fn pause_for_test(&self) -> JournalResult<WriterPauseGuard> {
        let (release, wait) = mpsc::channel();
        let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Construct before the fallible call: even a queued command whose ACK
        // is lost will be released when this guard drops on the error path.
        let guard = WriterPauseGuard {
            release,
            active: Arc::clone(&active),
        };
        self.call(move |reply| Command::TestPause {
            release: wait,
            active,
            reply,
        })
        .await?;
        Ok(guard)
    }

    pub fn start(journal: Journal, capacity: u32, timeout: Duration) -> JournalResult<Self> {
        ClientState::start(Backend::Full(journal), capacity, timeout).map(Self)
    }

    pub fn scope(&self) -> &JournalScopeV1 {
        &self.0.scope
    }
    /// Callers currently awaiting a reply from this actor, business and
    /// background alike. Background reconciliation uses it to yield; it never
    /// establishes that a command was executed, durable or absent.
    pub(crate) fn outstanding(&self) -> usize {
        self.0.outstanding.load(Ordering::SeqCst)
    }
    #[cfg(test)]
    pub(in crate::broker) fn cost_context_for_test(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
    pub fn stops(&self) -> StopWriterClient {
        StopWriterClient(Arc::clone(&self.0))
    }

    async fn call<T: Send + 'static>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command + Send,
    ) -> JournalResult<T> {
        self.0.call(command).await
    }

    async fn receive<T>(&self, receive: oneshot::Receiver<JournalResult<T>>) -> JournalResult<T> {
        self.0.receive(receive).await
    }

    pub async fn reserve(
        &self,
        operation_id: Uuid,
        submit: Vec<u8>,
    ) -> JournalResult<ReserveResult> {
        self.reserve_with_mode(operation_id, submit, ReservationMode::AllowNew(None))
            .await
    }
    #[allow(
        dead_code,
        reason = "the named launch caller is being composed with source selection"
    )]
    pub(crate) async fn reserve_legacy_named(
        &self,
        operation_id: Uuid,
        binding_ref: Uuid,
    ) -> JournalResult<ReserveResult> {
        self.reserve_with_mode(
            operation_id,
            Vec::new(),
            ReservationMode::AllowLegacyNamed(binding_ref),
        )
        .await
    }
    pub(crate) async fn reserve_with_mode(
        &self,
        operation_id: Uuid,
        submit: Vec<u8>,
        mode: ReservationMode,
    ) -> JournalResult<ReserveResult> {
        if submit.len() > 256 * 1024 {
            return Err(JournalError::TooLarge);
        }
        self.call(move |reply| Command::Reserve {
            operation_id,
            submit,
            mode,
            reply,
        })
        .await
    }
    pub async fn reject(
        &self,
        ticket: ReservationTicket,
        phase: RejectionPhaseV1,
        code: RejectionCodeV1,
    ) -> Result<RejectionReceiptV1, CompletionFailure<RejectInput>> {
        let input = RejectInput {
            ticket,
            phase,
            code,
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(CompletionFailure::NotQueued {
                error: JournalError::Io,
                input,
            });
        }
        let (reply, receive) = oneshot::channel();
        match self.0.sender.try_send(Command::Reject { input, reply }) {
            Ok(()) => self
                .receive(receive)
                .await
                .map_err(|error| CompletionFailure::Unknown { error }),
            Err(mpsc::TrySendError::Full(Command::Reject { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Busy,
                    input,
                })
            }
            Err(mpsc::TrySendError::Disconnected(Command::Reject { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Io,
                    input,
                })
            }
            // This private sender was given only the variant above. Keep a
            // conservative failure if that invariant is changed in the future.
            Err(_) => Err(CompletionFailure::Unknown {
                error: JournalError::Io,
            }),
        }
    }
    pub async fn accept_prepared(
        &self,
        ticket: ReservationTicket,
        prepared: PreparedSubmission,
    ) -> Result<AcceptedJobV1, CompletionFailure<AcceptInput>> {
        let input = AcceptInput {
            ticket,
            prepared: Box::new(prepared),
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(CompletionFailure::NotQueued {
                error: JournalError::Io,
                input,
            });
        }
        let (reply, receive) = oneshot::channel();
        match self
            .0
            .sender
            .try_send(Command::AcceptPrepared { input, reply })
        {
            Ok(()) => self
                .receive(receive)
                .await
                .map_err(|error| CompletionFailure::Unknown { error }),
            Err(mpsc::TrySendError::Full(Command::AcceptPrepared { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Busy,
                    input,
                })
            }
            Err(mpsc::TrySendError::Disconnected(Command::AcceptPrepared { input, .. })) => {
                Err(CompletionFailure::NotQueued {
                    error: JournalError::Io,
                    input,
                })
            }
            Err(_) => Err(CompletionFailure::Unknown {
                error: JournalError::Io,
            }),
        }
    }
    pub async fn load(&self, operation_id: Uuid) -> JournalResult<Option<AcceptedJobV1>> {
        self.load_diagnosed(operation_id)
            .await
            .map_err(WriterCallFailure::journal_error)
    }

    pub(crate) async fn load_diagnosed(
        &self,
        operation_id: Uuid,
    ) -> Result<Option<AcceptedJobV1>, WriterCallFailure> {
        self.0
            .call_diagnosed(move |reply| Command::Load {
                operation_id,
                reply,
            })
            .await
    }

    /// Issue a revocable ticket for the exact durable release intent. The
    /// actor only transfers the ticket. The caller retains the live effect.
    #[allow(dead_code)] // The live executor is connected separately.
    pub(crate) async fn fence_egress_release_head(
        &self,
        operation_id: Uuid,
        expected: &RevisionRefV1,
        intent: &EgressReleaseIntentV1,
    ) -> JournalResult<EgressReleaseHeadPermit> {
        let expected = expected.clone();
        let intent = Box::new(intent.clone());
        self.call(move |reply| Command::FenceEgressReleaseHead {
            operation_id,
            expected,
            intent,
            reply,
        })
        .await
    }

    #[cfg(all(test, unix))]
    pub(crate) async fn fence_egress_release_head_diagnosed_for_test(
        &self,
        operation_id: Uuid,
        expected: &RevisionRefV1,
        intent: &EgressReleaseIntentV1,
    ) -> Result<EgressReleaseHeadPermit, WriterCallFailure> {
        let expected = expected.clone();
        let intent = Box::new(intent.clone());
        self.0
            .call_diagnosed(move |reply| Command::FenceEgressReleaseHead {
                operation_id,
                expected,
                intent,
                reply,
            })
            .await
    }

    pub async fn cancel_stop_projection(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<Option<CancelStopProjectionV1>> {
        self.call(move |reply| Command::CancelStopProjection {
            operation_id,
            command_id,
            reply,
        })
        .await
    }
    pub async fn status(&self, operation_id: Uuid) -> JournalResult<Option<JournalStatusV1>> {
        self.call(move |reply| Command::Status {
            operation_id,
            reply,
        })
        .await
    }

    /// Strict read for Result. Losing this waiter cannot hide a mutation.
    /// The actor still invalidates retained status on a real journal failure.
    pub(crate) async fn result_status(
        &self,
        operation_id: Uuid,
    ) -> JournalResult<Option<JournalStatusV1>> {
        let _ = self.0.status_cache.read(operation_id)?;
        let status = self
            .call(move |reply| Command::ReadResult {
                operation_id,
                reply,
            })
            .await?;
        // A fault on the owned actor or its service guard stops publication
        // even if the strict read itself produced a successful reply.
        let _ = self.0.status_cache.read(operation_id)?;
        Ok(status)
    }
    pub async fn list(&self, after: Option<Uuid>, limit: u32) -> JournalResult<JournalPageV1> {
        self.call(move |reply| Command::List {
            after,
            limit,
            reply,
        })
        .await
    }
    pub async fn advance_lifecycle(
        &self,
        operation_id: Uuid,
        expected: RevisionRefV1,
        next: BrokerCheckpointV3,
    ) -> JournalResult<CheckpointReceiptV1> {
        self.advance_lifecycle_diagnosed(operation_id, expected, next)
            .await
            .map_err(WriterCallFailure::journal_error)
    }

    pub(crate) async fn advance_lifecycle_diagnosed(
        &self,
        operation_id: Uuid,
        expected: RevisionRefV1,
        next: BrokerCheckpointV3,
    ) -> Result<CheckpointReceiptV1, WriterCallFailure> {
        self.send_lifecycle_advance(operation_id, expected, next, None)
            .await
            .map_err(WriterDispatchFailure::cause)
    }

    async fn advance_lifecycle_with_publication(
        &self,
        operation_id: Uuid,
        expected: RevisionRefV1,
        next: BrokerCheckpointV3,
    ) -> Result<CheckpointReceiptV1, LifecycleWriteFailure> {
        let publication_attempted = Arc::new(AtomicBool::new(false));
        self.send_lifecycle_advance(
            operation_id,
            expected,
            next,
            Some(Arc::clone(&publication_attempted)),
        )
        .await
        .map_err(|cause| LifecycleWriteFailure::from_dispatch(cause, &publication_attempted))
    }

    async fn send_lifecycle_advance(
        &self,
        operation_id: Uuid,
        expected: RevisionRefV1,
        next: BrokerCheckpointV3,
        publication_attempted: Option<Arc<AtomicBool>>,
    ) -> Result<CheckpointReceiptV1, WriterDispatchFailure> {
        self.0
            .call_tracking_enqueue(move |reply| Command::AdvanceLifecycle {
                operation_id,
                expected,
                next: Box::new(next),
                publication_attempted,
                reply,
            })
            .await
    }
    pub async fn append_command(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
        request: LocalCommandRequestV1,
    ) -> JournalResult<LocalCommandReceiptV1> {
        self.call(move |reply| Command::AppendLocal {
            operation_id,
            command_id,
            request: Box::new(request),
            reply,
        })
        .await
    }
    pub async fn enqueue_event(
        &self,
        operation_id: Uuid,
        event: Event,
    ) -> JournalResult<OutboxReceiptV1> {
        self.enqueue_events(operation_id, vec![event])
            .await?
            .into_iter()
            .next()
            .ok_or(JournalError::Corrupt)
    }
    /// Every new event is pending in one durable revision before this returns.
    /// Replayed entries return their original pending receipts, including after ACK.
    pub async fn enqueue_events(
        &self,
        operation_id: Uuid,
        events: Vec<Event>,
    ) -> JournalResult<Vec<OutboxReceiptV1>> {
        if operation_id.is_nil() || events.is_empty() {
            return Err(JournalError::InvalidInput);
        }
        if events.len() > 512 {
            return Err(JournalError::LimitExceeded);
        }
        // Bound the queued data as well as the eventual checkpoint. Structural,
        // contextual and secret checks still happen before mutation in the writer.
        if super::journal::canonical(&events)?.len() > 4 * 1024 * 1024 {
            return Err(JournalError::TooLarge);
        }
        for event in &events {
            if super::journal::canonical(event)?.len() > 120 * 1024 {
                return Err(JournalError::TooLarge);
            }
        }
        self.call(move |reply| Command::EnqueueEvents {
            operation_id,
            events,
            reply,
        })
        .await
    }
    pub async fn acknowledge_event(
        &self,
        operation_id: Uuid,
        event_id: Uuid,
        audit_seq: i64,
    ) -> JournalResult<OutboxReceiptV1> {
        self.acknowledge_events(operation_id, vec![(event_id, audit_seq)])
            .await?
            .into_iter()
            .next()
            .ok_or(JournalError::Corrupt)
    }
    pub async fn acknowledge_events(
        &self,
        operation_id: Uuid,
        acknowledgements: Vec<(Uuid, i64)>,
    ) -> JournalResult<Vec<OutboxReceiptV1>> {
        if operation_id.is_nil()
            || acknowledgements.is_empty()
            || acknowledgements
                .iter()
                .any(|(id, seq)| id.is_nil() || *seq <= 0)
        {
            return Err(JournalError::InvalidInput);
        }
        if acknowledgements.len() > 512 {
            return Err(JournalError::LimitExceeded);
        }
        self.call(move |reply| Command::AcknowledgeEvents {
            operation_id,
            acknowledgements,
            reply,
        })
        .await
    }
}

#[cfg(test)]
fn serve(journal: Journal, receiver: queue::QueueReceiver<Command>) {
    let limits = journal.status_projection_limits();
    let status = Arc::new(status_cache::StatusCache::new(limits.0, limits.1));
    let backend = Backend::Full(journal);
    let owners = Arc::new(retirement_owners::RetirementOwners::new(
        256,
        backend.clone(),
    ));
    serve_backend(backend, receiver, owners, status);
}

fn serve_backend(
    backend: Backend,
    receiver: queue::QueueReceiver<Command>,
    _retirements: Arc<retirement_owners::RetirementOwners>,
    status: Arc<status_cache::StatusCache>,
) {
    let _lifetime = retirement_owners::WriterExit(Arc::clone(&_retirements));
    let _status_lifetime = status_cache::ActorLifetime(Arc::clone(&status));
    let release_fence_issuer = EgressReleaseFenceIssuer::new();
    // At most one preparation can be live in this actor's weak registry. An
    // error retains that strong guard before replying, so another preparation
    // cannot refund or reuse an ambiguous publication's capacity. These inputs
    // contain no ClientState/sender and cannot prevent graceful queue closure.
    let mut cold_quarantine = Vec::new();
    #[cfg(test)]
    let mut advance_reply_barrier: Option<ArmedAdvanceReplyBarrier> = None;
    while let Ok(command) = receiver.recv() {
        match command {
            Command::CompleteColdAudit { mut input, reply } => {
                let result = match &backend {
                    Backend::Stops(journal) => input.apply(journal),
                    Backend::Full(_) => {
                        // No publication was attempted on this rejected route.
                        let _ = respond(
                            &backend,
                            &status,
                            reply,
                            Err(JournalError::InvalidInput),
                            status_cache::Update::None,
                            false,
                        );
                        continue;
                    }
                };
                if result.is_err() {
                    // Quarantine precedes error delivery, including when the
                    // reply receiver has disappeared. Cancel remains admitted
                    // on its ordinary path. Recovery is confirmation-only.
                    cold_quarantine.push(input);
                }
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::RecoverColdAudit {
                operation_id,
                reply,
            } => {
                if operation_id.is_nil() {
                    let _ = respond(
                        &backend,
                        &status,
                        reply,
                        Err(JournalError::InvalidInput),
                        status_cache::Update::None,
                        false,
                    );
                    continue;
                }
                let result = match &backend {
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                    Backend::Stops(journal) => {
                        if let Some(index) = cold_quarantine
                            .iter()
                            .position(|input| input.operation_id() == operation_id)
                        {
                            match cold_quarantine[index].confirm(journal) {
                                Ok(confirmed) => {
                                    // Only a proved exact sealed target may
                                    // release its original logical reserve.
                                    // The backend still owns the same lease.
                                    drop(cold_quarantine.remove(index));
                                    Ok(Some(confirmed))
                                }
                                Err(error) => Err(error),
                            }
                        } else {
                            Ok(None)
                        }
                    }
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::PrepareColdAudit {
                operation_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Stops(journal) => {
                        super::journal::recovery::cold_audit::prepare(journal, operation_id)
                    }
                    // A private misroute is still denied; neither a facade nor
                    // descriptive facts can convert a Full actor into Stops.
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            #[cfg(test)]
            Command::TestAdvanceReplyBarrier { barrier, reply } => {
                assert!(
                    advance_reply_barrier.is_none(),
                    "one pending actor reply barrier"
                );
                advance_reply_barrier = Some(barrier);
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    Ok(()),
                    status_cache::Update::None,
                    false,
                );
            }
            #[cfg(test)]
            Command::TestPause {
                release,
                active,
                reply,
            } => {
                active.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    Ok(()),
                    status_cache::Update::None,
                    false,
                );
                // Fail-safe bound belongs only to the test seam; no productive
                // queue, RPC, Arm, or journal timeout is changed.
                let _ = release.recv_timeout(Duration::from_secs(10));
                active.store(false, std::sync::atomic::Ordering::SeqCst);
            }
            Command::PendingRetirementEvents {
                operation_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => {
                        StopJournal::from_full(journal).pending_retirement_events(operation_id)
                    }
                    Backend::Stops(journal) => journal.pending_retirement_events(operation_id),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::AcknowledgeRetirementEvents {
                operation_id,
                acknowledgements,
                reply,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => StopJournal::from_full(journal)
                        .acknowledge_retirement_events(operation_id, acknowledgements),
                    Backend::Stops(journal) => {
                        journal.acknowledge_retirement_events(operation_id, acknowledgements)
                    }
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::BeginUnusedRetirement { owner, reply } => {
                let result = owner.process(|input| retirement::process_begin(&backend, input));
                #[cfg(test)]
                _retirements.reply_boundary_for_test(
                    retirement_owners::OwnerPhase::Begin,
                    false,
                    None,
                );
                let _sent = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                )
                .is_ok();
                #[cfg(test)]
                _retirements.reply_boundary_for_test(
                    retirement_owners::OwnerPhase::Begin,
                    true,
                    Some(_sent),
                );
            }
            Command::BeginObservedTerminal {
                operation_id,
                witness,
                intention_id,
                final_id,
                reply,
            } => {
                let result = retirement::process_begin_observed_terminal(
                    &backend,
                    operation_id,
                    *witness,
                    intention_id,
                    final_id,
                );
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::AuthorizeUnusedRetirement { owner, reply } => {
                let result = owner.process(|input| retirement::process_authorize(&backend, input));
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::AuthorizePendingObservedTerminal {
                operation_id,
                witness,
                reply,
            } => {
                let result = retirement::process_authorize_pending_observed_terminal(
                    &backend,
                    operation_id,
                    *witness,
                );
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::BindFull3 {
                operation_id,
                expected,
                binding,
                reply,
            } => {
                let result = backend.full().and_then(|journal| {
                    journal.bind_full3_registration(operation_id, expected, *binding)
                });
                let update = result
                    .as_ref()
                    .map_or(status_cache::Update::None, |receipt| {
                        status_cache::Update::Head {
                            operation: operation_id,
                            head: receipt.head().clone(),
                        }
                    });
                let _ = respond(&backend, &status, reply, result, update, true);
            }
            Command::FinalizeRetirement { owner, reply } => {
                let result = owner.process(|input| retirement::process_final(&backend, input));
                #[cfg(test)]
                _retirements.reply_boundary_for_test(
                    retirement_owners::OwnerPhase::Final,
                    false,
                    None,
                );
                let _sent = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                )
                .is_ok();
                #[cfg(test)]
                _retirements.reply_boundary_for_test(
                    retirement_owners::OwnerPhase::Final,
                    true,
                    Some(_sent),
                );
            }
            Command::Reserve {
                operation_id,
                submit,
                mode,
                reply,
            } => {
                let result = backend
                    .full()
                    .and_then(|journal| journal.reserve_with_mode(operation_id, &submit, mode));
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    true,
                );
            }
            Command::Reject { input, reply } => {
                let result = backend.full().and_then(|journal| {
                    let (ticket, phase, code) = input.into_parts();
                    journal.reject(ticket, phase, code)
                });
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    true,
                );
            }
            Command::AcceptPrepared { input, reply } => {
                let result = backend.full().and_then(|journal| {
                    let (ticket, prepared) = input.into_parts();
                    prepared.initial_checkpoint().and_then(|initial| {
                        journal.accept_with_launch_profile(
                            ticket,
                            prepared.intent(),
                            prepared.binding_inputs(),
                            &initial,
                            prepared.launch_selection(),
                        )
                    })
                });
                let update = result
                    .as_ref()
                    .map_or(status_cache::Update::None, status_from_job);
                let _ = respond(&backend, &status, reply, result, update, true);
            }
            Command::FenceEgressReleaseHead {
                operation_id,
                expected,
                intent,
                reply,
            } => {
                let result = backend.full().and_then(|journal| {
                    journal.fence_egress_release_head(
                        operation_id,
                        &expected,
                        &intent,
                        &release_fence_issuer,
                    )
                });
                // Conflict here can be a normal head mismatch. Only strict
                // journal failures invalidate the diagnostic projection.
                let strict_failed = backend.full().is_ok_and(Journal::status_projection_failed);
                let _ = status.reply(
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                    strict_failed,
                );
            }
            Command::Load {
                operation_id,
                reply,
            } => {
                #[cfg(test)]
                use super::journal::cost_measurement::{self, WriterKind};
                #[cfg(test)]
                let cost = backend.full().ok().and_then(|journal| {
                    cost_measurement::actor(journal, WriterKind::Load, operation_id)
                });
                let result = backend
                    .full()
                    .and_then(|journal| journal.load(operation_id));
                #[cfg(test)]
                if let Some(cost) = cost {
                    cost.reply_ready(result.is_ok());
                }
                let update = result
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .map_or(status_cache::Update::None, status_from_job);
                let _ = respond(&backend, &status, reply, result, update, false);
            }
            Command::Status {
                operation_id,
                reply,
            }
            | Command::ReadResult {
                operation_id,
                reply,
            } => {
                #[cfg(test)]
                use super::journal::cost_measurement::{self, WriterKind};
                #[cfg(test)]
                let cost = backend.full().ok().and_then(|journal| {
                    cost_measurement::actor(journal, WriterKind::Status, operation_id)
                });
                let result = backend
                    .full()
                    .and_then(|journal| journal.status(operation_id));
                #[cfg(test)]
                if let Some(cost) = cost {
                    cost.reply_ready(result.is_ok());
                }
                let update = result.as_ref().ok().and_then(Option::as_ref).map_or(
                    status_cache::Update::None,
                    |value| {
                        status_cache::Update::Replace(
                            super::journal::status_projection::LastConfirmedStatus::from_status(
                                operation_id,
                                value,
                            ),
                        )
                    },
                );
                let _ = respond(&backend, &status, reply, result, update, false);
            }
            Command::List {
                after,
                limit,
                reply,
            } => {
                let result = backend
                    .full()
                    .and_then(|journal| journal.list(after, limit));
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::AdvanceLifecycle {
                operation_id,
                expected,
                next,
                publication_attempted,
                reply,
            } => {
                #[cfg(test)]
                let trace = advance_reply_barrier
                    .as_ref()
                    .and_then(|barrier| barrier.trace.as_ref())
                    .filter(|trace| trace.matches(operation_id, &expected, &next))
                    .cloned();
                #[cfg(test)]
                let barrier_applies = advance_reply_barrier
                    .as_ref()
                    .is_some_and(|barrier| barrier.applies(&next, trace.is_some()));
                #[cfg(test)]
                let durable_observer = trace.as_ref().map(|trace| {
                    let _ = trace.taken.set(Instant::now());
                    super::journal::CurrentDurableObserver::install(Arc::clone(&trace.durable))
                });
                #[cfg(test)]
                if barrier_applies
                    && advance_reply_barrier
                        .as_ref()
                        .is_some_and(|barrier| barrier.fail_before_ack)
                {
                    super::journal::fail_next_cold_ack_for_test();
                }
                #[cfg(test)]
                if barrier_applies
                    && advance_reply_barrier
                        .as_ref()
                        .is_some_and(|barrier| barrier.fail_before_publication)
                {
                    super::journal::fail_next_publication_for_test();
                }
                let result = backend
                    .full()
                    .and_then(|journal| match publication_attempted {
                        Some(attempted) => journal.advance_lifecycle_observing_publication(
                            operation_id,
                            expected,
                            &next,
                            || attempted.store(true, Ordering::Release),
                        ),
                        None => advance_lifecycle(journal, operation_id, expected, &next),
                    });
                #[cfg(test)]
                {
                    drop(durable_observer);
                    if let Some(trace) = &trace {
                        let _ = trace
                            .returned
                            .set((Instant::now(), result.as_ref().err().copied()));
                    }
                    if let Some(barrier) = advance_reply_barrier.take_if(|_| barrier_applies) {
                        // After the actual Journal call, without any filesystem
                        // mutex held.
                        barrier.wait_for_release(trace.as_deref());
                    }
                }
                let update = result
                    .as_ref()
                    .map_or(status_cache::Update::None, |receipt| {
                        status_cache::Update::Lifecycle {
                            operation: operation_id,
                            head: receipt.head().clone(),
                            next: &next,
                        }
                    });
                #[cfg(not(test))]
                let _ = respond(&backend, &status, reply, result, update, true);
                #[cfg(test)]
                {
                    let outcome = respond(&backend, &status, reply, result, update, true);
                    if let Some(trace) = &trace {
                        let _ = trace.reply_returned.set((Instant::now(), outcome.is_ok()));
                    }
                }
            }
            Command::AppendLocal {
                operation_id,
                command_id,
                request,
                reply,
            } => {
                let result = backend.full().and_then(|journal| {
                    append_command(journal, operation_id, command_id, request.as_ref().clone())
                });
                let update = result
                    .as_ref()
                    .map_or(status_cache::Update::None, |receipt| {
                        status_cache::Update::Local {
                            operation: operation_id,
                            head: receipt.head().clone(),
                            request: &request,
                        }
                    });
                let _ = respond(&backend, &status, reply, result, update, true);
            }
            Command::CancelStopProjection {
                operation_id,
                command_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => StopJournal::from_full(journal)
                        .cancel_stop_projection(operation_id, command_id),
                    Backend::Stops(journal) => {
                        journal.cancel_stop_projection(operation_id, command_id)
                    }
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::LegacyWorkerTerminalEvidence {
                operation_id,
                command_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => StopJournal::from_full(journal)
                        .legacy_worker_terminal_evidence(operation_id, command_id),
                    Backend::Stops(journal) => {
                        journal.legacy_worker_terminal_evidence(operation_id, command_id)
                    }
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::LegacyWorkerTerminalObservation {
                operation_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Stops(journal) => {
                        journal.legacy_worker_terminal_observation(operation_id)
                    }
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::ReadConfirmedLegacyWorkerTerminalObservation {
                operation_id,
                expected,
                reply,
            } => {
                let (scope, ancestor) = *expected;
                let result = match &backend {
                    Backend::Stops(journal) => journal
                        .confirmed_legacy_worker_terminal_observation(
                            operation_id,
                            &scope,
                            &ancestor,
                        ),
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::ReadLegacyWorkerTerminalRecoveryState {
                operation_id,
                expected,
                reply,
            } => {
                let (scope, ancestor) = *expected;
                let result = match &backend {
                    Backend::Stops(journal) => journal.legacy_worker_terminal_recovery_state(
                        operation_id,
                        &scope,
                        &ancestor,
                    ),
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::ReserveLegacyWorkerTerminalObservation {
                input,
                publication_attempted,
                reply,
            } => {
                let (evidence, request) = *input;
                let result = match &backend {
                    Backend::Stops(journal) => journal.reserve_legacy_worker_terminal_observation(
                        &evidence,
                        request,
                        || publication_attempted.store(true, Ordering::Release),
                    ),
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::ConfirmLegacyWorkerTerminalObservation {
                input,
                publication_attempted,
                reply,
            } => {
                let (pending, response) = *input;
                let result = match &backend {
                    Backend::Stops(journal) => journal.confirm_legacy_worker_terminal_observation(
                        &pending,
                        response,
                        || publication_attempted.store(true, Ordering::Release),
                    ),
                    Backend::Full(_) => Err(JournalError::InvalidInput),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::AppendCancel { input, reply } => {
                let result =
                    match &backend {
                        Backend::Full(journal) => StopJournal::from_full(journal)
                            .append_cancel_from(input.operation_id, input.command_id, input.origin),
                        Backend::Stops(journal) => journal.append_cancel_from(
                            input.operation_id,
                            input.command_id,
                            input.origin,
                        ),
                    };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::Clear,
                    true,
                );
            }
            Command::RecoveryStatus {
                operation_id,
                reply,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => {
                        StopJournal::from_full(journal).recovery_status(operation_id)
                    }
                    Backend::Stops(journal) => journal.recovery_status(operation_id),
                };
                let _ = respond(
                    &backend,
                    &status,
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                );
            }
            Command::RecoveryInventory {
                after,
                limit,
                reply,
                permit,
            } => {
                let result = match &backend {
                    Backend::Full(journal) => {
                        StopJournal::from_full(journal).recovery_inventory(after, limit)
                    }
                    Backend::Stops(journal) => journal.recovery_inventory(after, limit),
                };
                let invalid_inventory = result.as_ref().is_ok_and(|page| {
                    page.issues_truncated()
                        || page
                            .issues()
                            .iter()
                            .any(|issue| issue.error() != JournalError::Interrupted)
                });
                // Keep a useful bounded STOP reply even when the findings
                // invalidate the retained view. Coverage-only Interrupted
                // keeps the last confirmed view.
                let failed = invalid_inventory || must_invalidate_status(&backend, &result, false);
                let _ = status.reply_before_send(
                    reply,
                    result,
                    status_cache::Update::None,
                    false,
                    failed,
                    || drop(permit),
                );
            }
            Command::EnqueueEvents {
                operation_id,
                events,
                reply,
            } => {
                let result = backend
                    .full()
                    .and_then(|journal| enqueue_events(journal, operation_id, events));
                let update = head_update(operation_id, result.as_deref().ok());
                let _ = respond(&backend, &status, reply, result, update, true);
            }
            Command::AcknowledgeEvents {
                operation_id,
                acknowledgements,
                reply,
            } => {
                let result = backend.full().and_then(|journal| {
                    acknowledge_events(journal, operation_id, acknowledgements)
                });
                let update = head_update(operation_id, result.as_deref().ok());
                let _ = respond(&backend, &status, reply, result, update, true);
            }
        }
    }
}

fn status_from_job(job: &AcceptedJobV1) -> status_cache::Update<'static> {
    status_cache::Update::Replace(
        super::journal::status_projection::LastConfirmedStatus::from_accepted(job),
    )
}
fn head_update(
    operation: Uuid,
    receipts: Option<&[OutboxReceiptV1]>,
) -> status_cache::Update<'static> {
    receipts
        .and_then(|receipts| {
            receipts
                .iter()
                .max_by_key(|receipt| receipt.head().revision())
        })
        .map_or(status_cache::Update::None, |receipt| {
            status_cache::Update::Head {
                operation,
                head: receipt.head().clone(),
            }
        })
}
fn respond<T>(
    backend: &Backend,
    status: &status_cache::StatusCache,
    reply: Reply<T>,
    result: JournalResult<T>,
    update: status_cache::Update<'_>,
    mutation: bool,
) -> Result<(), JournalResult<T>> {
    let failed = must_invalidate_status(backend, &result, mutation);
    status.reply(reply, result, update, mutation, failed)
}

fn must_invalidate_status<T>(backend: &Backend, result: &JournalResult<T>, mutation: bool) -> bool {
    backend.full().is_ok_and(Journal::status_projection_failed)
        || (!mutation
            && matches!(result, Err(error) if !matches!(error, JournalError::InvalidInput | JournalError::Busy | JournalError::Interrupted)))
}

fn append_command(
    journal: &Journal,
    operation_id: Uuid,
    command_id: Uuid,
    request: LocalCommandRequestV1,
) -> JournalResult<LocalCommandReceiptV1> {
    if operation_id.is_nil() || command_id.is_nil() {
        return Err(JournalError::InvalidInput);
    }
    let job = journal
        .load(operation_id)?
        .ok_or(JournalError::InvalidInput)?;
    let command = LocalCommandV1::new(operation_id, job.intent_hash(), command_id, request)?;
    let mut commands = job
        .broker_checkpoint_v3()
        .map_or_else(Vec::new, |value| value.commands().to_vec());
    if let Some(existing) = commands
        .iter()
        .find(|existing| existing.command_id() == command_id)
    {
        if existing.input_hash() != command.input_hash() {
            return Err(JournalError::Conflict);
        }
        return journal
            .command_receipt(operation_id, command_id)?
            .ok_or(JournalError::Corrupt);
    }
    let broker = match job.broker_checkpoint_v2() {
        Some(value) => value.clone(),
        None => BrokerCheckpointV2::new(
            job.checkpoint().clone(),
            SupervisionCheckpointV1::new(
                job.scope().control_namespace_uuid(),
                Vec::new(),
                Vec::new(),
            )?,
        )?,
    };
    commands.push(command);
    let next = BrokerCheckpointV3::new(broker, commands)?;
    advance_lifecycle(journal, operation_id, job.head().clone(), &next)?;
    journal
        .command_receipt(operation_id, command_id)?
        .ok_or(JournalError::Corrupt)
}

fn advance_lifecycle(
    journal: &Journal,
    operation_id: Uuid,
    expected: RevisionRefV1,
    next: &BrokerCheckpointV3,
) -> JournalResult<CheckpointReceiptV1> {
    journal.advance_lifecycle_preserving_outbox(operation_id, expected, next)
}

fn lifecycle(job: &AcceptedJobV1) -> JournalResult<BrokerCheckpointV3> {
    if let Some(current) = job.broker_checkpoint_v3() {
        return Ok(current.clone());
    }
    let broker = match job.broker_checkpoint_v2() {
        Some(value) => value.clone(),
        None => BrokerCheckpointV2::new(
            job.checkpoint().clone(),
            SupervisionCheckpointV1::new(
                job.scope().control_namespace_uuid(),
                Vec::new(),
                Vec::new(),
            )?,
        )?,
    };
    BrokerCheckpointV3::new(broker, Vec::new())
}

fn receipts(
    job: &AcceptedJobV1,
    states: &[(Uuid, Option<i64>)],
) -> JournalResult<Vec<OutboxReceiptV1>> {
    states
        .iter()
        .map(|(id, seq)| {
            job.outbox_receipt(*id, *seq)
                .cloned()
                .ok_or(JournalError::Corrupt)
        })
        .collect()
}

fn enqueue_events(
    journal: &Journal,
    operation_id: Uuid,
    events: Vec<Event>,
) -> JournalResult<Vec<OutboxReceiptV1>> {
    let mut job = journal
        .load(operation_id)?
        .ok_or(JournalError::InvalidInput)?;
    let mut next = job
        .broker_checkpoint_v4()
        .map_or_else(Vec::new, |value| value.events().to_vec());
    let mut states = Vec::with_capacity(events.len());
    let mut ids = HashSet::new();
    let mut changed = false;
    for event in events {
        let entry = OutboxEventV1::new(operation_id, job.intent_hash(), event)?;
        let id = entry.event_id();
        if !ids.insert(id) {
            return Err(JournalError::Conflict);
        }
        if let Some(existing) = next.iter().find(|existing| existing.event_id() == id) {
            if existing.input_hash() != entry.input_hash()
                || super::journal::canonical(existing.event())?
                    != super::journal::canonical(entry.event())?
            {
                return Err(JournalError::Conflict);
            }
        } else {
            next.push(entry);
            changed = true;
        }
        states.push((id, None));
    }
    if changed {
        let next = BrokerCheckpointV4::new(lifecycle(&job)?, next)?;
        journal.advance_outbox(operation_id, job.head().clone(), &next)?;
        job = journal.load(operation_id)?.ok_or(JournalError::Corrupt)?;
    }
    receipts(&job, &states)
}

fn acknowledge_events(
    journal: &Journal,
    operation_id: Uuid,
    acknowledgements: Vec<(Uuid, i64)>,
) -> JournalResult<Vec<OutboxReceiptV1>> {
    let mut job = journal
        .load(operation_id)?
        .ok_or(JournalError::InvalidInput)?;
    let current = job
        .broker_checkpoint_v4()
        .ok_or(JournalError::InvalidInput)?;
    let mut next = current.events().to_vec();
    let mut states = Vec::with_capacity(acknowledgements.len());
    let mut ids = HashSet::new();
    let mut changed = false;
    for (id, seq) in acknowledgements {
        if !ids.insert(id) {
            return Err(JournalError::Conflict);
        }
        let entry = next
            .iter_mut()
            .find(|entry| entry.event_id() == id)
            .ok_or(JournalError::InvalidInput)?;
        changed |= entry.audit_seq().is_none();
        *entry = entry.acknowledged(seq)?;
        states.push((id, Some(seq)));
    }
    if changed {
        let next = BrokerCheckpointV4::new(current.lifecycle().clone(), next)?;
        journal.advance_outbox(operation_id, job.head().clone(), &next)?;
        job = journal.load(operation_id)?.ok_or(JournalError::Corrupt)?;
    }
    receipts(&job, &states)
}

#[cfg(all(test, unix))]
#[path = "writer_inventory_tests.rs"]
mod inventory_tests;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "writer/legacy_worker_terminal_tests.rs"]
mod legacy_worker_terminal_tests;

#[cfg(all(test, unix))]
#[path = "writer_cancel_origin_tests.rs"]
mod cancel_origin_tests;
#[cfg(all(test, unix))]
#[path = "writer_status_projection_tests.rs"]
mod status_projection_tests;

#[cfg(all(test, unix))]
#[path = "writer_checkpoint_heads_tests.rs"]
mod checkpoint_heads_tests;

#[cfg(all(test, unix))]
#[path = "writer_egress_release_fence_tests.rs"]
mod egress_release_fence_tests;

#[cfg(all(test, unix))]
#[path = "writer_retirement_cold_tests.rs"]
mod retirement_cold_tests;
#[cfg(all(test, unix))]
#[path = "writer_retirement_live_tests.rs"]
mod retirement_live_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::control_fs::Directory;
    use std::os::unix::fs::PermissionsExt;
    use tokio::sync::oneshot;

    #[test]
    fn egress_release_witness_rejects_expiry_and_disconnection() {
        use crate::{
            control::egress_decision::{
                EgressBindingV1, EgressChannelOpeningDispositionV1, EgressReceiptV1,
            },
            egress::ids::{DigestV1, IdV1},
        };

        for (disconnect, hold_limit, expected) in [
            (false, Duration::ZERO, "Writer release barrier expired"),
            (
                true,
                Duration::from_secs(1),
                "Writer release barrier disconnected",
            ),
        ] {
            let trace = Arc::new(AdvanceTrace::new(
                Uuid::new_v4(),
                RevisionRefV1::new(1, &"a".repeat(64)).unwrap(),
                AdvanceTraceInput::EgressRelease(Box::new(EgressReleaseTrace {
                    opening: EgressChannelOpeningReceiptV1 {
                        version: 1,
                        observation_id: IdV1::random(),
                        binding: EgressBindingV1 {
                            session_id: IdV1::random().as_str().to_owned(),
                            worker_id: IdV1::random().as_str().to_owned(),
                            attempt_id: IdV1::random().as_str().to_owned(),
                            channel_id: IdV1::random(),
                            epoch: 1,
                            context_digest: DigestV1::of(b"release barrier fixture"),
                        },
                        disposition: EgressChannelOpeningDispositionV1::Fresh,
                        receipt: EgressReceiptV1 {
                            audit_seq: 2,
                            audit_hash: "b".repeat(64),
                        },
                    },
                    sent: OnceLock::new(),
                    received: OnceLock::new(),
                })),
            ));
            let (entered, observed) = oneshot::channel();
            let (release, wait) = mpsc::channel();
            let mut guard = Some(AdvanceReplyBarrier {
                entered: Some(observed),
                release: Some(release),
                trace: Some(Arc::clone(&trace)),
            });
            let barrier = ArmedAdvanceReplyBarrier {
                entered,
                release: wait,
                hold_limit,
                fail_before_ack: false,
                trace: Some(Arc::clone(&trace)),
                claim_ack_only: false,
                fail_before_publication: false,
            };
            if disconnect {
                drop(guard.take());
            }
            let durable = Instant::now();
            trace.durable.set(durable).unwrap();
            trace.returned.set((durable, None)).unwrap();
            barrier.wait_for_release(Some(&trace));
            trace.reply_returned.set((Instant::now(), true)).unwrap();
            let witness = EgressReleaseAckWitness(trace);
            assert_eq!(witness.require_explicit_release_and_ack(), Err(expected));
            drop(guard);
        }
    }

    pub(super) fn private_journal() -> (tempfile::TempDir, Journal) {
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = Directory::open_existing(&root.path().canonicalize().unwrap()).unwrap();
        let scope = JournalScopeV1::new(
            Uuid::from_u128(0x11111111111141118111111111111111),
            "tenant-writer-ownership-test",
            "http://127.0.0.1:8787",
            Uuid::from_u128(0x22222222222242228222222222222222),
            "writer_test",
        )
        .unwrap();
        let journal = Journal::open(
            &directory,
            scope,
            &super::super::journal::FsExclusions::new(),
            super::super::journal::JournalLimitsV1::default(),
            super::super::journal::ControlSecrets::new(Vec::new()).unwrap(),
        )
        .unwrap();
        (root, journal)
    }

    pub(super) fn paused_client(
        journal: &Journal,
        capacity: usize,
        timeout: Duration,
    ) -> (WriterClient, queue::QueueReceiver<Command>) {
        let (sender, receiver) = queue::bounded(capacity).unwrap();
        (
            WriterClient(std::sync::Arc::new(ClientState {
                sender,
                scope: journal.scope().clone(),
                timeout,
                inventory_pending: Arc::new(AtomicBool::new(false)),
                retirements: Arc::new(retirement_owners::RetirementOwners::new(
                    capacity,
                    Backend::Full(journal.clone()),
                )),
                status_cache: Arc::new(status_cache::StatusCache::new(
                    journal.status_projection_limits().0,
                    journal.status_projection_limits().1,
                )),
                outstanding: Arc::new(AtomicUsize::new(0)),
            })),
            receiver,
        )
    }

    fn reserved_ticket(journal: &Journal, operation_id: Uuid, submit: &[u8]) -> ReservationTicket {
        match journal.reserve(operation_id, submit).unwrap() {
            ReserveResult::New(ticket) => ticket,
            _ => panic!("fresh operation must yield a new durable ticket"),
        }
    }

    fn check_rejection(receipt: &RejectionReceiptV1, operation_id: Uuid) {
        assert_eq!(receipt.operation_id(), operation_id);
        assert_eq!(receipt.phase(), RejectionPhaseV1::SubmissionPreparation);
        assert_eq!(receipt.code(), RejectionCodeV1::PreparationFailed);
    }

    #[tokio::test]
    async fn diagnosed_load_distinguishes_writer_failures() {
        let (_root, journal) = private_journal();
        let operation = Uuid::new_v4();
        let (paused, receiver) = paused_client(&journal, 1, Duration::from_millis(5));

        // The retained receiver has no consumer, so the first queued call
        // expires and its command still occupies the only slot.
        assert!(matches!(
            paused.load_diagnosed(operation).await,
            Err(WriterCallFailure::ReplyTimeout)
        ));
        assert!(matches!(
            paused.load_diagnosed(operation).await,
            Err(WriterCallFailure::QueueFull)
        ));
        assert!(matches!(
            paused.load(operation).await,
            Err(JournalError::Busy)
        ));
        drop(receiver);
        assert!(matches!(
            paused.load_diagnosed(operation).await,
            Err(WriterCallFailure::Unavailable)
        ));
        assert!(matches!(
            paused.load(operation).await,
            Err(JournalError::Io)
        ));
        drop(paused);

        let writer = WriterClient::start(journal, 1, Duration::from_secs(10)).unwrap();
        assert!(matches!(
            writer.load_diagnosed(Uuid::nil()).await,
            Err(WriterCallFailure::Actor(JournalError::InvalidInput))
        ));
        assert!(matches!(writer.load(operation).await, Ok(None)));
    }

    #[tokio::test]
    async fn full_queue_returns_reject_ticket_for_retry() {
        let (_root, journal) = private_journal();
        let operation_id = Uuid::from_u128(0x33333333333343338333333333333333);
        let submit = br#"{"request":"writer-backpressure-one"}"#.to_vec();
        let ticket = reserved_ticket(&journal, operation_id, &submit);
        let (writer, receiver) = paused_client(&journal, 1, Duration::from_secs(2));

        let (barrier_reply, barrier_result) = oneshot::channel();
        assert!(
            writer
                .0
                .sender
                .try_send(Command::Status {
                    operation_id: Uuid::from_u128(0x44444444444444448444444444444444),
                    reply: barrier_reply,
                })
                .is_ok()
        );

        let failure = writer
            .reject(
                ticket,
                RejectionPhaseV1::SubmissionPreparation,
                RejectionCodeV1::PreparationFailed,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.error(), JournalError::Busy);
        let input = match failure {
            CompletionFailure::NotQueued { input, .. } => input,
            CompletionFailure::Unknown { .. } => {
                panic!("a command rejected by a full queue must return its input")
            }
        };
        let (ticket, phase, code) = input.into_parts();
        assert_eq!(phase, RejectionPhaseV1::SubmissionPreparation);
        assert_eq!(code, RejectionCodeV1::PreparationFailed);

        let worker_journal = journal.clone();
        let worker = std::thread::spawn(move || serve(worker_journal, receiver));
        assert!(barrier_result.await.unwrap().unwrap().is_none());
        let receipt = writer.reject(ticket, phase, code).await.unwrap();
        check_rejection(&receipt, operation_id);

        let replay = writer.reserve(operation_id, submit).await.unwrap();
        let replayed = match replay {
            ReserveResult::Rejected(replayed) => replayed,
            _ => panic!("retry must replay the durable rejection"),
        };
        check_rejection(&replayed, operation_id);
        assert_eq!(replayed.record_hash(), receipt.record_hash());
        let status = writer.status(operation_id).await.unwrap();
        assert!(matches!(
            status,
            Some(JournalStatusV1::Rejected(ref rejected))
                if rejected.record_hash() == receipt.record_hash()
        ));

        drop(writer);
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn timed_out_queued_reject_keeps_unknown_input_and_replays_after_recovery() {
        let (_root, journal) = private_journal();
        let operation_id = Uuid::from_u128(0x55555555555545558555555555555555);
        let submit = br#"{"request":"writer-backpressure-two"}"#.to_vec();
        let ticket = reserved_ticket(&journal, operation_id, &submit);
        let (writer, receiver) = paused_client(&journal, 2, Duration::from_millis(10));

        let failure = writer
            .reject(
                ticket,
                RejectionPhaseV1::SubmissionPreparation,
                RejectionCodeV1::PreparationFailed,
            )
            .await
            .unwrap_err();
        assert_eq!(failure.error(), JournalError::Io);
        assert!(matches!(&failure, CompletionFailure::Unknown { .. }));
        assert!(failure.into_input().is_none());

        let queued = receiver
            .try_recv()
            .expect("the timed-out rejection remains owned by the queue");
        match &queued {
            Command::Reject { input, .. } => {
                assert_eq!(input.phase, RejectionPhaseV1::SubmissionPreparation);
                assert_eq!(input.code, RejectionCodeV1::PreparationFailed);
            }
            _ => panic!("the queued command must be this operation's rejection"),
        }
        assert!(writer.0.sender.try_send(queued).is_ok());

        let recovered_writer = WriterClient(std::sync::Arc::new(ClientState {
            sender: writer.0.sender.clone(),
            scope: writer.0.scope.clone(),
            timeout: Duration::from_secs(2),
            inventory_pending: Arc::clone(&writer.0.inventory_pending),
            retirements: Arc::clone(&writer.0.retirements),
            status_cache: Arc::clone(&writer.0.status_cache),
            outstanding: Arc::clone(&writer.0.outstanding),
        }));
        let worker = std::thread::spawn(move || serve(journal, receiver));

        let status = recovered_writer.status(operation_id).await.unwrap();
        let receipt = match status {
            Some(JournalStatusV1::Rejected(receipt)) => receipt,
            _ => panic!("worker recovery must finish the already queued rejection"),
        };
        check_rejection(&receipt, operation_id);
        let replay = recovered_writer
            .reserve(operation_id, submit)
            .await
            .unwrap();
        let replayed = match replay {
            ReserveResult::Rejected(replayed) => replayed,
            _ => panic!("replay after recovery must not reserve or reject twice"),
        };
        check_rejection(&replayed, operation_id);
        assert_eq!(replayed.record_hash(), receipt.record_hash());
        let page = recovered_writer.list(None, 10).await.unwrap();
        assert_eq!(page.entries().len(), 1);
        assert_eq!(page.entries()[0].operation_id(), operation_id);
        assert_eq!(
            page.entries()[0].kind(),
            super::super::journal::JournalEntryKindV1::Rejected
        );

        drop(writer);
        drop(recovered_writer);
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn stop_append_unknown_retains_queued_identity_and_replays_once() {
        use crate::{broker::intent::ExecutionIntentV1, runner::CheckpointPayloadV1};
        use serde_json::{Value, json};

        let (_root, journal) = private_journal();
        let operation_id = Uuid::from_u128(0x33333333333343338333333333333333);
        let mut plan: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/broker_intent-plan-v3.json"
        )))
        .unwrap();
        plan["version"] = json!(1);
        plan["operation_id"] = json!(operation_id.to_string());
        plan["options"]["profile"] = json!("strict");
        plan["options"]["network"] = json!("none");
        plan["options"]["provider"] = json!("generic");
        plan["options"]["argv"] = json!(["/usr/bin/id"]);
        for field in [
            "client",
            "auth_mode",
            "client_profile",
            "providers_file",
            "prompt",
            "model",
        ] {
            plan["options"].as_object_mut().unwrap().remove(field);
        }
        plan["request"]["profile"] = json!("strict");
        plan["request"]["agent_id"] = json!("generic-22222222-2222-4222-8222-222222222222");
        plan["request"]["command"]["argv"] = json!(["/usr/bin/id"]);
        plan["request"]
            .as_object_mut()
            .unwrap()
            .remove("provider_resolution");
        plan["provider_input"] = Value::Null;
        plan["provider_credential"] = Value::Null;
        let intent =
            ExecutionIntentV1::from_plan_bytes(&serde_json::to_vec(&plan).unwrap()).unwrap();
        let ticket = reserved_ticket(&journal, operation_id, br#"{"stop_queue_test":true}"#);
        let initial = CheckpointPayloadV1::initial(&intent).unwrap();
        journal
            .accept(
                ticket,
                &intent,
                super::super::journal::BindingInputs::None,
                &initial,
            )
            .unwrap();

        let first = Uuid::from_u128(0x66666666666646668666666666666666);
        let second = Uuid::from_u128(0x77777777777747778777777777777777);
        let (writer, receiver) = paused_client(&journal, 1, Duration::from_millis(10));
        let failure = writer
            .stops()
            .append_cancel(CancelInputV1::new(operation_id, first).unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(failure.error(), JournalError::Io);
        assert!(matches!(&failure, CompletionFailure::Unknown { .. }));
        assert!(failure.into_input().is_none());
        let queued = receiver
            .try_recv()
            .expect("a timed-out append remains queued");
        match &queued {
            Command::AppendCancel { input, .. } => {
                assert_eq!(input.operation_id(), operation_id);
                assert_eq!(input.command_id(), first);
            }
            _ => panic!("the queue must retain the exact cancellation input"),
        }
        assert!(writer.0.sender.try_send(queued).is_ok());
        let failure = writer
            .stops()
            .append_cancel(CancelInputV1::new(operation_id, second).unwrap())
            .await
            .err()
            .unwrap();
        assert_eq!(failure.error(), JournalError::Busy);
        assert!(matches!(&failure, CompletionFailure::NotQueued { .. }));
        let retry = failure.into_input().unwrap();
        assert_eq!(
            (retry.operation_id(), retry.command_id()),
            (operation_id, second)
        );
        assert_eq!(
            journal
                .load(operation_id)
                .unwrap()
                .unwrap()
                .head()
                .revision(),
            0
        );
        assert!(
            journal
                .command_receipt(operation_id, first)
                .unwrap()
                .is_none()
        );
        assert!(
            journal
                .command_receipt(operation_id, second)
                .unwrap()
                .is_none()
        );

        let recovered_writer = WriterClient(Arc::new(ClientState {
            sender: writer.0.sender.clone(),
            scope: writer.0.scope.clone(),
            timeout: Duration::from_secs(2),
            inventory_pending: Arc::clone(&writer.0.inventory_pending),
            retirements: Arc::clone(&writer.0.retirements),
            status_cache: Arc::clone(&writer.0.status_cache),
            outstanding: Arc::clone(&writer.0.outstanding),
        }));
        let worker_journal = journal.clone();
        let worker = std::thread::spawn(move || serve(worker_journal, receiver));
        let (reply, result) = oneshot::channel();
        let mut barrier = Command::Status {
            operation_id,
            reply,
        };
        // Infrastructure watchdog only, not a product latency requirement.
        // The ClientState timeout and the product's 10 s default are unchanged.
        let barrier_deadline = std::time::Instant::now() + Duration::from_secs(120);
        loop {
            match recovered_writer.0.sender.try_send(barrier) {
                Ok(()) => break,
                Err(mpsc::TrySendError::Full(returned)) => {
                    assert!(
                        std::time::Instant::now() < barrier_deadline,
                        "the owned fixture writer must drain before its infrastructure watchdog"
                    );
                    barrier = returned;
                    tokio::task::yield_now().await;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    panic!("the owned fixture writer disconnected before its status barrier")
                }
            }
        }
        assert!(result.await.unwrap().unwrap().is_some());
        let projection = recovered_writer
            .stops()
            .append_cancel(CancelInputV1::new(operation_id, first).unwrap())
            .await
            .unwrap();
        let receipt = projection.receipt();
        assert_eq!(receipt.command_id(), first);
        assert_eq!(receipt.head().revision(), 1);
        assert_eq!(
            journal
                .command_receipt(operation_id, first)
                .unwrap()
                .unwrap()
                .head(),
            receipt.head()
        );
        assert_eq!(
            journal
                .load(operation_id)
                .unwrap()
                .unwrap()
                .broker_checkpoint_v3()
                .unwrap()
                .commands()
                .len(),
            1
        );
        let second_projection = recovered_writer.stops().append_cancel(retry).await.unwrap();
        assert_eq!(second_projection.receipt().command_id(), second);
        assert_eq!(second_projection.receipt().head().revision(), 2);
        assert_eq!(
            journal
                .load(operation_id)
                .unwrap()
                .unwrap()
                .broker_checkpoint_v3()
                .unwrap()
                .commands()
                .len(),
            2
        );
        drop(writer);
        drop(recovered_writer);
        worker.join().unwrap();
    }
}
