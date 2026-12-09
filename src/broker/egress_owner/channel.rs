//! One broker-owned egress channel: the trusted end of a worker helper pipe.
//!
//! Order per flow: validate the requested authority, obtain a durable gateway
//! decision, then (allow only) resolve with full address validation. A fresh
//! durable permit binds one connect to the selected numeric address. No worker byte reaches upstream
//! before that. Every upstream socket is owned here; dropping a flow closes
//! it. Revocation, expiry, a lost lease, helper EOF or a protocol violation
//! close the affected sockets. The channel never reattaches an old epoch.

use super::resolve::{ResolveError, Resolver};
use crate::egress::{
    Admission, Authority,
    channel_protocol::{
        self, CommonEgressHandshakeV1, EgressFrameReader, FRAME_TIME, HANDSHAKE_TIME,
    },
    ids::{CHANNEL_CONTRACT, DigestV1, IdV1},
    protocol::{
        DirectionV1, EgressCapabilityV1, EgressChannelState, EgressMessageV1, EgressReasonV1,
        MAX_DATA_BYTES,
    },
};
use crate::{
    broker::clock::HostClock,
    control::{HostClockSampleV1, egress_decision::*},
    runtime::bootstrap_stdin::{NativeConnectGuard, NativeConnectRefusal},
};
use std::{
    collections::{HashMap, HashSet},
    future::{Future, poll_fn},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, sleep_until, timeout_at},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlError {
    /// The gateway or its durable audit could not answer.
    Unavailable,
    /// The gateway refused the request itself (binding, schema, permission).
    Refused,
}

pub(crate) type ControlFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ControlError>> + Send + 'a>>;

/// Gateway port of the egress owner. Each call is one durable exchange.
pub(crate) trait EgressControl: Send + Sync + 'static {
    fn open_channel(
        &self,
        request: EgressChannelOpeningRequestV1,
    ) -> ControlFuture<'_, EgressChannelOpeningReceiptV1>;
    fn decide(&self, request: EgressDecideRequestV1) -> ControlFuture<'_, EgressDecisionV1>;
    fn issue_connect_permit(
        &self,
        request: EgressConnectPermitRequestV1,
    ) -> ControlFuture<'_, EgressConnectPermitReceiptV1>;
    fn observe(&self, request: EgressObserveRequestV1) -> ControlFuture<'_, ()>;
    fn renew(&self, request: EgressRenewRequestV1) -> ControlFuture<'_, EgressRenewResponseV1>;
    /// Resolves when the control plane signals a live revocation for `binding`
    /// (for example via `KillSwitchCoordinator`). Returning triggers an
    /// immediate renewal check on active flows without waiting for `renew_every`.
    fn watch_revocation(&self, _binding: &EgressBindingV1) -> ControlFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// Published time bounds. Product values; tests may only shorten them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChannelTimes {
    /// A live flow without a successful renewal for this long is closed.
    pub(crate) lease: Duration,
    pub(crate) renew_every: Duration,
    /// Decision, resolution, permit and connect, inside the ledger's 10 s open time.
    pub(crate) open_budget: Duration,
    pub(crate) connect_attempt: Duration,
}
impl Default for ChannelTimes {
    fn default() -> Self {
        Self {
            lease: Duration::from_secs(5),
            renew_every: Duration::from_secs(1),
            open_budget: Duration::from_secs(8),
            connect_attempt: Duration::from_secs(3),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelExit {
    /// The helper closed its pipe (worker ended or helper killed).
    HelperClosed,
    /// HELLO/READY failed or the helper violated the protocol.
    Protocol,
    /// `egress.channel.opened` could not be recorded; no flow was admitted.
    AuditUnavailable,
    /// The opening was already durable and cannot authorize this channel.
    OpeningReplayed,
    /// The owner was asked to stop (worker terminal or broker shutdown).
    Stopped,
}
impl ChannelExit {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::HelperClosed => "helper_exit",
            Self::Protocol => "protocol",
            Self::AuditUnavailable => "audit_unavailable",
            Self::OpeningReplayed => "opening_replayed",
            Self::Stopped => "owner_exit",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalQuiescence {
    Confirmed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelAuditClosure {
    NotOpened,
    /// The fresh opening was acknowledged before STOP. Terminal audit is outstanding.
    OpeningAcknowledged,
    /// The gateway acknowledged the terminal after the prior submissions.
    Acknowledged {
        observations_lost: u64,
    },
    Unknown {
        observations_lost: u64,
        /// Submissions without proof of a durable acknowledgment.
        observations_unconfirmed: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelTermination {
    pub(crate) cause: ChannelExit,
    /// Covers the broker's local egress owners and socket handles only.
    /// Unknown blocks epoch handover pending reconciliation.
    pub(crate) local_quiescence: LocalQuiescence,
    pub(crate) audit: ChannelAuditClosure,
}

impl ChannelTermination {
    fn without_flows(cause: ChannelExit, audit: ChannelAuditClosure) -> Self {
        Self {
            cause,
            local_quiescence: LocalQuiescence::Confirmed,
            audit,
        }
    }
}

const COMMAND_SLOTS: usize = 32;
const OBSERVATION_SLOTS: usize = 8;
const LOCAL_RETIREMENT_TIME: Duration = Duration::from_secs(5);
const AUDIT_OBSERVATION_DRAIN: Duration = Duration::from_secs(4);
const AUDIT_TERMINAL_RESERVE: Duration = Duration::from_secs(1);

enum Command {
    Write(Vec<u8>),
    Credit(usize),
    ShutdownWrite,
}

struct Opened {
    stream: TcpStream,
    peer: SocketAddr,
    connected_at: Instant,
    valid_until: Instant,
    resolver: &'static str,
}

struct PendingOpen {
    socket: SocketControl,
    peer: SocketAddr,
    connected_at: Instant,
    resolver: &'static str,
}

struct SocketControl {
    authority: Arc<watch::Sender<SocketAuthority>>,
    commands: mpsc::Sender<Command>,
    closed: oneshot::Receiver<SocketClosure>,
    valid_until: Instant,
}

type ObservedStop = (Instant, EgressCloseReasonV1);

#[derive(Clone, Copy, Default)]
struct SocketAuthority {
    lease_until: Option<Instant>,
    stop: Option<ObservedStop>,
}

impl SocketAuthority {
    fn deadline(self, valid_until: Instant) -> (Instant, EgressCloseReasonV1) {
        match self.lease_until {
            Some(lease) if lease < valid_until => (lease, EgressCloseReasonV1::LeaseLost),
            _ => (valid_until, EgressCloseReasonV1::Expired),
        }
    }

    fn loss(self, valid_until: Instant, now: Instant) -> Option<EgressCloseReasonV1> {
        let (deadline, expiry) = self.deadline(valid_until);
        if let Some((at, reason)) = self.stop
            && at < deadline
        {
            return Some(reason);
        }
        (now >= deadline).then_some(expiry)
    }
}

#[derive(Default)]
struct SocketTraffic {
    bytes_up: u64,
    bytes_down: u64,
}

struct SocketClosure {
    at: Instant,
    reason: EgressCloseReasonV1,
    traffic: SocketTraffic,
}

struct ClosingFlow {
    flow_id: u64,
    decision_id: IdV1,
    connected_at: Instant,
    closed: oneshot::Receiver<SocketClosure>,
}

struct OpeningHandle {
    owner: OpeningOwner,
    outcome: oneshot::Receiver<OpeningOutcome>,
}

struct OpeningOutcome {
    result: Result<PendingOpen, Refusal>,
    socket_unobserved: bool,
}

struct OpeningOwner(watch::Sender<Option<ObservedStop>>);

impl OpeningOwner {
    fn new() -> (Self, watch::Receiver<Option<ObservedStop>>) {
        let (sender, receiver) = watch::channel(None);
        (Self(sender), receiver)
    }

    fn retire(&self, reason: EgressCloseReasonV1) {
        self.0.send_if_modified(|stop| {
            if stop.is_some() {
                return false;
            }
            *stop = Some((Instant::now(), reason));
            true
        });
    }
}

impl Drop for OpeningOwner {
    fn drop(&mut self) {
        self.retire(EgressCloseReasonV1::OwnerExit);
    }
}

pub(crate) struct ChannelStop(watch::Sender<ChannelStopState>);

pub(crate) struct ChannelStopState(bool);

impl ChannelStop {
    pub(crate) fn new() -> (Self, watch::Receiver<ChannelStopState>) {
        let (sender, receiver) = watch::channel(ChannelStopState(false));
        (Self(sender), receiver)
    }

    pub(crate) fn stop(&self) {
        self.0.send_replace(ChannelStopState(true));
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.0.borrow().0
    }
}

impl Drop for ChannelStop {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn wait_for_channel_stop(stop: &mut watch::Receiver<ChannelStopState>) {
    if !stop.borrow().0 {
        // Loss of the stop owner also invalidates the channel.
        let _ = stop.changed().await;
    }
}

struct OpeningLifetime {
    owner: watch::Receiver<Option<ObservedStop>>,
    stop: watch::Receiver<ChannelStopState>,
    authorization: Arc<dyn NativeConnectGuard>,
}

impl OpeningLifetime {
    fn loss(&self) -> Option<ObservedStop> {
        let retired = *self.owner.borrow();
        retired.or_else(|| {
            (self.owner.has_changed().is_err()
                || self.stop.borrow().0
                || !matches!(self.stop.has_changed(), Ok(false)))
            .then(|| (Instant::now(), EgressCloseReasonV1::OwnerExit))
        })
    }

    fn poll_connect<T>(
        &self,
        deadline: Instant,
        poll: impl FnOnce(&HostClockSampleV1) -> Poll<T>,
    ) -> Result<Option<Poll<T>>, NativeConnectRefusal> {
        // Channel-local STOP and retirement publish directly to these watches.
        // Take these snapshots before the final native sample and retain both
        // through the poll. The native guard then arbitrates the worker slot.
        let stop = self.stop.borrow();
        let owner = self.owner.borrow();
        if stop.0
            || owner.is_some()
            || !matches!(self.stop.has_changed(), Ok(false))
            || !matches!(self.owner.has_changed(), Ok(false))
        {
            return Ok(None);
        }
        let mut poll = Some(poll);
        let mut result = None;
        self.authorization.with_current(&mut |sample| {
            if Instant::now() < deadline
                && let Some(poll) = poll.take()
            {
                result = Some(poll(sample));
            }
        })?;
        Ok(result)
    }

    async fn cancelled(&self) {
        if self.loss().is_none() {
            let mut owner = self.owner.clone();
            let mut stop = self.stop.clone();
            tokio::select! {
                _ = owner.changed() => {},
                _ = stop.changed() => {},
            }
        }
    }
}

#[derive(Default)]
struct ConnectProgress {
    pending: bool,
    unobserved: bool,
}

impl ConnectProgress {
    /// None means the local socket could not be created before connect.
    fn complete<T>(&mut self, result: Option<std::io::Result<T>>) -> Option<T> {
        self.pending = false;
        match result? {
            Ok(socket) => Some(socket),
            Err(_) => {
                // The runtime can fail while observing a connect already issued.
                self.unobserved = true;
                None
            }
        }
    }
}

enum RetiredFlow {
    Socket(ClosingFlow),
    Opening {
        flow_id: u64,
        decision_id: IdV1,
        reason: EgressCloseReasonV1,
        outcome: oneshot::Receiver<OpeningOutcome>,
    },
}

#[derive(Clone, Copy)]
enum TerminalFrame {
    Reset(EgressReasonV1),
    Rejected(EgressReasonV1),
}

impl TerminalFrame {
    fn message(self, flow_id: u64, confirmed: Option<EgressCloseReasonV1>) -> EgressMessageV1 {
        let reason =
            |fallback| confirmed.map_or(fallback, |reason| wire_close_reason(reason, fallback));
        match self {
            Self::Reset(fallback) => EgressMessageV1::Reset {
                flow_id,
                reason: reason(fallback),
            },
            Self::Rejected(fallback) => EgressMessageV1::Rejected {
                flow_id,
                reason: reason(fallback),
            },
        }
    }
}

struct SocketLifetime {
    valid_until: Instant,
    opening: Option<OpeningLifetime>,
}

impl Opened {
    fn start_pump(
        self,
        flow_id: u64,
        events: mpsc::Sender<Event>,
        opening: OpeningLifetime,
    ) -> PendingOpen {
        let Self {
            stream,
            peer,
            connected_at,
            valid_until,
            resolver,
        } = self;
        // The socket owner runs independently of the frame writer and event
        // queue. No data can move until the channel owner sends commands.
        PendingOpen {
            socket: SocketControl::spawn(flow_id, stream, events, valid_until, Some(opening)),
            peer,
            connected_at,
            resolver,
        }
    }
}

impl PendingOpen {
    fn available(&self) -> bool {
        Instant::now() < self.socket.valid_until && !self.socket.commands.is_closed()
    }
}

impl SocketControl {
    fn spawn<IO>(
        flow_id: u64,
        stream: IO,
        events: mpsc::Sender<Event>,
        valid_until: Instant,
        opening: Option<OpeningLifetime>,
    ) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (commands, receiver) = mpsc::channel(COMMAND_SLOTS);
        let (authority, updates) = watch::channel(SocketAuthority::default());
        let (closed_sender, closed) = oneshot::channel();
        tokio::spawn(drive_socket(
            flow_id,
            stream,
            receiver,
            events,
            SocketLifetime {
                valid_until,
                opening,
            },
            updates,
            closed_sender,
        ));
        Self {
            authority: Arc::new(authority),
            commands,
            closed,
            valid_until,
        }
    }

    fn arm_lease(&self, lease_until: Instant) -> bool {
        Instant::now() < self.valid_until
            && self
                .authority
                .send(SocketAuthority {
                    lease_until: Some(lease_until),
                    stop: None,
                })
                .is_ok()
    }

    fn renew_lease(&self, lease_until: Instant) {
        self.authority.send_if_modified(|state| {
            let now = Instant::now();
            if now < self.valid_until
                && state.stop.is_none()
                && state
                    .lease_until
                    .is_some_and(|prior| now < prior && prior < lease_until)
            {
                state.lease_until = Some(lease_until);
                return true;
            }
            false
        });
    }

    fn active_io_deadline(&self) -> Option<Instant> {
        let state = *self.authority.borrow();
        state.lease_until?;
        if self.commands.is_closed() || state.loss(self.valid_until, Instant::now()).is_some() {
            return None;
        }
        Some(state.deadline(self.valid_until).0)
    }

    fn stop(
        self,
        flow_id: u64,
        decision_id: IdV1,
        connected_at: Instant,
        reason: EgressCloseReasonV1,
    ) -> ClosingFlow {
        let at = Instant::now();
        signal_loss(&self.authority, at, reason);
        ClosingFlow {
            flow_id,
            decision_id,
            connected_at,
            closed: self.closed,
        }
    }
}

fn signal_loss(
    authority: &watch::Sender<SocketAuthority>,
    observed_at: Instant,
    reason: EgressCloseReasonV1,
) {
    authority.send_if_modified(|state| {
        if state.stop.is_some() {
            return false;
        }
        state.stop = Some((observed_at, reason));
        true
    });
}

struct Refusal {
    reason: EgressReasonV1,
    /// Present when a durable allow preceded a resolution/connect failure.
    failure: Option<(&'static str, &'static str)>,
}

enum RenewOutcome {
    Answered(EgressRenewResponseV1),
    /// The control plane authoritatively refused renewal (HTTP 4xx, e.g. revoked/forbidden).
    Refused,
    /// Transient transport/server unavailability or malformed reply: keep bounded lease expiry.
    Unavailable,
}

enum Event {
    Opened {
        flow_id: u64,
        decision_id: IdV1,
    },
    Upstream {
        flow_id: u64,
        data: Vec<u8>,
    },
    UpstreamEof {
        flow_id: u64,
    },
    SocketClosed {
        flow_id: u64,
        reason: EgressCloseReasonV1,
    },
    Written {
        flow_id: u64,
        bytes: usize,
    },
    Renewed {
        sent: Instant,
        decisions: Vec<IdV1>,
        outcome: RenewOutcome,
    },
}

struct Flow {
    decision_id: IdV1,
    opening: Option<OpeningHandle>,
    socket: Option<SocketControl>,
    started: Instant,
    worker_closed: bool,
    upstream_closed: bool,
    in_flight_up: usize,
}

impl Flow {
    fn stop(self, flow_id: u64, reason: EgressCloseReasonV1) -> Option<RetiredFlow> {
        if let Some(socket) = self.socket {
            return Some(RetiredFlow::Socket(socket.stop(
                flow_id,
                self.decision_id,
                self.started,
                reason,
            )));
        }
        let opening = self.opening?;
        opening.owner.retire(reason);
        Some(RetiredFlow::Opening {
            flow_id,
            decision_id: self.decision_id,
            reason,
            outcome: opening.outcome,
        })
    }
}

struct Owner<W> {
    output: Option<W>,
    stop: watch::Receiver<ChannelStopState>,
    stopped_during_write: bool,
    binding: EgressBindingV1,
    opening_id: IdV1,
    opening_audit_seq: i64,
    authorization: Arc<dyn NativeConnectGuard>,
    control: Arc<dyn EgressControl>,
    resolver: Arc<Resolver>,
    times: ChannelTimes,
    ledger: EgressChannelState,
    started: Instant,
    flows: HashMap<u64, Flow>,
    events: mpsc::Sender<Event>,
    observations: JoinSet<bool>,
    observation_slots: Arc<Semaphore>,
    observations_lost: u64,
    observations_unconfirmed: u64,
    retirement_unconfirmed: bool,
    renewing: bool,
    recheck_revocation: bool,
    revocation_signalled: bool,
}

/// Run one channel until the helper closes, a violation occurs or `stop`.
/// Owns the helper's stdio after READY. Dropping it closes the channel.
pub(crate) struct PreparedChannel<IO> {
    input: tokio::io::ReadHalf<IO>,
    output: tokio::io::WriteHalf<IO>,
    opening: EgressChannelOpeningRequestV1,
    stop: watch::Receiver<ChannelStopState>,
    capability: EgressCapabilityV1,
}

/// Prepare the helper before the broker requests a durable Running observation.
pub(crate) async fn prepare<IO>(
    io: IO,
    binding: EgressBindingV1,
    mut stop: watch::Receiver<ChannelStopState>,
) -> Result<PreparedChannel<IO>, ChannelTermination>
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut input, mut output) = tokio::io::split(io);
    let Ok(binding_id) = IdV1::parse(&binding.attempt_id) else {
        return Err(ChannelTermination::without_flows(
            ChannelExit::Protocol,
            ChannelAuditClosure::NotOpened,
        ));
    };
    let hello = CommonEgressHandshakeV1 {
        version: 1,
        protocol: CHANNEL_CONTRACT.into(),
        claim_id: binding.channel_id.clone(),
        binding_id,
        transport_epoch: binding.epoch,
        context_digest: binding.context_digest.clone(),
        challenge: IdV1::random(),
        helper_version: 1,
        capability: EgressCapabilityV1::default(),
    };
    let deadline = Instant::now() + HANDSHAKE_TIME;
    let ready = tokio::select! {
        biased;
        () = wait_for_channel_stop(&mut stop) => {
            return Err(ChannelTermination::without_flows(
                ChannelExit::Stopped,
                ChannelAuditClosure::NotOpened,
            ));
        }
        ready = async {
            channel_protocol::write_handshake(&mut output, &hello, deadline).await.is_ok()
                && channel_protocol::read_handshake(&mut input, deadline).await.ok().as_ref()
                    == Some(&hello)
        } => ready,
    };
    if !ready {
        return Err(ChannelTermination::without_flows(
            ChannelExit::Protocol,
            ChannelAuditClosure::NotOpened,
        ));
    }
    Ok(PreparedChannel {
        input,
        output,
        opening: EgressChannelOpeningRequestV1 {
            version: 1,
            observation_id: IdV1::random(),
            binding,
        },
        stop,
        capability: hello.capability,
    })
}

/// A live channel with a fresh receipt from its original opening exchange.
pub(crate) struct OpenedChannel<IO> {
    prepared: PreparedChannel<IO>,
    receipt: EgressChannelOpeningReceiptV1,
}

impl<IO> OpenedChannel<IO> {
    pub(crate) fn receipt(&self) -> &EgressChannelOpeningReceiptV1 {
        &self.receipt
    }
}

impl<IO> PreparedChannel<IO> {
    /// Lets the broker retain the reconciliation key before starting the POST.
    pub(crate) fn opening_request(&self) -> &EgressChannelOpeningRequestV1 {
        &self.opening
    }

    /// Open the channel once, after the broker receives Running for its binding.
    pub(crate) async fn open(
        mut self,
        control: &dyn EgressControl,
    ) -> Result<OpenedChannel<IO>, ChannelTermination> {
        let request = &self.opening;
        let mut opening_started = false;
        let opened = tokio::select! {
            biased;
            () = wait_for_channel_stop(&mut self.stop) => None,
            ack = async {
                opening_started = true;
                control.open_channel(request.clone()).await
            } => Some(ack),
        };
        let (cause, audit) = match opened {
            Some(Ok(receipt))
                if receipt.version == request.version
                    && receipt.observation_id == request.observation_id
                    && receipt.binding == request.binding
                    && receipt.receipt.audit_seq > 0
                    && DigestV1::parse(&receipt.receipt.audit_hash).is_ok() =>
            {
                if receipt.disposition == EgressChannelOpeningDispositionV1::Fresh {
                    // The ACK future may complete in the poll that requests STOP.
                    if self.stop.borrow().0 || self.stop.has_changed().is_err() {
                        return Err(ChannelTermination::without_flows(
                            ChannelExit::Stopped,
                            ChannelAuditClosure::OpeningAcknowledged,
                        ));
                    }
                    return Ok(OpenedChannel {
                        prepared: self,
                        receipt,
                    });
                }
                (
                    ChannelExit::OpeningReplayed,
                    ChannelAuditClosure::Unknown {
                        observations_lost: 0,
                        observations_unconfirmed: 0,
                    },
                )
            }
            attempt => {
                let cause = if attempt.is_none() {
                    ChannelExit::Stopped
                } else {
                    ChannelExit::AuditUnavailable
                };
                let audit = if opening_started {
                    // Dropping the wait cannot establish whether the gateway committed.
                    ChannelAuditClosure::Unknown {
                        observations_lost: 0,
                        observations_unconfirmed: 1,
                    }
                } else {
                    ChannelAuditClosure::NotOpened
                };
                (cause, audit)
            }
        };
        Err(ChannelTermination::without_flows(cause, audit))
    }
}

/// Only a live, freshly opened channel admits flows.
pub(crate) async fn run_opened<IO>(
    opened: OpenedChannel<IO>,
    control: Arc<dyn EgressControl>,
    resolver: Arc<Resolver>,
    times: ChannelTimes,
    authorization: Arc<dyn NativeConnectGuard>,
) -> ChannelTermination
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let PreparedChannel {
        mut input,
        output,
        mut stop,
        capability,
        ..
    } = opened.prepared;
    let EgressChannelOpeningReceiptV1 {
        binding,
        observation_id: opening_id,
        receipt,
        ..
    } = opened.receipt;
    let started = Instant::now();
    let mut ledger = EgressChannelState::new(0);
    if ledger.accept_capability(Some(&capability), 0).is_err() {
        return ChannelTermination::without_flows(
            ChannelExit::Protocol,
            ChannelAuditClosure::Unknown {
                observations_lost: 0,
                observations_unconfirmed: 0,
            },
        );
    }
    let (events, mut incoming) = mpsc::channel(64);
    let mut owner = Owner {
        output: Some(output),
        stop: stop.clone(),
        stopped_during_write: false,
        binding,
        opening_id,
        opening_audit_seq: receipt.audit_seq,
        authorization,
        control,
        resolver,
        times,
        ledger,
        started,
        flows: HashMap::new(),
        events,
        observations: JoinSet::new(),
        observation_slots: Arc::new(Semaphore::new(OBSERVATION_SLOTS)),
        observations_lost: 0,
        observations_unconfirmed: 0,
        retirement_unconfirmed: false,
        renewing: false,
        recheck_revocation: false,
        revocation_signalled: false,
    };
    let mut reader = EgressFrameReader::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut renew = tokio::time::interval(times.renew_every);
    renew.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let revocation_control = Arc::clone(&owner.control);
    let revocation_binding = owner.binding.clone();
    let mut revocation_watch_enabled = true;
    let mut revocation_watch = revocation_control.watch_revocation(&revocation_binding);
    let exit = loop {
        tokio::select! {
            biased;
            () = wait_for_channel_stop(&mut stop) => break ChannelExit::Stopped,
            watch_result = &mut revocation_watch, if revocation_watch_enabled => {
                revocation_watch_enabled = false;
                if watch_result.is_ok() {
                    owner.revocation_signalled = true;
                    owner.request_revocation_check();
                }
            }
            frame = reader.read(&mut input) => match frame {
                Ok(Some(message)) => {
                    if owner.worker_frame(message).await.is_err() { break ChannelExit::Protocol; }
                }
                Ok(None) => break ChannelExit::HelperClosed,
                Err(_) => break ChannelExit::Protocol,
            },
            Some(event) = incoming.recv() => {
                if owner.event(event).await.is_err() { break ChannelExit::Protocol; }
            }
            _ = tick.tick() => {
                if owner.deadlines().await.is_err() { break ChannelExit::Protocol; }
            }
            _ = renew.tick() => owner.renew(),
        }
    };
    let exit = if owner.stopped_during_write {
        ChannelExit::Stopped
    } else {
        exit
    };
    // A timed-out write may have emitted only a frame prefix. Close both
    // halves before waiting for the audit work, without sending another frame.
    drop(input);
    drop(owner.output.take());
    drop(incoming);
    owner
        .shutdown(exit, Instant::now() + LOCAL_RETIREMENT_TIME)
        .await
}

fn observation(observation: EgressObservationV1) -> EgressObserveRequestV1 {
    EgressObserveRequestV1 {
        version: 1,
        observation_id: IdV1::random(),
        observation,
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

async fn receive_retirement_before<T>(
    deadline: Instant,
    confirmation: oneshot::Receiver<T>,
) -> Option<T> {
    if Instant::now() >= deadline {
        return None;
    }
    let confirmation = timeout_at(deadline, confirmation).await.ok()?.ok()?;
    // timeout_at may deliver a ready confirmation when resumed past its timer.
    (Instant::now() < deadline).then_some(confirmation)
}

impl<W: AsyncWrite + Unpin + Send> Owner<W> {
    fn now_ms(&self) -> u64 {
        millis(self.started.elapsed())
    }

    /// Send one frame after the ledger admitted it. Stale means the worker
    /// already retired that flow; nothing is written.
    async fn send(&mut self, message: EgressMessageV1) -> Result<Admission, ()> {
        self.send_before(message, Instant::now() + FRAME_TIME).await
    }

    async fn send_before(
        &mut self,
        message: EgressMessageV1,
        deadline: Instant,
    ) -> Result<Admission, ()> {
        let deadline = deadline.min(Instant::now() + FRAME_TIME);
        if Instant::now() >= deadline {
            return Err(());
        }
        let now = self.now_ms();
        let admission = self.ledger.on_broker(&message, now).map_err(|_| ())?;
        if admission == Admission::Applied {
            let output = self.output.as_mut().ok_or(())?;
            tokio::select! {
                biased;
                _ = self.stop.changed() => {
                    self.stopped_during_write = true;
                    return Err(());
                }
                _ = sleep_until(deadline) => return Err(()),
                written = channel_protocol::write_message(output, &message, deadline) => {
                    written.map_err(|_| ())?;
                }
            }
        }
        Ok(admission)
    }

    async fn send_active(&mut self, message: EgressMessageV1) -> Result<Admission, ()> {
        let Some(socket) = self
            .flows
            .get(&message.flow_id())
            .and_then(|flow| flow.socket.as_ref())
        else {
            return Ok(Admission::Stale);
        };
        let Some(deadline) = socket.active_io_deadline() else {
            return Ok(Admission::Stale);
        };
        let commands = socket.commands.clone();
        // Closing a socket during publication can leave a partial frame. An
        // error abandons the channel rather than reusing that transport.
        tokio::select! {
            biased;
            _ = commands.closed() => Err(()),
            result = self.send_before(message, deadline) => result,
        }
    }

    fn record(&mut self, observation_value: EgressObservationV1) {
        let Ok(slot) = self.observation_slots.clone().try_acquire_owned() else {
            self.observations_lost += 1;
            return;
        };
        let control = self.control.clone();
        self.observations.spawn(async move {
            let _slot = slot;
            control
                .observe(observation(observation_value))
                .await
                .is_ok()
        });
        while let Some(done) = self.observations.try_join_next() {
            if !matches!(done, Ok(true)) {
                self.observations_unconfirmed += 1;
            }
        }
    }

    fn mark_retirement_unconfirmed(&mut self) {
        self.retirement_unconfirmed = true;
        self.observations_lost += 1;
    }

    async fn record_closed(
        &mut self,
        closing: ClosingFlow,
        deadline: Instant,
    ) -> Result<EgressCloseReasonV1, ()> {
        let Some(closed) = receive_retirement_before(deadline, closing.closed).await else {
            self.mark_retirement_unconfirmed();
            return Err(());
        };
        self.record(EgressObservationV1::Closed {
            binding: self.binding.clone(),
            decision_id: closing.decision_id,
            flow_id: closing.flow_id,
            reason: closed.reason,
            bytes_up: closed.traffic.bytes_up,
            bytes_down: closed.traffic.bytes_down,
            duration_ms: millis(closed.at.saturating_duration_since(closing.connected_at)),
        });
        Ok(closed.reason)
    }

    async fn collect_retired(
        &mut self,
        retired: RetiredFlow,
        deadline: Instant,
    ) -> Result<Option<EgressCloseReasonV1>, ()> {
        match retired {
            RetiredFlow::Socket(closing) => self.record_closed(closing, deadline).await.map(Some),
            RetiredFlow::Opening {
                flow_id,
                decision_id,
                reason,
                outcome,
            } => {
                let Some(outcome) = receive_retirement_before(deadline, outcome).await else {
                    self.mark_retirement_unconfirmed();
                    return Err(());
                };
                self.observe_opening(flow_id, &decision_id, &outcome);
                if let Ok(opened) = outcome.result {
                    let closing =
                        opened
                            .socket
                            .stop(flow_id, decision_id, opened.connected_at, reason);
                    return self.record_closed(closing, deadline).await.map(Some);
                }
                Ok(None)
            }
        }
    }

    fn observe_opening(&mut self, flow_id: u64, decision_id: &IdV1, outcome: &OpeningOutcome) {
        if outcome.socket_unobserved {
            self.observations_lost += 1;
        }
        let (connected, failure, peer, resolver) = match &outcome.result {
            Ok(opened) => (true, None, Some(opened.peer.to_string()), opened.resolver),
            Err(refusal) if !outcome.socket_unobserved => {
                let Some((failure, resolver)) = refusal.failure else {
                    return;
                };
                (false, Some(failure.into()), None, resolver)
            }
            Err(_) => return,
        };
        self.record(EgressObservationV1::Connection {
            binding: self.binding.clone(),
            decision_id: decision_id.clone(),
            flow_id,
            connected,
            failure,
            peer,
            resolver: resolver.into(),
        });
    }

    /// Reset a flow toward the worker and close its upstream socket.
    async fn reset(
        &mut self,
        flow_id: u64,
        wire: EgressReasonV1,
        reason: EgressCloseReasonV1,
    ) -> Result<(), ()> {
        self.retire_flows([(flow_id, TerminalFrame::Reset(wire), reason)])
            .await
    }

    async fn retire_flows(
        &mut self,
        targets: impl IntoIterator<Item = (u64, TerminalFrame, EgressCloseReasonV1)>,
    ) -> Result<(), ()> {
        // Signal every affected owner before any confirmation or helper I/O.
        let deadline = Instant::now() + LOCAL_RETIREMENT_TIME;
        let stopped: Vec<_> = targets
            .into_iter()
            .filter_map(|(flow_id, wire, reason)| {
                self.flows
                    .remove(&flow_id)
                    .map(|flow| (flow_id, wire, flow.stop(flow_id, reason)))
            })
            .collect();
        let mut notices = Vec::with_capacity(stopped.len());
        let mut closed = Ok(());
        for (flow_id, wire, closing) in stopped {
            let confirmed = match closing {
                Some(closing) => match self.collect_retired(closing, deadline).await {
                    Ok(confirmed) => confirmed,
                    Err(()) => {
                        closed = Err(());
                        continue;
                    }
                },
                None => None,
            };
            notices.push(wire.message(flow_id, confirmed));
        }
        closed?;
        for notice in notices {
            self.send_before(notice, deadline).await?;
        }
        Ok(())
    }

    async fn worker_frame(&mut self, message: EgressMessageV1) -> Result<(), ()> {
        let now = self.now_ms();
        if self.ledger.on_worker(&message, now).map_err(|_| ())? == Admission::Stale {
            return Ok(());
        }
        match message {
            EgressMessageV1::Open { flow_id, authority } => self.open(flow_id, &authority).await,
            data @ EgressMessageV1::Data { .. } => {
                let flow_id = data.flow_id();
                let bytes = data.decoded_data().map_err(|_| ())?.ok_or(())?;
                let Some(flow) = self.flows.get_mut(&flow_id) else {
                    return Err(());
                };
                let Some(socket) = &flow.socket else {
                    return Err(());
                };
                flow.in_flight_up += bytes.len();
                if socket.commands.try_send(Command::Write(bytes)).is_err() {
                    return self
                        .reset(
                            flow_id,
                            EgressReasonV1::Capacity,
                            EgressCloseReasonV1::Protocol,
                        )
                        .await;
                }
                Ok(())
            }
            EgressMessageV1::Credit { flow_id, bytes } => {
                if let Some(commands) = self
                    .flows
                    .get(&flow_id)
                    .and_then(|flow| flow.socket.as_ref())
                    .map(|socket| &socket.commands)
                    && commands.try_send(Command::Credit(bytes as usize)).is_err()
                {
                    return self
                        .reset(
                            flow_id,
                            EgressReasonV1::Capacity,
                            EgressCloseReasonV1::Protocol,
                        )
                        .await;
                }
                Ok(())
            }
            EgressMessageV1::HalfClose { flow_id } => {
                let Some(flow) = self.flows.get_mut(&flow_id) else {
                    return Err(());
                };
                flow.worker_closed = true;
                if let Some(socket) = &flow.socket {
                    let _ = socket.commands.try_send(Command::ShutdownWrite);
                }
                self.finish_if_done(flow_id).await
            }
            EgressMessageV1::Reset { flow_id, .. } => {
                // The ledger already retired the flow; close the socket only.
                if let Some(retired) = self
                    .flows
                    .remove(&flow_id)
                    .and_then(|flow| flow.stop(flow_id, EgressCloseReasonV1::WorkerReset))
                {
                    self.collect_retired(retired, Instant::now() + LOCAL_RETIREMENT_TIME)
                        .await?;
                }
                Ok(())
            }
            _ => Err(()),
        }
    }

    async fn open(&mut self, flow_id: u64, raw: &str) -> Result<(), ()> {
        let decision_id = IdV1::random();
        let Ok(authority) = Authority::parse_connect(raw) else {
            self.flows.insert(flow_id, self.pending_flow(decision_id));
            return self.reset_pending(flow_id, EgressReasonV1::Protocol).await;
        };
        let (owner, owned) = OpeningOwner::new();
        let (reported, outcome) = oneshot::channel();
        let mut flow = self.pending_flow(decision_id.clone());
        flow.opening = Some(OpeningHandle { owner, outcome });
        self.flows.insert(flow_id, flow);
        let destination = OpenDestination {
            opening_id: self.opening_id.clone(),
            opening_audit_seq: self.opening_audit_seq,
            decision: EgressDecideRequestV1 {
                version: 1,
                decision_id: decision_id.clone(),
                binding: self.binding.clone(),
                flow_id,
                authority: format!("{}:{}", authority.name(), authority.port()),
            },
            authority,
        };
        let control = self.control.clone();
        let resolver = self.resolver.clone();
        let events = self.events.clone();
        let times = self.times;
        let lifetime = OpeningLifetime {
            owner: owned,
            stop: self.stop.clone(),
            authorization: self.authorization.clone(),
        };
        tokio::spawn(async move {
            let mut progress = ConnectProgress::default();
            let result = tokio::select! {
                biased;
                _ = lifetime.cancelled() => Err(cancelled_opening()),
                result = open_upstream(control, resolver, times, destination, &lifetime, &mut progress) => result,
            };
            let socket_unobserved = progress.pending || progress.unobserved;
            let result = result.map(|opened| opened.start_pump(flow_id, events.clone(), lifetime));
            // The flow owns the sole result. The queue only wakes its owner.
            if reported
                .send(OpeningOutcome {
                    result,
                    socket_unobserved,
                })
                .is_ok()
            {
                let _ = events
                    .send(Event::Opened {
                        flow_id,
                        decision_id,
                    })
                    .await;
            }
        });
        Ok(())
    }

    fn pending_flow(&self, decision_id: IdV1) -> Flow {
        let now = Instant::now();
        Flow {
            decision_id,
            opening: None,
            socket: None,
            started: now,
            worker_closed: false,
            upstream_closed: false,
            in_flight_up: 0,
        }
    }

    async fn reset_pending(&mut self, flow_id: u64, reason: EgressReasonV1) -> Result<(), ()> {
        self.retire_flows([(
            flow_id,
            TerminalFrame::Rejected(reason),
            EgressCloseReasonV1::Protocol,
        )])
        .await
    }

    async fn event(&mut self, event: Event) -> Result<(), ()> {
        match event {
            Event::Opened {
                flow_id,
                decision_id,
            } => self.opened(flow_id, decision_id).await,
            Event::Upstream { flow_id, data } => {
                let length = data.len();
                let message = EgressMessageV1::data(flow_id, &data).map_err(|_| ())?;
                if self.send_active(message).await? == Admission::Applied {
                    self.ledger
                        .release_buffer(flow_id, DirectionV1::BrokerToWorker, length)
                        .map_err(|_| ())?;
                }
                Ok(())
            }
            Event::Written { flow_id, bytes } => {
                let Some(flow) = self.flows.get_mut(&flow_id) else {
                    return Ok(());
                };
                flow.in_flight_up = flow.in_flight_up.saturating_sub(bytes);
                let worker_closed = flow.worker_closed;
                self.ledger
                    .release_buffer(flow_id, DirectionV1::WorkerToBroker, bytes)
                    .map_err(|_| ())?;
                if !worker_closed {
                    let bytes = u32::try_from(bytes).map_err(|_| ())?;
                    self.send_active(EgressMessageV1::Credit { flow_id, bytes })
                        .await?;
                }
                self.finish_if_done(flow_id).await
            }
            Event::UpstreamEof { flow_id } => {
                let Some(flow) = self.flows.get_mut(&flow_id) else {
                    return Ok(());
                };
                flow.upstream_closed = true;
                self.send_active(EgressMessageV1::HalfClose { flow_id })
                    .await?;
                self.finish_if_done(flow_id).await
            }
            Event::SocketClosed { flow_id, reason } => {
                self.reset(
                    flow_id,
                    wire_close_reason(reason, EgressReasonV1::Transport),
                    reason,
                )
                .await
            }
            Event::Renewed {
                sent,
                decisions,
                outcome,
            } => {
                self.renewing = false;
                let recheck = std::mem::take(&mut self.recheck_revocation);
                match outcome {
                    RenewOutcome::Answered(answer) => {
                        let leased_until = sent + self.times.lease;
                        let mut stopped = Vec::new();
                        for (flow_id, flow) in &self.flows {
                            if answer.revoked.contains(&flow.decision_id) {
                                stopped.push((
                                    *flow_id,
                                    TerminalFrame::Reset(EgressReasonV1::Revoked),
                                    EgressCloseReasonV1::Revoked,
                                ));
                            } else if answer.expired.contains(&flow.decision_id) {
                                stopped.push((
                                    *flow_id,
                                    TerminalFrame::Reset(EgressReasonV1::Expired),
                                    EgressCloseReasonV1::Expired,
                                ));
                            } else if decisions.contains(&flow.decision_id)
                                && let Some(socket) = &flow.socket
                            {
                                socket.renew_lease(leased_until);
                            }
                        }
                        self.retire_flows(stopped).await?;
                    }
                    RenewOutcome::Refused => {
                        let mut stopped = Vec::new();
                        for (flow_id, flow) in &self.flows {
                            if decisions.contains(&flow.decision_id) {
                                stopped.push((
                                    *flow_id,
                                    TerminalFrame::Reset(EgressReasonV1::Revoked),
                                    EgressCloseReasonV1::Revoked,
                                ));
                            }
                        }
                        self.retire_flows(stopped).await?;
                    }
                    RenewOutcome::Unavailable => {}
                }
                if recheck {
                    self.renew();
                }
                Ok(())
            }
        }
    }

    async fn opened(&mut self, flow_id: u64, decision_id: IdV1) -> Result<(), ()> {
        let Some(OpeningHandle {
            owner: _keep_open,
            mut outcome,
        }) = self
            .flows
            .get_mut(&flow_id)
            .filter(|flow| flow.decision_id == decision_id)
            .and_then(|flow| flow.opening.take())
        else {
            return Ok(());
        };
        // The wakeup is sent only after the result is available.
        let Ok(outcome) = outcome.try_recv() else {
            self.mark_retirement_unconfirmed();
            return Err(());
        };
        self.observe_opening(flow_id, &decision_id, &outcome);
        match outcome.result {
            Ok(opened) => {
                if !opened.available() {
                    let closed = self
                        .close_opening(flow_id, decision_id, opened, EgressCloseReasonV1::Protocol)
                        .await?;
                    let reason = wire_close_reason(closed, EgressReasonV1::Transport);
                    return self.reset_pending(flow_id, reason).await;
                }
                match self.publish_opening(flow_id, &opened).await {
                    Ok(Admission::Applied) if self.arm_opening(&opened) => {
                        let flow = self.flows.get_mut(&flow_id).ok_or(())?;
                        flow.socket = Some(opened.socket);
                        flow.started = opened.connected_at;
                        if self.revocation_signalled {
                            self.request_revocation_check();
                        }
                        Ok(())
                    }
                    Ok(Admission::Stale) => {
                        self.flows.remove(&flow_id);
                        self.close_opening(
                            flow_id,
                            decision_id,
                            opened,
                            EgressCloseReasonV1::WorkerReset,
                        )
                        .await
                        .map(|_| ())
                    }
                    _ => {
                        self.flows.remove(&flow_id);
                        let reason = if self.stopped_during_write || self.stop_requested() {
                            self.stopped_during_write = true;
                            EgressCloseReasonV1::OwnerExit
                        } else {
                            EgressCloseReasonV1::Protocol
                        };
                        self.close_opening(flow_id, decision_id, opened, reason)
                            .await?;
                        Err(())
                    }
                }
            }
            Err(refusal) => self.reset_pending(flow_id, refusal.reason).await,
        }
    }

    fn stop_requested(&self) -> bool {
        self.stop.borrow().0 || !matches!(self.stop.has_changed(), Ok(false))
    }

    fn arm_opening(&self, opened: &PendingOpen) -> bool {
        // Hold the Stop snapshot through this synchronous handoff.
        let stop = self.stop.borrow();
        !stop.0
            && matches!(self.stop.has_changed(), Ok(false))
            && opened.socket.arm_lease(Instant::now() + self.times.lease)
    }

    async fn publish_opening(
        &mut self,
        flow_id: u64,
        opened: &PendingOpen,
    ) -> Result<Admission, ()> {
        let deadline = opened.socket.valid_until;
        let commands = &opened.socket.commands;
        tokio::select! {
            biased;
            _ = commands.closed() => Err(()),
            result = self.publish_opening_frames(flow_id, deadline, commands) => result,
        }
    }

    async fn publish_opening_frames(
        &mut self,
        flow_id: u64,
        deadline: Instant,
        commands: &mpsc::Sender<Command>,
    ) -> Result<Admission, ()> {
        if self
            .send_before(EgressMessageV1::Accepted { flow_id }, deadline)
            .await?
            == Admission::Stale
        {
            return Ok(Admission::Stale);
        }
        if commands.is_closed() {
            return Err(());
        }
        let credit = EgressMessageV1::Credit {
            flow_id,
            bytes: MAX_DATA_BYTES as u32,
        };
        match self.send_before(credit, deadline).await? {
            Admission::Applied => Ok(Admission::Applied),
            // Accepted has already been published. Abandon the channel if
            // it cannot deliver the rest of a usable opening.
            Admission::Stale => Err(()),
        }
    }

    async fn close_opening(
        &mut self,
        flow_id: u64,
        decision_id: IdV1,
        opened: PendingOpen,
        reason: EgressCloseReasonV1,
    ) -> Result<EgressCloseReasonV1, ()> {
        let closing = opened
            .socket
            .stop(flow_id, decision_id, opened.connected_at, reason);
        self.record_closed(closing, Instant::now() + LOCAL_RETIREMENT_TIME)
            .await
    }

    async fn finish_if_done(&mut self, flow_id: u64) -> Result<(), ()> {
        let done = self.flows.get(&flow_id).is_some_and(|flow| {
            flow.worker_closed
                && flow.upstream_closed
                && flow.in_flight_up == 0
                && flow
                    .socket
                    .as_ref()
                    .and_then(SocketControl::active_io_deadline)
                    .is_some()
        });
        if done
            && let Some(closing) = self
                .flows
                .remove(&flow_id)
                .and_then(|flow| flow.stop(flow_id, EgressCloseReasonV1::EndOfStream))
        {
            let reason = self
                .collect_retired(closing, Instant::now() + LOCAL_RETIREMENT_TIME)
                .await?
                .ok_or(())?;
            let message = if reason == EgressCloseReasonV1::EndOfStream {
                EgressMessageV1::Closed {
                    flow_id,
                    reason: EgressReasonV1::EndOfStream,
                }
            } else {
                EgressMessageV1::Reset {
                    flow_id,
                    reason: wire_close_reason(reason, EgressReasonV1::Transport),
                }
            };
            self.send(message).await?;
        }
        Ok(())
    }

    async fn deadlines(&mut self) -> Result<(), ()> {
        let now_ms = self.now_ms();
        let mut stopped = Vec::new();
        for flow_id in self.ledger.check_deadlines(now_ms).map_err(|_| ())? {
            if let Some(flow) = self.flows.get(&flow_id) {
                let wire = if flow.socket.is_some() {
                    TerminalFrame::Reset(EgressReasonV1::Timeout)
                } else {
                    TerminalFrame::Rejected(EgressReasonV1::Timeout)
                };
                stopped.push((flow_id, wire, EgressCloseReasonV1::IdleTimeout));
            }
        }
        self.retire_flows(stopped).await
    }

    fn request_revocation_check(&mut self) {
        if self.renewing {
            self.recheck_revocation = true;
        } else {
            self.renew();
        }
    }

    fn renew(&mut self) {
        if self.renewing {
            return;
        }
        let sockets: Vec<_> = self
            .flows
            .values()
            .filter_map(|flow| {
                flow.socket
                    .as_ref()
                    .map(|socket| (flow.decision_id.clone(), Arc::downgrade(&socket.authority)))
            })
            .collect();
        if sockets.is_empty() {
            return;
        }
        let decisions: Vec<_> = sockets.iter().map(|(id, _)| id.clone()).collect();
        self.renewing = true;
        let request = EgressRenewRequestV1 {
            version: 1,
            binding: self.binding.clone(),
            decisions: decisions.clone(),
        };
        let control = self.control.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            let sent = Instant::now();
            let outcome = match control.renew(request).await {
                Ok(answer) => {
                    if !valid_renewal(&answer, &decisions) {
                        RenewOutcome::Unavailable
                    } else {
                        let observed = Instant::now();
                        for (id, socket) in sockets {
                            let reason = if answer.revoked.contains(&id) {
                                EgressCloseReasonV1::Revoked
                            } else if answer.expired.contains(&id) {
                                EgressCloseReasonV1::Expired
                            } else {
                                continue;
                            };
                            // A response only narrows authority on the exact socket
                            // generation named when that renewal was sent.
                            if let Some(authority) = socket.upgrade() {
                                signal_loss(&authority, observed, reason);
                            }
                        }
                        RenewOutcome::Answered(answer)
                    }
                }
                Err(ControlError::Refused) => {
                    let observed = Instant::now();
                    for (_, socket) in sockets {
                        if let Some(authority) = socket.upgrade() {
                            signal_loss(&authority, observed, EgressCloseReasonV1::Revoked);
                        }
                    }
                    RenewOutcome::Refused
                }
                Err(ControlError::Unavailable) => RenewOutcome::Unavailable,
            };
            let _ = events
                .send(Event::Renewed {
                    sent,
                    decisions,
                    outcome,
                })
                .await;
        });
    }

    async fn shutdown(&mut self, exit: ChannelExit, deadline: Instant) -> ChannelTermination {
        let reason = match exit {
            ChannelExit::Protocol => EgressCloseReasonV1::Protocol,
            _ => EgressCloseReasonV1::OwnerExit,
        };
        let closing: Vec<_> = self
            .flows
            .drain()
            .filter_map(|(flow_id, flow)| flow.stop(flow_id, reason))
            .collect();
        for flow in closing {
            let _ = self.collect_retired(flow, deadline).await;
        }
        self.ledger.close();
        let observations_until = Instant::now() + AUDIT_OBSERVATION_DRAIN;
        let audit = self
            .finish_audit(
                exit,
                observations_until,
                observations_until + AUDIT_TERMINAL_RESERVE,
            )
            .await;
        ChannelTermination {
            cause: exit,
            local_quiescence: if self.retirement_unconfirmed {
                LocalQuiescence::Unknown
            } else {
                LocalQuiescence::Confirmed
            },
            audit,
        }
    }

    async fn finish_audit(
        &mut self,
        exit: ChannelExit,
        observations_until: Instant,
        terminal_until: Instant,
    ) -> ChannelAuditClosure {
        while !self.observations.is_empty() && Instant::now() < observations_until {
            let Ok(Some(done)) =
                timeout_at(observations_until, self.observations.join_next()).await
            else {
                break;
            };
            if Instant::now() >= observations_until || !matches!(done, Ok(true)) {
                self.observations_unconfirmed += 1;
            }
        }
        // An in-flight request can still have committed at the gateway.
        self.observations_unconfirmed += self.observations.len() as u64;
        self.observations.abort_all();

        if self.observations_unconfirmed == 0
            && !self.retirement_unconfirmed
            && exit != ChannelExit::AuditUnavailable
            && Instant::now() < terminal_until
        {
            let closed = EgressObservationV1::ChannelClosed {
                binding: self.binding.clone(),
                reason: exit.code().into(),
                observations_lost: self.observations_lost,
            };
            // Send the terminal after previous receipts, outside the observation slots.
            if matches!(
                timeout_at(terminal_until, self.control.observe(observation(closed))).await,
                Ok(Ok(()))
            ) && Instant::now() < terminal_until
            {
                return ChannelAuditClosure::Acknowledged {
                    observations_lost: self.observations_lost,
                };
            }
            self.observations_unconfirmed += 1;
        }
        ChannelAuditClosure::Unknown {
            observations_lost: self.observations_lost,
            observations_unconfirmed: self.observations_unconfirmed,
        }
    }
}

fn wire_close_reason(reason: EgressCloseReasonV1, fallback: EgressReasonV1) -> EgressReasonV1 {
    match reason {
        EgressCloseReasonV1::Revoked => EgressReasonV1::Revoked,
        EgressCloseReasonV1::Expired => EgressReasonV1::Expired,
        EgressCloseReasonV1::LeaseLost => EgressReasonV1::AuditUnavailable,
        EgressCloseReasonV1::IdleTimeout => EgressReasonV1::Timeout,
        EgressCloseReasonV1::WorkerReset | EgressCloseReasonV1::OwnerExit => {
            EgressReasonV1::Cancelled
        }
        EgressCloseReasonV1::UpstreamError => EgressReasonV1::Transport,
        // The socket cannot observe the channel's queue capacity.
        EgressCloseReasonV1::Protocol if fallback == EgressReasonV1::Capacity => fallback,
        EgressCloseReasonV1::Protocol => EgressReasonV1::Protocol,
        // The worker accepts EndOfStream only in Closed.
        EgressCloseReasonV1::EndOfStream => EgressReasonV1::Transport,
    }
}

fn valid_renewal(answer: &EgressRenewResponseV1, decisions: &[IdV1]) -> bool {
    let mut seen = HashSet::new();
    answer.version == 1
        && answer
            .revoked
            .iter()
            .chain(&answer.expired)
            .all(|id| decisions.contains(id) && seen.insert(id))
}

fn cancelled_opening() -> Refusal {
    Refusal {
        reason: EgressReasonV1::Cancelled,
        failure: None,
    }
}

/// Samples from one boot and clock method, ordered across the whole opening.
struct OpeningClock<'a> {
    clock: &'a dyn HostClock,
    origin: HostClockSampleV1,
    last_ns: u128,
}

impl<'a> OpeningClock<'a> {
    fn start(clock: &'a dyn HostClock) -> Result<Self, Refusal> {
        let origin = clock.sample().map_err(|_| Self::unavailable())?;
        let last_ns = origin.continuous_ns().map_err(|_| Self::unavailable())?;
        Ok(Self {
            clock,
            origin,
            last_ns,
        })
    }

    fn before(&mut self, deadline: OpeningDeadline) -> Result<u128, Refusal> {
        let sample = self.clock.sample().map_err(|_| Self::unavailable())?;
        self.before_sample(&sample, deadline)
    }

    fn before_sample(
        &mut self,
        sample: &HostClockSampleV1,
        deadline: OpeningDeadline,
    ) -> Result<u128, Refusal> {
        let now = sample.continuous_ns().map_err(|_| Self::unavailable())?;
        if sample.boot_id != self.origin.boot_id
            || sample.method != self.origin.method
            || now < self.last_ns
        {
            return Err(Self::unavailable());
        }
        self.last_ns = now;
        if now >= deadline.ns {
            return Err(Refusal {
                reason: deadline.reason,
                failure: None,
            });
        }
        Ok(now)
    }

    fn unavailable() -> Refusal {
        Refusal {
            reason: EgressReasonV1::Unavailable,
            failure: None,
        }
    }
}

#[derive(Clone, Copy)]
struct OpeningDeadline {
    ns: u128,
    reason: EgressReasonV1,
}

impl OpeningDeadline {
    fn after(origin_ns: u128, duration: Duration, reason: EgressReasonV1) -> Result<Self, Refusal> {
        let ns = origin_ns
            .checked_add(duration.as_nanos())
            .ok_or_else(OpeningClock::unavailable)?;
        Ok(Self { ns, reason })
    }

    fn limited_by(self, other: Self) -> Self {
        if other.ns <= self.ns { other } else { self }
    }
}

struct OpenDestination {
    opening_id: IdV1,
    opening_audit_seq: i64,
    decision: EgressDecideRequestV1,
    authority: Authority,
}

/// A durable decision gates lookup. A fresh permit gates the first poll of connect.
async fn open_upstream(
    control: Arc<dyn EgressControl>,
    resolver: Arc<Resolver>,
    times: ChannelTimes,
    destination: OpenDestination,
    lifetime: &OpeningLifetime,
    progress: &mut ConnectProgress,
) -> Result<Opened, Refusal> {
    let OpenDestination {
        opening_id,
        opening_audit_seq,
        decision: request,
        authority,
    } = destination;
    if lifetime.loss().is_some() {
        return Err(cancelled_opening());
    }
    // Tokio schedules the waits. Only the continuous boot clock can prove
    // the authorization still lives when the host resumes or a reply is late.
    let sent = Instant::now();
    let mut native = OpeningClock::start(lifetime.authorization.clock())?;
    let name_sent_ns = native.last_ns;
    let native_deadline =
        OpeningDeadline::after(name_sent_ns, times.open_budget, EgressReasonV1::Timeout)?;
    let deadline = sent + times.open_budget;
    let decision = match timeout_at(deadline, control.decide(request.clone())).await {
        Ok(Ok(decision)) => decision,
        _ => {
            return Err(Refusal {
                reason: EgressReasonV1::AuditUnavailable,
                failure: None,
            });
        }
    };
    if decision.receipt.audit_seq <= opening_audit_seq {
        return Err(Refusal {
            reason: EgressReasonV1::AuditUnavailable,
            failure: None,
        });
    }
    if !decision.allows(&request) {
        let reason = match decision.outcome {
            EgressOutcomeV1::Review => EgressReasonV1::Review,
            _ => EgressReasonV1::Denied,
        };
        return Err(Refusal {
            reason,
            failure: None,
        });
    }
    let name_duration = Duration::from_millis(decision.remaining_ms.unwrap_or(0));
    let native_deadline = native_deadline.limited_by(OpeningDeadline::after(
        name_sent_ns,
        name_duration,
        EgressReasonV1::Expired,
    )?);
    let valid_until = sent.checked_add(name_duration).ok_or(Refusal {
        reason: EgressReasonV1::Denied,
        failure: None,
    })?;
    let (deadline, elapsed_reason) = if valid_until <= deadline {
        (valid_until, EgressReasonV1::Expired)
    } else {
        (deadline, EgressReasonV1::Timeout)
    };
    if Instant::now() >= deadline {
        return Err(Refusal {
            reason: elapsed_reason,
            failure: None,
        });
    }
    if lifetime.loss().is_some() {
        return Err(cancelled_opening());
    }
    native.before(native_deadline)?;
    let resolution = match resolver.resolve(&authority, deadline).await {
        Ok(resolution) => resolution,
        Err(error) => {
            let reason = match error {
                ResolveError::Timeout => elapsed_reason,
                ResolveError::RefusedAddress => EgressReasonV1::Denied,
                _ => EgressReasonV1::Unavailable,
            };
            return Err(Refusal {
                reason,
                failure: Some((error.code(), "host_resolver")),
            });
        }
    };
    let source = resolution.source.code();
    // Keep the resolver's validated order. Only one address is selected.
    let Some(address) = resolution.addresses.first().copied() else {
        return Err(Refusal {
            reason: EgressReasonV1::Unavailable,
            failure: None,
        });
    };
    if lifetime.loss().is_some() {
        return Err(cancelled_opening());
    }
    let resolution_digest =
        egress_resolution_digest_v1(&resolution.addresses).map_err(|_| Refusal {
            reason: EgressReasonV1::Unavailable,
            failure: None,
        })?;
    let permit_request = EgressConnectPermitRequestV1 {
        version: 1,
        opening_id,
        decision_id: request.decision_id,
        binding: request.binding,
        flow_id: request.flow_id,
        ip: address,
        resolution_digest,
    };
    let permit_sent = Instant::now();
    if permit_sent >= deadline {
        return Err(Refusal {
            reason: elapsed_reason,
            failure: None,
        });
    }
    let permit_sent_ns = native.before(native_deadline)?;
    let permit = match timeout_at(
        deadline,
        control.issue_connect_permit(permit_request.clone()),
    )
    .await
    {
        Ok(Ok(permit))
            if permit.is_fresh_for(&permit_request, authority.port())
                && permit.receipt.audit_seq > decision.receipt.audit_seq =>
        {
            permit
        }
        reply => {
            return Err(Refusal {
                reason: match reply {
                    Err(_) => elapsed_reason,
                    Ok(Err(ControlError::Refused)) => EgressReasonV1::Denied,
                    _ => EgressReasonV1::AuditUnavailable,
                },
                failure: None,
            });
        }
    };
    let permit_duration = Duration::from_millis(permit.valid_for_ms);
    let native_deadline = native_deadline.limited_by(OpeningDeadline::after(
        permit_sent_ns,
        permit_duration,
        EgressReasonV1::Expired,
    )?);
    let permit_until = permit_sent.checked_add(permit_duration).ok_or(Refusal {
        reason: EgressReasonV1::Denied,
        failure: None,
    })?;
    let (deadline, elapsed_reason) = if permit_until <= deadline {
        (permit_until, EgressReasonV1::Expired)
    } else {
        (deadline, elapsed_reason)
    };
    let now = Instant::now();
    if now >= deadline {
        return Err(Refusal {
            reason: elapsed_reason,
            failure: None,
        });
    }
    if lifetime.loss().is_some() {
        return Err(cancelled_opening());
    }
    let target = SocketAddr::new(address, authority.port());
    let attempt = (now + times.connect_attempt).min(deadline);
    let mut native_attempt = native_deadline;
    let mut attempted = false;
    let mut connecting = std::pin::pin!(async {
        let socket = match target {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .ok()?;
        // Tokio's TcpSocket issues the nonblocking connect on its first poll.
        // Later polls only wait for the result of this same attempt.
        Some(socket.connect(target).await)
    });
    let connect = poll_fn(|cx| {
        let polled = lifetime.poll_connect(attempt, |sample| {
            // The native guard sampled the clock and checked the Arm under
            // this same gate. Use that reading for the name and permit bounds.
            let now_ns = native.before_sample(sample, native_attempt)?;
            if !attempted {
                native_attempt = native_attempt.limited_by(OpeningDeadline::after(
                    now_ns,
                    times.connect_attempt,
                    EgressReasonV1::Unavailable,
                )?);
            }
            attempted = true;
            progress.pending = true;
            connecting.as_mut().poll(cx).map(Ok)
        });
        let interrupted = match polled {
            Ok(Some(Poll::Pending)) => return Poll::Pending,
            Ok(Some(Poll::Ready(Ok(result)))) => return Poll::Ready(Ok(progress.complete(result))),
            Ok(Some(Poll::Ready(Err(refusal)))) => Err(refusal),
            Ok(None) if Instant::now() >= attempt => Ok(None),
            Ok(None) | Err(NativeConnectRefusal::Stopped) => Err(cancelled_opening()),
            Err(NativeConnectRefusal::Expired) => Err(Refusal {
                reason: EgressReasonV1::Expired,
                failure: None,
            }),
            Err(NativeConnectRefusal::Unavailable) => Err(OpeningClock::unavailable()),
        };
        progress.unobserved |= progress.pending;
        progress.pending = false;
        Poll::Ready(interrupted)
    });
    // An elapsed attempt takes precedence over a ready connect future.
    let stream = tokio::select! {
        biased;
        _ = sleep_until(attempt) => {
            // The wait ended without an observed OS result.
            progress.unobserved |= progress.pending;
            progress.pending = false;
            Ok(None)
        }
        stream = connect => stream,
    }?;
    if let Some(stream) = stream {
        if stream.peer_addr().is_ok_and(|peer| peer == target) {
            let _ = stream.set_nodelay(true);
            return Ok(Opened {
                stream,
                peer: target,
                connected_at: Instant::now(),
                valid_until,
                resolver: source,
            });
        }
        progress.unobserved = true;
    }
    Err(Refusal {
        reason: if Instant::now() >= deadline {
            elapsed_reason
        } else {
            EgressReasonV1::Unavailable
        },
        failure: attempted.then_some(("connect_failed", source)),
    })
}

/// Cancel the pump by dropping it, including any pending socket or event I/O.
async fn drive_socket<IO>(
    flow_id: u64,
    stream: IO,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
    lifetime: SocketLifetime,
    mut authority: watch::Receiver<SocketAuthority>,
    closed: oneshot::Sender<SocketClosure>,
) where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let SocketLifetime {
        valid_until,
        opening,
    } = lifetime;
    let mut traffic = SocketTraffic::default();
    let reason = {
        let pump_authority = authority.clone();
        let io = pump(
            flow_id,
            stream,
            commands,
            events.clone(),
            &mut traffic,
            &pump_authority,
            valid_until,
        );
        tokio::pin!(io);
        loop {
            let mut state = *authority.borrow_and_update();
            if state.lease_until.is_none()
                && let Some(stop) = opening.as_ref().and_then(OpeningLifetime::loss)
                && state.stop.is_none_or(|existing| stop.0 < existing.0)
            {
                state.stop = Some(stop);
            }
            if let Some(reason) = state.loss(valid_until, Instant::now()) {
                break reason;
            }
            let (deadline, _) = state.deadline(valid_until);
            tokio::select! {
                biased;
                changed = authority.changed() => {
                    if changed.is_err() {
                        break EgressCloseReasonV1::OwnerExit;
                    }
                }
                _ = async {
                    if let Some(opening) = &opening { opening.cancelled().await; }
                }, if state.lease_until.is_none() && opening.is_some() => {},
                _ = sleep_until(deadline) => {},
                result = &mut io => break result,
            }
        }
    };
    let at = Instant::now();
    let active = authority.borrow().lease_until.is_some();
    let _ = closed.send(SocketClosure {
        at,
        reason,
        traffic,
    });
    if active {
        let _ = events.send(Event::SocketClosed { flow_id, reason }).await;
    }
}

/// Sole owner of one upstream socket. Reads only within the worker's credit.
async fn pump<IO>(
    flow_id: u64,
    stream: IO,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Event>,
    traffic: &mut SocketTraffic,
    authority: &watch::Receiver<SocketAuthority>,
    valid_until: Instant,
) -> EgressCloseReasonV1
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let (mut read, mut write) = tokio::io::split(stream);
    let mut budget = 0usize;
    let mut eof = false;
    let mut buffer = vec![0u8; MAX_DATA_BYTES];
    let loss = || authority.borrow().loss(valid_until, Instant::now());
    loop {
        tokio::select! {
            biased;
            command = commands.recv() => match command {
                Some(Command::Write(bytes)) => {
                    let mut written = 0;
                    while written < bytes.len() {
                        if let Some(reason) = loss() { return reason; }
                        let count = match write.write(&bytes[written..]).await {
                            Ok(count) if count > 0 => count,
                            _ => return EgressCloseReasonV1::UpstreamError,
                        };
                        written += count;
                        traffic.bytes_up = traffic.bytes_up.saturating_add(count as u64);
                    }
                    if events.send(Event::Written { flow_id, bytes: written }).await.is_err() {
                        return EgressCloseReasonV1::OwnerExit;
                    }
                }
                Some(Command::Credit(bytes)) => budget = budget.saturating_add(bytes),
                Some(Command::ShutdownWrite) => {
                    if let Some(reason) = loss() { return reason; }
                    let _ = write.shutdown().await;
                }
                None => return EgressCloseReasonV1::OwnerExit,
            },
            read_result = async {
                if let Some(reason) = loss() { return Err(reason); }
                read.read(&mut buffer[..budget.min(MAX_DATA_BYTES)]).await.map_err(|_| EgressCloseReasonV1::UpstreamError)
            }, if budget > 0 && !eof => match read_result {
                Ok(0) => {
                    eof = true;
                    if events.send(Event::UpstreamEof { flow_id }).await.is_err() {
                        return EgressCloseReasonV1::OwnerExit;
                    }
                }
                Ok(count) => {
                    budget -= count;
                    traffic.bytes_down = traffic.bytes_down.saturating_add(count as u64);
                    if events.send(Event::Upstream { flow_id, data: buffer[..count].to_vec() }).await.is_err() {
                        return EgressCloseReasonV1::OwnerExit;
                    }
                }
                Err(reason) => return reason,
            },
        }
    }
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
