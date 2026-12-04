//! Plain HTTP admission before routing. No identity or authority is created here.
//!
//! First-request timing includes protocol detection. HTTP/1 subsequent header
//! timing is delegated to Hyper with a real timer. New HTTP/2 streams after the
//! first request are NOT covered by that header timeout. Bodies/SSE keep their
//! existing route policies. Listener count is not a tenant or workload quota.
use axum::{
    Router,
    extract::Request,
    middleware::{self, Next},
    response::IntoResponse,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::Instant,
};

const DEFAULT_KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_MAX_KEEP_ALIVE_LIFETIME: Duration = Duration::from_secs(60);
const DEFAULT_MAX_REQUESTS_PER_CONNECTION: usize = 64;
/// Strict header deadline applied to excess pre-header connections and used as
/// the stall threshold for evicting older incomplete-header sockets once
/// `max_pending_headers` is saturated.
const PRESSURE_HEADER_TIMEOUT: Duration = Duration::from_millis(250);

/// Trusted listener policy, validated without installing a listener or task.
/// Callers choose each listener separately; there is no unbounded/disabled mode.
#[derive(Clone, Copy, Debug)]
pub struct ListenerBounds {
    max_connections: usize,
    first_header_timeout: Duration,
    max_pending_headers: Option<usize>,
    keep_alive_idle_timeout: Duration,
    max_keep_alive_lifetime: Duration,
    max_requests_per_connection: usize,
}
impl ListenerBounds {
    pub fn new(max_connections: usize, first_header_timeout: Duration) -> io::Result<Self> {
        if max_connections == 0 || max_connections > Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP listener connection bound",
            ));
        }
        if first_header_timeout.is_zero()
            || Instant::now().checked_add(first_header_timeout).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP listener header deadline",
            ));
        }
        Ok(Self {
            max_connections,
            first_header_timeout,
            max_pending_headers: None,
            keep_alive_idle_timeout: DEFAULT_KEEP_ALIVE_IDLE_TIMEOUT,
            max_keep_alive_lifetime: DEFAULT_MAX_KEEP_ALIVE_LIFETIME,
            max_requests_per_connection: DEFAULT_MAX_REQUESTS_PER_CONNECTION,
        })
    }

    /// Bound how many concurrent accepted sockets may hold the full
    /// `first_header_timeout` while waiting for initial request headers. Once
    /// saturated, additional sockets receive a short pressure deadline and
    /// older stalled pre-header sockets are evicted so slow-header floods
    /// cannot starve fast probes.
    pub fn with_max_pending_headers(mut self, max_pending_headers: usize) -> io::Result<Self> {
        if max_pending_headers == 0 || max_pending_headers > self.max_connections {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP listener pending-header bound",
            ));
        }
        self.max_pending_headers = Some(max_pending_headers);
        Ok(self)
    }

    /// Override HTTP/1 keep-alive idle, lifetime, and request-count bounds.
    /// Rejects zero or unrepresentable durations and zero request counts.
    pub fn with_keep_alive_bounds(
        mut self,
        idle_timeout: Duration,
        max_lifetime: Duration,
        max_requests: usize,
    ) -> io::Result<Self> {
        if idle_timeout.is_zero()
            || Instant::now().checked_add(idle_timeout).is_none()
            || max_lifetime.is_zero()
            || Instant::now().checked_add(max_lifetime).is_none()
            || max_requests == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP keep-alive connection bounds",
            ));
        }
        self.keep_alive_idle_timeout = idle_timeout;
        self.max_keep_alive_lifetime = max_lifetime;
        self.max_requests_per_connection = max_requests;
        Ok(self)
    }
}

struct IoActivity {
    origin: Instant,
    last_io_ms: AtomicU64,
}
impl IoActivity {
    fn new(origin: Instant) -> Self {
        Self {
            origin,
            last_io_ms: AtomicU64::new(0),
        }
    }
    fn touch(&self) {
        let elapsed = Instant::now()
            .saturating_duration_since(self.origin)
            .as_millis();
        let clamped = u64::try_from(elapsed).unwrap_or(u64::MAX);
        self.last_io_ms.store(clamped, Ordering::Release);
    }
    fn last_instant(&self) -> Instant {
        let ms = self.last_io_ms.load(Ordering::Acquire);
        self.origin
            .checked_add(Duration::from_millis(ms))
            .unwrap_or(self.origin)
    }
}

// No Clone, raw-stream getter, split or permit extraction. Rust drops fields in
// declaration order: first the actual TCP FD, then the capacity lease. An HTTP
// upgrade carries this WHOLE IO, so finishing a response/task cannot release its
// capacity while an upgraded IO is retained elsewhere.
struct LeasedIo {
    stream: TcpStream,
    activity: Arc<IoActivity>,
    _permit: OwnedSemaphorePermit,
}
impl AsyncRead for LeasedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
        }
        poll
    }
}
impl AsyncWrite for LeasedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write(cx, bytes);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        poll
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.stream).poll_write_vectored(cx, bytes);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        poll
    }
}

struct FirstHead {
    deadline: Instant,
    complete: AtomicBool,
    changed: Notify,
    requests: AtomicUsize,
    max_requests: usize,
    close_requested: AtomicBool,
    close_now: Notify,
    pending_permit: Mutex<Option<OwnedSemaphorePermit>>,
    evicted: AtomicBool,
    evict_now: Notify,
}
impl FirstHead {
    fn observe(&self) -> bool {
        if self.complete.load(Ordering::Acquire) {
            return true;
        }
        if self.evicted.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return false;
        }
        self.complete.store(true, Ordering::Release);
        if let Ok(mut permit) = self.pending_permit.lock() {
            permit.take();
        }
        // There is only one connection waiter. notify_one retains a notification
        // if marking happens before the waiter is polled.
        self.changed.notify_one();
        true
    }
    async fn observed(&self) {
        while !self.complete.load(Ordering::Acquire) {
            self.changed.notified().await;
        }
    }
    fn request_close(&self) {
        if !self.close_requested.swap(true, Ordering::AcqRel) {
            self.close_now.notify_one();
        }
    }
    async fn close_notified(&self) {
        while !self.close_requested.load(Ordering::Acquire) {
            self.close_now.notified().await;
        }
    }
    fn evict(&self) {
        if !self.complete.load(Ordering::Acquire) && !self.evicted.swap(true, Ordering::AcqRel) {
            if let Ok(mut permit) = self.pending_permit.lock() {
                permit.take();
            }
            self.evict_now.notify_one();
        }
    }
    async fn evict_notified(&self) {
        while !self.evicted.load(Ordering::Acquire) {
            self.evict_now.notified().await;
        }
    }
}

struct PendingHeaders {
    permits: Arc<Semaphore>,
    cap: usize,
    queue: Mutex<VecDeque<(Instant, Weak<FirstHead>)>>,
}
impl PendingHeaders {
    fn new(cap: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(cap)),
            cap,
            queue: Mutex::new(VecDeque::new()),
        }
    }
    fn acquire(&self, now: Instant, pressure_age: Duration) -> Option<OwnedSemaphorePermit> {
        if let Ok(permit) = self.permits.clone().try_acquire_owned() {
            return Some(permit);
        }
        if let Ok(mut queue) = self.queue.lock() {
            while let Some((accepted, weak)) = queue.front() {
                let Some(head) = weak.upgrade() else {
                    queue.pop_front();
                    continue;
                };
                if head.complete.load(Ordering::Acquire) || head.evicted.load(Ordering::Acquire) {
                    queue.pop_front();
                    continue;
                }
                if now.saturating_duration_since(*accepted) >= pressure_age {
                    queue.pop_front();
                    head.evict();
                    break;
                }
                break;
            }
        }
        self.permits.clone().try_acquire_owned().ok()
    }
    fn track(&self, accepted: Instant, head: &Arc<FirstHead>) {
        if let Ok(mut queue) = self.queue.lock() {
            while let Some((_, weak)) = queue.front() {
                let live = weak.upgrade().is_some_and(|entry| {
                    !entry.complete.load(Ordering::Acquire)
                        && !entry.evicted.load(Ordering::Acquire)
                });
                if live {
                    break;
                }
                queue.pop_front();
            }
            if queue.len() >= self.cap.saturating_mul(2) {
                queue.retain(|(_, weak)| {
                    weak.upgrade().is_some_and(|entry| {
                        !entry.complete.load(Ordering::Acquire)
                            && !entry.evicted.load(Ordering::Acquire)
                    })
                });
            }
            queue.push_back((accepted, Arc::downgrade(head)));
        }
    }
}

/// Internal socket ownership only. This is not an authentication/admission proof.
pub(crate) struct AcceptedConnection {
    io: LeasedIo,
    peer_addr: std::net::SocketAddr,
    accepted: Instant,
    first_header_timeout: Duration,
    pending_permit: Option<OwnedSemaphorePermit>,
    pending_headers: Option<Arc<PendingHeaders>>,
    bounds: ListenerBounds,
}

/// One admission owner per listener, shared by all of its accept attempts.
pub(crate) struct ConnectionAdmission {
    slots: Arc<Semaphore>,
    pending_headers: Option<Arc<PendingHeaders>>,
    bounds: ListenerBounds,
}
impl ConnectionAdmission {
    pub(crate) fn new(bounds: ListenerBounds) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(bounds.max_connections)),
            pending_headers: bounds
                .max_pending_headers
                .map(|cap| Arc::new(PendingHeaders::new(cap))),
            bounds,
        }
    }
    pub(crate) async fn accept(
        &self,
        listener: &mut TcpListener,
    ) -> io::Result<AcceptedConnection> {
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("HTTP listener capacity closed"))?;
        // Preserve the existing Axum accept error/retry policy. A full listener
        // waits BEFORE accept; kernel backlog sockets are not application-owned.
        let (stream, peer_addr) = axum::serve::Listener::accept(listener).await;
        let accepted = Instant::now();
        let activity = Arc::new(IoActivity::new(accepted));
        let (pending_permit, first_header_timeout) = match &self.pending_headers {
            Some(pending) => {
                let pressure_timeout = self
                    .bounds
                    .first_header_timeout
                    .min(PRESSURE_HEADER_TIMEOUT);
                match pending.acquire(accepted, pressure_timeout) {
                    Some(permit) => (Some(permit), self.bounds.first_header_timeout),
                    None => (None, pressure_timeout),
                }
            }
            None => (None, self.bounds.first_header_timeout),
        };
        Ok(AcceptedConnection {
            io: LeasedIo {
                stream,
                activity,
                _permit: permit,
            },
            peer_addr,
            accepted,
            first_header_timeout,
            pending_permit,
            pending_headers: self.pending_headers.clone(),
            bounds: self.bounds,
        })
    }
}

pub(crate) async fn serve_connection(
    connection: AcceptedConnection,
    router: Router,
    stopping: watch::Receiver<bool>,
) {
    serve_io_connection(connection, None, router, stopping).await;
}

pub(crate) async fn serve_tls_connection(
    connection: AcceptedConnection,
    acceptor: tokio_rustls::TlsAcceptor,
    router: Router,
    stopping: watch::Receiver<bool>,
) {
    serve_io_connection(connection, Some(acceptor), router, stopping).await;
}

async fn serve_io_connection(
    connection: AcceptedConnection,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    router: Router,
    mut stopping: watch::Receiver<bool>,
) {
    let AcceptedConnection {
        io,
        peer_addr,
        accepted,
        first_header_timeout,
        pending_permit,
        pending_headers,
        bounds,
    } = connection;
    let Some(deadline) = accepted.checked_add(first_header_timeout) else {
        return;
    };
    let Some(lifetime_deadline) = accepted.checked_add(bounds.max_keep_alive_lifetime) else {
        return;
    };
    let Some(initial_idle_deadline) = accepted.checked_add(bounds.keep_alive_idle_timeout) else {
        return;
    };
    let activity = Arc::clone(&io.activity);
    let first = Arc::new(FirstHead {
        deadline,
        complete: AtomicBool::new(false),
        changed: Notify::new(),
        requests: AtomicUsize::new(0),
        max_requests: bounds.max_requests_per_connection,
        close_requested: AtomicBool::new(false),
        close_now: Notify::new(),
        pending_permit: Mutex::new(pending_permit),
        evicted: AtomicBool::new(false),
        evict_now: Notify::new(),
    });
    if let Some(pending) = &pending_headers {
        pending.track(accepted, &first);
    }

    enum BoundStream {
        Plain(LeasedIo),
        Tls(Box<tokio_rustls::server::TlsStream<LeasedIo>>),
    }
    impl AsyncRead for BoundStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Plain(io) => Pin::new(io).poll_read(cx, buf),
                Self::Tls(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
            }
        }
    }
    impl AsyncWrite for BoundStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Plain(io) => Pin::new(io).poll_write(cx, buf),
                Self::Tls(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Plain(io) => Pin::new(io).poll_flush(cx),
                Self::Tls(io) => Pin::new(io.as_mut()).poll_flush(cx),
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
                Self::Tls(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
            }
        }
    }

    let (stream, peer_cert): (BoundStream, Option<crate::tls::PeerClientCert>) =
        if let Some(acceptor) = tls_acceptor {
            let handshake = tokio::select! {
                biased;
                _ = stopping.wait_for(|stopped| *stopped) => return,
                _ = first.evict_notified() => return,
                result = tokio::time::timeout_at(deadline, acceptor.accept(io)) => result,
            };
            let Ok(Ok(tls_stream)) = handshake else {
                return;
            };
            let cert = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|leaf| crate::tls::PeerClientCert::from_der(leaf.as_ref()));
            (BoundStream::Tls(Box::new(tls_stream)), cert)
        } else {
            (BoundStream::Plain(io), None)
        };

    let signal = first.clone();
    let router = router.layer(middleware::from_fn(
        move |mut request: Request, next: Next| {
            let signal = signal.clone();
            let peer_cert = peer_cert.clone();
            async move {
                // Pure transport observation. A parsed request after the original
                // deadline never reaches any business/authentication handler.
                if !signal.observe() {
                    return axum::http::StatusCode::REQUEST_TIMEOUT.into_response();
                }
                request
                    .extensions_mut()
                    .insert(axum::extract::ConnectInfo(peer_addr));
                if let Some(cert) = peer_cert {
                    request.extensions_mut().insert(cert);
                }
                let count = signal.requests.fetch_add(1, Ordering::AcqRel) + 1;
                let mut response = next.run(request).await;
                if count >= signal.max_requests {
                    response.headers_mut().insert(
                        axum::http::header::CONNECTION,
                        axum::http::HeaderValue::from_static("close"),
                    );
                    signal.request_close();
                }
                response
            }
        },
    ));
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Some(first_header_timeout));
    // Same auto-protocol/upgrades entry point used by the locked Axum serve.
    let service = TowerToHyperService::new(router);
    let serving = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(serving);
    let first_deadline = tokio::time::sleep_until(deadline);
    tokio::pin!(first_deadline);
    let lifetime = tokio::time::sleep_until(lifetime_deadline);
    tokio::pin!(lifetime);
    let idle_sleep = tokio::time::sleep_until(initial_idle_deadline);
    tokio::pin!(idle_sleep);
    let mut head_complete = false;
    let mut graceful = false;
    loop {
        tokio::select! {
            biased;
            _ = stopping.wait_for(|stopped| *stopped), if !graceful => {
                graceful = true;
                serving.as_mut().graceful_shutdown();
            }
            _ = first.evict_notified(), if !head_complete => {
                if first.complete.load(Ordering::Acquire) { head_complete = true; }
                else { return; }
            }
            _ = &mut first_deadline, if !head_complete => {
                // An already observed, timely head wins even if this timer was
                // polled later. No activity refreshes the original Instant.
                if first.complete.load(Ordering::Acquire) { head_complete = true; }
                else { return; }
            }
            _ = first.observed(), if !head_complete => { head_complete = true; }
            _ = first.close_notified(), if !graceful => {
                graceful = true;
                serving.as_mut().graceful_shutdown();
            }
            _ = &mut lifetime, if head_complete && !graceful => {
                // Max keep-alive lifetime elapsed: stop admitting new requests
                // on this connection while letting an active response finish.
                graceful = true;
                serving.as_mut().graceful_shutdown();
            }
            _ = &mut idle_sleep, if head_complete && !graceful => {
                let next_idle = activity
                    .last_instant()
                    .checked_add(bounds.keep_alive_idle_timeout);
                match next_idle {
                    Some(target) if Instant::now() < target => {
                        idle_sleep.as_mut().reset(target);
                    }
                    _ => {
                        graceful = true;
                        serving.as_mut().graceful_shutdown();
                    }
                }
            }
            _ = &mut serving => { return; }
        }
    }
}

/// Serve the existing Router with listener-owned capacity and initial timing.
/// On shutdown: stop accepting, request graceful close, await owned task joins.
/// The caller retains its existing outer drain deadline/process teardown. If
/// this future is cancelled, JoinSet aborts owned tasks; cancellation is NOT a
/// join or proof of closure. The permit still follows each actual IO/upgrade.
pub async fn serve(
    mut listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send,
    bounds: ListenerBounds,
) -> io::Result<()> {
    let admission = ConnectionAdmission::new(bounds);
    let (stop, _) = watch::channel(false);
    let mut tasks = JoinSet::<()>::new();
    let mut task_failed = false;
    let mut accept_failure = None;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => { break; }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if joined.is_some_and(|result| result.is_err()) { task_failed = true; }
            }
            accepted = admission.accept(&mut listener) => {
                match accepted {
                    Ok(connection) => { tasks.spawn(serve_connection(connection, router.clone(), stop.subscribe())); }
                    Err(error) => { accept_failure = Some(error); break; }
                }
            }
        }
    }
    drop(listener);
    let _ = stop.send(true);
    while let Some(joined) = tasks.join_next().await {
        if joined.is_err() {
            task_failed = true;
        }
    }
    if let Some(error) = accept_failure {
        return Err(error);
    }
    if task_failed {
        return Err(io::Error::other("HTTP connection task failed"));
    }
    Ok(())
}

/// Serve a Router over TLS 1.2+/1.3 (and optional mTLS) with the same listener
/// bounds, slow-header protection, and verified `PeerClientCert` extension injection.
pub async fn serve_tls(
    mut listener: TcpListener,
    router: Router,
    identity: crate::tls::ServerIdentity,
    shutdown: impl Future<Output = ()> + Send,
    bounds: ListenerBounds,
) -> io::Result<()> {
    let acceptor = identity.acceptor();
    let admission = ConnectionAdmission::new(bounds);
    let (stop, _) = watch::channel(false);
    let mut tasks = JoinSet::<()>::new();
    let mut task_failed = false;
    let mut accept_failure = None;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => { break; }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if joined.is_some_and(|result| result.is_err()) { task_failed = true; }
            }
            accepted = admission.accept(&mut listener) => {
                match accepted {
                    Ok(connection) => {
                        tasks.spawn(serve_tls_connection(
                            connection,
                            acceptor.clone(),
                            router.clone(),
                            stop.subscribe(),
                        ));
                    }
                    Err(error) => { accept_failure = Some(error); break; }
                }
            }
        }
    }
    drop(listener);
    let _ = stop.send(true);
    while let Some(joined) = tasks.join_next().await {
        if joined.is_err() {
            task_failed = true;
        }
    }
    if let Some(error) = accept_failure {
        return Err(error);
    }
    if task_failed {
        return Err(io::Error::other("TLS connection task failed"));
    }
    Ok(())
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tls_listener_stops_during_pending_handshake() {
        use tokio_rustls::rustls;

        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let admission =
            ConnectionAdmission::new(ListenerBounds::new(1, Duration::from_secs(30)).unwrap());
        let connection = admission.accept(&mut listener).await.unwrap();
        let (stop, waiter) = watch::channel(false);
        let serving = tokio::spawn(serve_tls_connection(
            connection,
            tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            Router::new(),
            waiter,
        ));
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), serving)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admission.slots.available_permits(), 1);
        drop(peer);
    }

    #[tokio::test]
    async fn cancelled_join_waiter_keeps_capacity_until_real_io_drop_and_task_join() {
        let mut listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let admission =
            ConnectionAdmission::new(ListenerBounds::new(1, Duration::from_secs(1)).unwrap());
        let AcceptedConnection { io, .. } = admission.accept(&mut listener).await.unwrap();
        let slots = admission.slots.clone();
        let entered = Arc::new(Notify::new());
        let inside = entered.clone();
        let (_release, wait) = tokio::sync::oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut io = io;
            inside.notify_one();
            let _ = wait.await;
            io.flush().await
        });
        entered.notified().await;
        let cancelled_waiter = tasks.join_next();
        drop(cancelled_waiter);
        assert!(
            slots.clone().try_acquire_owned().is_err(),
            "dropping a waiter is not an IO drain"
        );
        tasks.abort_all();
        while let Some(joined) = tasks.join_next().await {
            assert!(joined.unwrap_err().is_cancelled());
        }
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            slots.try_acquire_owned().is_ok(),
            "capacity returns only after the held IO was dropped"
        );
    }

    async fn read_ok_response(stream: &mut TcpStream) -> String {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        let mut body = [0; 2];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ok");
        head
    }

    #[tokio::test]
    async fn v10_idle_keepalive_and_request_count_and_lifetime_bounds_release_listener_slots() {
        use axum::routing::get;

        // 1. Idle keep-alive closes automatically and admits a waiting connection.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let bounds = ListenerBounds::new(1, Duration::from_secs(2))
            .unwrap()
            .with_keep_alive_bounds(Duration::from_millis(120), Duration::from_secs(5), 64)
            .unwrap();
        let task = tokio::spawn(serve(
            listener,
            Router::new().route("/", get(|| async { "ok" })),
            async move {
                let _ = stop_rx.await;
            },
            bounds,
        ));
        let mut first = TcpStream::connect(addr).await.unwrap();
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        read_ok_response(&mut first).await;

        // Second client waits while first sits idle, then gets admitted once
        // the 120ms keep-alive idle bound closes the first socket.
        let mut second = TcpStream::connect(addr).await.unwrap();
        second
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), read_ok_response(&mut second))
            .await
            .expect("idle keep-alive must release listener slot");
        drop((first, second));
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();

        // 2. Max requests per connection closes keep-alive with Connection: close.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let bounds = ListenerBounds::new(1, Duration::from_secs(2))
            .unwrap()
            .with_keep_alive_bounds(Duration::from_secs(5), Duration::from_secs(5), 2)
            .unwrap();
        let task = tokio::spawn(serve(
            listener,
            Router::new().route("/", get(|| async { "ok" })),
            async move {
                let _ = stop_rx.await;
            },
            bounds,
        ));
        let mut client = TcpStream::connect(addr).await.unwrap();
        for req_index in 1..=2 {
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let head = read_ok_response(&mut client).await;
            if req_index == 2 {
                assert!(
                    head.to_ascii_lowercase().contains("connection: close"),
                    "2nd request must signal connection: close: {head}"
                );
            }
        }
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof))
                .await
                .unwrap()
                .unwrap(),
            0,
            "connection must close after max_requests_per_connection"
        );
        drop(client);
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();

        // 3. Max keep-alive lifetime bounds periodic keep-alive pinning.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let bounds = ListenerBounds::new(1, Duration::from_secs(2))
            .unwrap()
            .with_keep_alive_bounds(Duration::from_secs(5), Duration::from_millis(120), 64)
            .unwrap();
        let task = tokio::spawn(serve(
            listener,
            Router::new().route("/", get(|| async { "ok" })),
            async move {
                let _ = stop_rx.await;
            },
            bounds,
        ));
        let mut pinned = TcpStream::connect(addr).await.unwrap();
        pinned
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        read_ok_response(&mut pinned).await;
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), pinned.read(&mut eof))
                .await
                .unwrap()
                .unwrap(),
            0,
            "max keep-alive lifetime must close pinned idle socket"
        );
        drop(pinned);
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn slow_header_flood_does_not_starve_fast_healthz_probes() {
        use axum::routing::get;

        assert!(
            ListenerBounds::new(8, Duration::from_secs(5))
                .unwrap()
                .with_max_pending_headers(0)
                .is_err()
        );
        assert!(
            ListenerBounds::new(8, Duration::from_secs(5))
                .unwrap()
                .with_max_pending_headers(9)
                .is_err()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        // 8 total slots, only 4 full-timeout pre-header permits; 12 slow clients
        // try to pin the listener with incomplete headers.
        let bounds = ListenerBounds::new(8, Duration::from_secs(5))
            .unwrap()
            .with_max_pending_headers(4)
            .unwrap();
        let task = tokio::spawn(serve(
            listener,
            Router::new().route("/healthz", get(|| async { "ok" })),
            async move {
                let _ = stop_rx.await;
            },
            bounds,
        ));

        let mut slow = Vec::new();
        for _ in 0..8 {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(b"GET /healthz HTTP/1.1\r\nX-Slow: ")
                .await
                .unwrap();
            slow.push(socket);
        }

        // Wait past PRESSURE_HEADER_TIMEOUT (250ms) so excess pre-header sockets
        // are reaped long before the 5s first_header_timeout expires.
        tokio::time::sleep(Duration::from_millis(350)).await;

        let mut fast = TcpStream::connect(addr).await.unwrap();
        fast.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), read_ok_response(&mut fast))
            .await
            .expect("fast /healthz must not be starved by slow incomplete headers");

        drop((fast, slow));
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }
}
