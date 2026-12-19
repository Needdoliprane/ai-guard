//! OPUS-031 Phase 2 (G6a/G6b/G6c): Web egress CONNECT mediator PEP.
//!
//! Runs in a dedicated Pod (`agentsandbox web-egress-mediator`) isolated from
//! the gateway's SQLite store and secrets. Workers authenticate via a dedicated
//! projected Kubernetes ServiceAccount JWT (`Proxy-Authorization: Bearer <jwt>`,
//! audience `ai-guard-web-egress`), which the mediator verifies via `TokenReviewer`
//! to extract `pod_uid`. All policy/permit/anti-SSRF/kill-switch evaluation is
//! delegated server-side to `POST /api/v1/installations/{id}/egress/mediated-connect`
//! (`Evaluator`), and upstream connections dial ONLY `pinned_resolved_ips`
//! returned by the server (preventing DNS rebinding). Active tunnels are bounded
//! by the permit expiry and re-evaluated at most every 30 seconds, cutting live
//! immediately upon revocation or kill-switch activation.

use crate::aifm::MediatedConnectDecisionV1;
use crate::egress::frontend::{ConnectState, FrontendError, parse_connect_head};
use crate::egress::types::Authority;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default projected ServiceAccount token audience accepted by the mediator.
pub const DEFAULT_WEB_EGRESS_AUDIENCE: &str = "ai-guard-web-egress";
/// Maximum allowed re-evaluation interval for an open CONNECT tunnel (ADR 0001 D5).
pub const MAX_REEVAL_INTERVAL_MS: u64 = 30_000;
/// Maximum HTTP CONNECT request head size (matches `egress::frontend`).
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Maximum concurrent tunnels a single authenticated pod may hold (CLD-025).
const MAX_TUNNELS_PER_POD: usize = 16;
/// Maximum concurrent tunnels one tenant may hold, below the global pool of 128 (CLD-048).
const MAX_TUNNELS_PER_TENANT: usize = 48;

type PodTunnels = Arc<Mutex<HashMap<String, usize>>>;

/// Releases one per-key (pod_uid or tenant) tunnel slot when the connection ends.
struct PodTunnelGuard(PodTunnels, String);

impl PodTunnelGuard {
    fn acquire(tunnels: &PodTunnels, pod_uid: &str, limit: usize) -> Option<Self> {
        let mut map = tunnels.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(pod_uid.to_owned()).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Self(Arc::clone(tunnels), pod_uid.to_owned()))
    }
}

impl Drop for PodTunnelGuard {
    fn drop(&mut self) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.1);
            }
        }
    }
}
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

const PROXY_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Bearer realm=\"ai-guard-web-egress\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Boxed `Send` future alias used by mediator traits (zero extra crate dependencies).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Closed diagnostic error for the web egress mediator (never embeds tokens or payloads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediatorError {
    AuthBackend(String),
    DnsResolution(String),
    Evaluation(String),
    Dial(String),
    Io(String),
}

impl std::fmt::Display for MediatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthBackend(msg) => write!(f, "token review failed: {msg}"),
            Self::DnsResolution(msg) => write!(f, "dns resolution failed: {msg}"),
            Self::Evaluation(msg) => write!(f, "mediated-connect evaluation failed: {msg}"),
            Self::Dial(msg) => write!(f, "pinned upstream dial failed: {msg}"),
            Self::Io(msg) => write!(f, "mediator io failed: {msg}"),
        }
    }
}

impl std::error::Error for MediatorError {}

/// Verifies a projected worker JWT and returns its bound Kubernetes `pod_uid`.
pub trait TokenReviewer: Send + Sync {
    fn review_token<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, MediatorError>>;
}

/// Resolves a validated target hostname once before policy evaluation.
pub trait Resolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, MediatorError>>;
}

/// Evaluates a mediated CONNECT request against the authoritative gateway.
pub trait Evaluator: Send + Sync {
    fn evaluate<'a>(
        &'a self,
        pod_uid: &'a str,
        target_url: &'a str,
        resolved_ips: &'a [IpAddr],
    ) -> BoxFuture<'a, Result<MediatedConnectDecisionV1, MediatorError>>;
}

/// Opens an upstream TCP stream exclusively to server-pinned IP addresses.
pub trait Dialer: Send + Sync {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn dial_pinned<'a>(
        &'a self,
        pinned_ips: &'a [IpAddr],
        port: u16,
    ) -> BoxFuture<'a, Result<Self::Stream, MediatorError>>;
}

/// Wall-clock source for tunnel deadline & periodic re-evaluation enforcement.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production wall-clock using `SystemTime::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
}

/// Production DNS resolver using `tokio::net::lookup_host`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioDnsResolver;

impl Resolver for TokioDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, MediatorError>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| MediatorError::DnsResolution("lookup_host failed".into()))?;
            let mut ips = Vec::new();
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            if ips.is_empty() {
                return Err(MediatorError::DnsResolution("no addresses returned".into()));
            }
            Ok(ips)
        })
    }
}

/// Production pinned-IP TCP dialer (never performs DNS resolution).
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpPinnedDialer;

impl Dialer for TcpPinnedDialer {
    type Stream = TcpStream;

    fn dial_pinned<'a>(
        &'a self,
        pinned_ips: &'a [IpAddr],
        port: u16,
    ) -> BoxFuture<'a, Result<Self::Stream, MediatorError>> {
        Box::pin(async move {
            if pinned_ips.is_empty() {
                return Err(MediatorError::Dial("pinned_resolved_ips is empty".into()));
            }
            let mut last_err = None;
            for ip in pinned_ips {
                let addr = SocketAddr::new(*ip, port);
                match tokio::time::timeout(UPSTREAM_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(_)) => last_err = Some("tcp connect failed"),
                    Err(_) => last_err = Some("tcp connect timeout"),
                }
            }
            Err(MediatorError::Dial(
                last_err.unwrap_or("no pinned ip reachable").into(),
            ))
        })
    }
}

/// Configuration for the mediator tunnel loop.
#[derive(Clone, Copy, Debug)]
pub struct MediatorConfig {
    /// Periodic re-evaluation cadence in milliseconds (clamped to `1..=30_000`).
    pub reeval_interval_ms: u64,
    /// Real-time sleep interval used between periodic checks (defaults to `reeval_interval_ms`).
    pub reeval_tick_sleep: Duration,
}

impl Default for MediatorConfig {
    fn default() -> Self {
        Self {
            reeval_interval_ms: MAX_REEVAL_INTERVAL_MS,
            reeval_tick_sleep: Duration::from_millis(MAX_REEVAL_INTERVAL_MS),
        }
    }
}

impl MediatorConfig {
    pub fn with_reeval_interval_ms(reeval_interval_ms: u64) -> Self {
        let clamped = reeval_interval_ms.clamp(1, MAX_REEVAL_INTERVAL_MS);
        Self {
            reeval_interval_ms: clamped,
            reeval_tick_sleep: Duration::from_millis(clamped),
        }
    }
}

/// Outcome of handling one CONNECT connection through the mediator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleOutcome {
    BadRequest,
    ProxyAuthRequired,
    AuthDenied,
    PolicyDenied,
    UpstreamDialFailed,
    TunnelClosedCleanly,
    TunnelRevoked,
    TunnelExpired,
}

/// Parsed authenticated CONNECT head (bearer token + sanitized head for `ConnectState`).
#[derive(Debug, PartialEq, Eq)]
pub enum AuthenticatedHead {
    Incomplete,
    MissingProxyAuth,
    Ready {
        bearer_token: String,
        sanitized_head: Vec<u8>,
    },
}

/// Parses an HTTP/1.1 CONNECT request head carrying `Proxy-Authorization: Bearer <token>`,
/// extracts and strips the single `Proxy-Authorization` header, and validates the remaining
/// head strictly via `crate::egress::frontend::parse_connect_head`.
pub fn parse_authenticated_connect_head(input: &[u8]) -> Result<AuthenticatedHead, FrontendError> {
    if input.len() > MAX_HEAD_BYTES {
        return Err(FrontendError::Size);
    }
    for (index, byte) in input.iter().enumerate() {
        if *byte == b'\n' && (index == 0 || input[index - 1] != b'\r')
            || *byte == b'\r' && input.get(index + 1).is_some_and(|next| *next != b'\n')
        {
            return Err(FrontendError::Syntax);
        }
    }
    let Some(header_end) = input.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if input.len() == MAX_HEAD_BYTES {
            Err(FrontendError::Size)
        } else {
            Ok(AuthenticatedHead::Incomplete)
        };
    };
    let consumed = header_end + 4;
    if consumed != input.len() {
        return Err(FrontendError::PrematureData);
    }

    let head_str = std::str::from_utf8(&input[..header_end]).map_err(|_| FrontendError::Syntax)?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or(FrontendError::Syntax)?;

    let mut sanitized = Vec::with_capacity(input.len());
    sanitized.extend_from_slice(request_line.as_bytes());
    sanitized.extend_from_slice(b"\r\n");

    let mut bearer_token: Option<String> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(FrontendError::Syntax);
        };
        if name.trim().eq_ignore_ascii_case("proxy-authorization") {
            if bearer_token.is_some() {
                return Err(FrontendError::Header);
            }
            let trimmed = value.trim();
            let Some(raw_token) = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
            else {
                return Err(FrontendError::Header);
            };
            let token = raw_token.trim();
            if token.is_empty()
                || token.len() > 8192
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
            {
                return Err(FrontendError::Header);
            }
            bearer_token = Some(token.to_string());
        } else {
            sanitized.extend_from_slice(line.as_bytes());
            sanitized.extend_from_slice(b"\r\n");
        }
    }
    sanitized.extend_from_slice(b"\r\n");

    // Always validate framing, method, HTTP/1.1, authority and Host via `egress::frontend`.
    let parsed = parse_connect_head(&sanitized)?;
    if parsed.is_none() {
        return Err(FrontendError::Syntax);
    }

    match bearer_token {
        None => Ok(AuthenticatedHead::MissingProxyAuth),
        Some(token) => Ok(AuthenticatedHead::Ready {
            bearer_token: token,
            sanitized_head: sanitized,
        }),
    }
}

/// Core OPUS-031 CONNECT mediator combining `TokenReviewer`, `Resolver`, `Evaluator`,
/// `Dialer`, and `Clock`.
pub struct WebEgressMediator<TR, R, E, D, C = SystemClock> {
    token_reviewer: Arc<TR>,
    resolver: Arc<R>,
    evaluator: Arc<E>,
    dialer: Arc<D>,
    clock: Arc<C>,
    config: MediatorConfig,
    pod_tunnels: PodTunnels,
    tenant_tunnels: PodTunnels,
}

impl<TR, R, E, D, C> Clone for WebEgressMediator<TR, R, E, D, C> {
    fn clone(&self) -> Self {
        Self {
            token_reviewer: Arc::clone(&self.token_reviewer),
            resolver: Arc::clone(&self.resolver),
            evaluator: Arc::clone(&self.evaluator),
            dialer: Arc::clone(&self.dialer),
            clock: Arc::clone(&self.clock),
            config: self.config,
            pod_tunnels: Arc::clone(&self.pod_tunnels),
            tenant_tunnels: Arc::clone(&self.tenant_tunnels),
        }
    }
}

impl<TR, R, E, D, C> WebEgressMediator<TR, R, E, D, C>
where
    TR: TokenReviewer + 'static,
    R: Resolver + 'static,
    E: Evaluator + 'static,
    D: Dialer + 'static,
    C: Clock + 'static,
{
    pub fn new(
        token_reviewer: Arc<TR>,
        resolver: Arc<R>,
        evaluator: Arc<E>,
        dialer: Arc<D>,
        clock: Arc<C>,
        config: MediatorConfig,
    ) -> Self {
        Self {
            token_reviewer,
            resolver,
            evaluator,
            dialer,
            clock,
            config: MediatorConfig {
                reeval_interval_ms: config.reeval_interval_ms.clamp(1, MAX_REEVAL_INTERVAL_MS),
                reeval_tick_sleep: config.reeval_tick_sleep,
            },
            pod_tunnels: PodTunnels::default(),
            tenant_tunnels: PodTunnels::default(),
        }
    }

    /// Handles a single client CONNECT stream from head read through bounded tunnel teardown.
    pub async fn handle_connection<S>(&self, mut client: S) -> Result<HandleOutcome, MediatorError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut state = ConnectState::new(self.clock.now_ms());
        let mut head_buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let head_deadline = tokio::time::Instant::now() + HEAD_READ_TIMEOUT;

        let (bearer_token, sanitized_head) = loop {
            match parse_authenticated_connect_head(&head_buf) {
                Ok(AuthenticatedHead::Incomplete) => {
                    let remaining = MAX_HEAD_BYTES.saturating_sub(head_buf.len());
                    if remaining == 0 {
                        let _ = write_and_shutdown(&mut client, BAD_REQUEST).await;
                        return Ok(HandleOutcome::BadRequest);
                    }
                    let max_read = chunk.len().min(remaining);
                    let read_res =
                        tokio::time::timeout_at(head_deadline, client.read(&mut chunk[..max_read]))
                            .await;
                    match read_res {
                        Ok(Ok(0)) => return Ok(HandleOutcome::BadRequest),
                        Ok(Ok(n)) => head_buf.extend_from_slice(&chunk[..n]),
                        Ok(Err(_)) | Err(_) => {
                            let _ = write_and_shutdown(&mut client, BAD_REQUEST).await;
                            return Ok(HandleOutcome::BadRequest);
                        }
                    }
                }
                Ok(AuthenticatedHead::MissingProxyAuth) => {
                    let _ = write_and_shutdown(&mut client, PROXY_AUTH_REQUIRED).await;
                    return Ok(HandleOutcome::ProxyAuthRequired);
                }
                Ok(AuthenticatedHead::Ready {
                    bearer_token,
                    sanitized_head,
                }) => break (bearer_token, sanitized_head),
                Err(_) => {
                    let _ = write_and_shutdown(&mut client, BAD_REQUEST).await;
                    return Ok(HandleOutcome::BadRequest);
                }
            }
        };

        // Drive `egress::frontend::ConnectState` with the sanitized CONNECT head.
        let authority_str = match state.receive_head(&sanitized_head, self.clock.now_ms()) {
            Ok(Some(head)) => head.raw_authority().to_string(),
            Ok(None) | Err(_) => {
                let _ = write_and_shutdown(&mut client, BAD_REQUEST).await;
                return Ok(HandleOutcome::BadRequest);
            }
        };

        // G6a: Verify projected worker JWT via TokenReviewer before any DNS or evaluation.
        let pod_uid = match self.token_reviewer.review_token(&bearer_token).await {
            Ok(Some(uid)) if !uid.trim().is_empty() => uid,
            Ok(_) | Err(_) => {
                let response = state
                    .broker_rejected(self.clock.now_ms())
                    .unwrap_or(FORBIDDEN);
                let _ = write_and_shutdown(&mut client, response).await;
                return Ok(HandleOutcome::AuthDenied);
            }
        };

        let Some(_tunnel_slot) =
            PodTunnelGuard::acquire(&self.pod_tunnels, &pod_uid, MAX_TUNNELS_PER_POD)
        else {
            let response = state
                .broker_rejected(self.clock.now_ms())
                .unwrap_or(FORBIDDEN);
            let _ = write_and_shutdown(&mut client, response).await;
            return Ok(HandleOutcome::PolicyDenied);
        };

        // Validate authority (`host:port`) strictly.
        let authority = match Authority::parse_connect(&authority_str) {
            Ok(auth) => auth,
            Err(_) => {
                let response = state
                    .broker_rejected(self.clock.now_ms())
                    .unwrap_or(FORBIDDEN);
                let _ = write_and_shutdown(&mut client, response).await;
                return Ok(HandleOutcome::PolicyDenied);
            }
        };
        let host = authority.name().to_string();
        let port = authority.port();
        let scheme = if port == 80 { "http" } else { "https" };
        let target_url = format!("{scheme}://{host}:{port}/");

        // G6b: Resolve DNS ONCE, evaluate server-side, then dial ONLY `pinned_resolved_ips`.
        let resolved_ips = match self.resolver.resolve(&host, port).await {
            Ok(ips) if !ips.is_empty() => ips,
            Ok(_) | Err(_) => {
                let response = state
                    .broker_rejected(self.clock.now_ms())
                    .unwrap_or(FORBIDDEN);
                let _ = write_and_shutdown(&mut client, response).await;
                return Ok(HandleOutcome::PolicyDenied);
            }
        };

        let decision = match self
            .evaluator
            .evaluate(&pod_uid, &target_url, &resolved_ips)
            .await
        {
            Ok(dec) => dec,
            Err(_) => {
                let response = state
                    .broker_rejected(self.clock.now_ms())
                    .unwrap_or(FORBIDDEN);
                let _ = write_and_shutdown(&mut client, response).await;
                return Ok(HandleOutcome::PolicyDenied);
            }
        };

        let now_ms = self.clock.now_ms();
        let expired_now = decision
            .permit_expires_at_ms
            .is_some_and(|exp| u64::try_from(exp).is_err_and(|_| true) || now_ms >= exp as u64);
        if !decision.allowed || decision.pinned_resolved_ips.is_empty() || expired_now {
            let response = state.broker_rejected(now_ms).unwrap_or(FORBIDDEN);
            let _ = write_and_shutdown(&mut client, response).await;
            return Ok(HandleOutcome::PolicyDenied);
        }

        // CLD-048: tenant derived server-side by the gateway; cap below the global pool.
        let _tenant_slot = match decision.tenant_id.as_deref() {
            Some(tenant) => {
                let Some(slot) =
                    PodTunnelGuard::acquire(&self.tenant_tunnels, tenant, MAX_TUNNELS_PER_TENANT)
                else {
                    let response = state.broker_rejected(now_ms).unwrap_or(FORBIDDEN);
                    let _ = write_and_shutdown(&mut client, response).await;
                    return Ok(HandleOutcome::PolicyDenied);
                };
                Some(slot)
            }
            None => None,
        };

        let pinned_ips = decision.pinned_resolved_ips.clone();
        let mut deadline_ms: Option<u64> = decision
            .permit_expires_at_ms
            .and_then(|exp| u64::try_from(exp).ok());

        // Dial strictly the server-pinned IPs (zero second DNS resolution).
        let mut upstream = match self.dialer.dial_pinned(&pinned_ips, port).await {
            Ok(stream) => stream,
            Err(_) => {
                let _ = write_and_shutdown(&mut client, BAD_GATEWAY).await;
                return Ok(HandleOutcome::UpstreamDialFailed);
            }
        };

        let ok_head = match state.broker_accepted(self.clock.now_ms()) {
            Ok(bytes) => bytes,
            Err(_) => {
                let _ = write_and_shutdown(&mut client, FORBIDDEN).await;
                return Ok(HandleOutcome::PolicyDenied);
            }
        };
        if client.write_all(ok_head).await.is_err() || client.flush().await.is_err() {
            return Ok(HandleOutcome::TunnelClosedCleanly);
        }

        // G6c: Bounded bidirectional tunnel with periodic re-evaluation (<= 30s) & live cut.
        let mut last_eval_ms = self.clock.now_ms();
        let reeval_interval_ms = self.config.reeval_interval_ms;
        let tick_sleep = self.config.reeval_tick_sleep;

        let outcome = tokio::select! {
            biased;
            copy_res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
                let _ = copy_res;
                HandleOutcome::TunnelClosedCleanly
            }
            guard_outcome = async {
                loop {
                    tokio::time::sleep(tick_sleep).await;
                    let current_ms = self.clock.now_ms();
                    if deadline_ms.is_some_and(|exp| current_ms >= exp) {
                        return HandleOutcome::TunnelExpired;
                    }
                    if current_ms.saturating_sub(last_eval_ms) >= reeval_interval_ms {
                        last_eval_ms = current_ms;
                        match self
                            .evaluator
                            .evaluate(&pod_uid, &target_url, &pinned_ips)
                            .await
                        {
                            Ok(recheck) => {
                                if !recheck.allowed || recheck.pinned_resolved_ips.is_empty() {
                                    return HandleOutcome::TunnelRevoked;
                                }
                                if let Some(exp_i64) = recheck.permit_expires_at_ms {
                                    let Some(exp) = u64::try_from(exp_i64).ok() else {
                                        return HandleOutcome::TunnelExpired;
                                    };
                                    if current_ms >= exp {
                                        return HandleOutcome::TunnelExpired;
                                    }
                                    deadline_ms = Some(
                                        deadline_ms.map_or(exp, |prev| prev.min(exp)),
                                    );
                                }
                            }
                            Err(_) => {
                                // Fail closed on gateway/audit outage during active tunnel.
                                return HandleOutcome::TunnelRevoked;
                            }
                        }
                    }
                }
            } => guard_outcome,
        };

        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
        Ok(outcome)
    }
}

async fn write_and_shutdown<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> std::io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use tokio::io::DuplexStream;

    struct ManualClock(AtomicU64);
    impl ManualClock {
        fn new(start_ms: u64) -> Self {
            Self(AtomicU64::new(start_ms))
        }
        fn advance(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::SeqCst);
        }
    }
    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct MockTokenReviewer {
        expected_token: String,
        pod_uid: String,
        calls: AtomicUsize,
    }
    impl TokenReviewer for MockTokenReviewer {
        fn review_token<'a>(
            &'a self,
            token: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, MediatorError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let matched = token == self.expected_token;
            let uid = self.pod_uid.clone();
            Box::pin(async move { Ok(matched.then_some(uid)) })
        }
    }

    struct SequenceResolver {
        responses: Mutex<Vec<Vec<IpAddr>>>,
        calls: AtomicUsize,
    }
    impl Resolver for SequenceResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>, MediatorError>> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            let res = {
                let guard = self.responses.lock().unwrap();
                guard
                    .get(idx)
                    .or_else(|| guard.last())
                    .cloned()
                    .unwrap_or_default()
            };
            Box::pin(async move { Ok(res) })
        }
    }

    struct MockEvaluator {
        allow: AtomicBool,
        return_empty_pinned: AtomicBool,
        permit_expires_at_ms: AtomicU64,
        calls: AtomicUsize,
    }
    impl MockEvaluator {
        fn allowing(permit_expires_at_ms: u64) -> Self {
            Self {
                allow: AtomicBool::new(true),
                return_empty_pinned: AtomicBool::new(false),
                permit_expires_at_ms: AtomicU64::new(permit_expires_at_ms),
                calls: AtomicUsize::new(0),
            }
        }
    }
    impl Evaluator for MockEvaluator {
        fn evaluate<'a>(
            &'a self,
            pod_uid: &'a str,
            _target_url: &'a str,
            resolved_ips: &'a [IpAddr],
        ) -> BoxFuture<'a, Result<MediatedConnectDecisionV1, MediatorError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Test convention: a `tenant/pod` uid carries its tenant (CLD-048).
            let tenant_id = pod_uid.split_once('/').map(|(t, _)| t.to_owned());
            let allowed = self.allow.load(Ordering::SeqCst);
            let pinned = if allowed && !self.return_empty_pinned.load(Ordering::SeqCst) {
                resolved_ips.to_vec()
            } else {
                vec![]
            };
            let exp = self.permit_expires_at_ms.load(Ordering::SeqCst);
            Box::pin(async move {
                Ok(MediatedConnectDecisionV1 {
                    allowed,
                    reason_code: if allowed {
                        "allowed".into()
                    } else {
                        "denied".into()
                    },
                    pinned_resolved_ips: pinned,
                    permit_id: None,
                    permit_expires_at_ms: i64::try_from(exp).ok(),
                    tenant_id,
                })
            })
        }
    }

    struct RecordingDialer {
        dialed: Mutex<Vec<(Vec<IpAddr>, u16)>>,
        upstream_peer: Mutex<Option<DuplexStream>>,
        echo_mode: bool,
    }
    impl RecordingDialer {
        fn new_echo() -> Self {
            Self {
                dialed: Mutex::new(Vec::new()),
                upstream_peer: Mutex::new(None),
                echo_mode: true,
            }
        }
        fn new_hanging() -> (Self, DuplexStream) {
            let (mediator_end, peer_end) = tokio::io::duplex(4096);
            (
                Self {
                    dialed: Mutex::new(Vec::new()),
                    upstream_peer: Mutex::new(Some(mediator_end)),
                    echo_mode: false,
                },
                peer_end,
            )
        }
    }
    impl Dialer for RecordingDialer {
        type Stream = DuplexStream;

        fn dial_pinned<'a>(
            &'a self,
            pinned_ips: &'a [IpAddr],
            port: u16,
        ) -> BoxFuture<'a, Result<Self::Stream, MediatorError>> {
            self.dialed
                .lock()
                .unwrap()
                .push((pinned_ips.to_vec(), port));
            if self.echo_mode {
                let (mediator_end, mut remote_end) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = remote_end.read(&mut buf).await
                        && n > 0
                    {
                        let _ = remote_end.write_all(&buf[..n]).await;
                    }
                    let _ = remote_end.shutdown().await;
                });
                Box::pin(async move { Ok(mediator_end) })
            } else {
                let stream = self.upstream_peer.lock().unwrap().take();
                Box::pin(async move {
                    stream.ok_or_else(|| MediatorError::Dial("mock peer already consumed".into()))
                })
            }
        }
    }

    async fn read_all_string(stream: &mut DuplexStream) -> String {
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    /// CLD-003: the CONNECT head has ONE overall deadline; trickling bytes must not extend it.
    #[tokio::test]
    async fn slowloris_head_trickle_is_rejected_within_overall_deadline() {
        let mediator = WebEgressMediator::new(
            Arc::new(MockTokenReviewer {
                expected_token: "fake-token".into(),
                pod_uid: "pod".into(),
                calls: AtomicUsize::new(0),
            }),
            Arc::new(SequenceResolver {
                responses: Mutex::new(vec![]),
                calls: AtomicUsize::new(0),
            }),
            Arc::new(MockEvaluator::allowing(1_000_000)),
            Arc::new(RecordingDialer::new_echo()),
            Arc::new(ManualClock::new(1_000)),
            MediatorConfig::default(),
        );
        let (mut client, server) = tokio::io::duplex(4096);
        let trickler = tokio::spawn(async move {
            let _ = client
                .write_all(b"CONNECT a.example.org:443 HTTP/1.1\r\n")
                .await;
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if client.write_all(b"X").await.is_err() {
                    return;
                }
            }
        });
        let outcome = tokio::time::timeout(
            HEAD_READ_TIMEOUT + Duration::from_secs(2),
            mediator.handle_connection(server),
        )
        .await
        .expect("head read must end by the overall deadline")
        .unwrap();
        assert_eq!(outcome, HandleOutcome::BadRequest);
        trickler.abort();
    }

    /// OPUS-031 G6a: missing Proxy-Authorization -> 407, invalid token -> 403,
    /// Evaluator is NEVER called in either case.
    #[tokio::test]
    async fn g6a_missing_or_invalid_proxy_auth_rejects_before_evaluator() {
        let reviewer = Arc::new(MockTokenReviewer {
            expected_token: "valid-projected-jwt-0123456789".into(),
            pod_uid: "pod-uid-abc".into(),
            calls: AtomicUsize::new(0),
        });
        let resolver = Arc::new(SequenceResolver {
            responses: Mutex::new(vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]]),
            calls: AtomicUsize::new(0),
        });
        let evaluator = Arc::new(MockEvaluator::allowing(1_000_000));
        let dialer = Arc::new(RecordingDialer::new_echo());
        let clock = Arc::new(ManualClock::new(1_000));
        let mediator = WebEgressMediator::new(
            Arc::clone(&reviewer),
            Arc::clone(&resolver),
            Arc::clone(&evaluator),
            Arc::clone(&dialer),
            Arc::clone(&clock),
            MediatorConfig::default(),
        );

        // 1. Missing Proxy-Authorization -> 407 Proxy Authentication Required, 0 reviewer/evaluator calls.
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let m = mediator.clone();
            async move { m.handle_connection(server).await.unwrap() }
        });
        client
            .write_all(
                b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\n\r\n",
            )
            .await
            .unwrap();
        let resp = read_all_string(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 407 "),
            "expected 407, got {resp}"
        );
        assert_eq!(task.await.unwrap(), HandleOutcome::ProxyAuthRequired);
        assert_eq!(reviewer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(evaluator.calls.load(Ordering::SeqCst), 0);

        // 2. Invalid Bearer token -> 403 Forbidden, reviewer called once, evaluator NEVER called.
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let m = mediator.clone();
            async move { m.handle_connection(server).await.unwrap() }
        });
        client
            .write_all(
                b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer forged-token\r\n\r\n",
            )
            .await
            .unwrap();
        let resp = read_all_string(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 "),
            "expected 403, got {resp}"
        );
        assert_eq!(task.await.unwrap(), HandleOutcome::AuthDenied);
        assert_eq!(reviewer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        assert_eq!(evaluator.calls.load(Ordering::SeqCst), 0);
        assert!(dialer.dialed.lock().unwrap().is_empty());
    }

    /// OPUS-031 G6b: anti-DNS-rebinding (single resolve -> evaluate -> dial pinned_resolved_ips only),
    /// and denied decision returns 403 without ever dialing.
    #[tokio::test]
    async fn g6b_resolves_once_and_dials_only_pinned_ips_and_blocks_on_deny() {
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let rebind_private_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let reviewer = Arc::new(MockTokenReviewer {
            expected_token: "valid-jwt-g6b".into(),
            pod_uid: "pod-uid-g6b".into(),
            calls: AtomicUsize::new(0),
        });
        let resolver = Arc::new(SequenceResolver {
            responses: Mutex::new(vec![vec![public_ip], vec![rebind_private_ip]]),
            calls: AtomicUsize::new(0),
        });
        let evaluator = Arc::new(MockEvaluator::allowing(1_000_000));
        let dialer = Arc::new(RecordingDialer::new_echo());
        let clock = Arc::new(ManualClock::new(1_000));
        let mediator = WebEgressMediator::new(
            Arc::clone(&reviewer),
            Arc::clone(&resolver),
            Arc::clone(&evaluator),
            Arc::clone(&dialer),
            Arc::clone(&clock),
            MediatorConfig::default(),
        );

        // Allowed CONNECT: resolver called ONCE, dialer receives ONLY [93.184.216.34], tunnel relays payload.
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let m = mediator.clone();
            async move { m.handle_connection(server).await.unwrap() }
        });
        client
            .write_all(
                b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer valid-jwt-g6b\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = [0u8; 39];
        client.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        client.shutdown().await.unwrap();
        assert_eq!(task.await.unwrap(), HandleOutcome::TunnelClosedCleanly);
        assert_eq!(
            resolver.calls.load(Ordering::SeqCst),
            1,
            "mediator must resolve DNS at most once (no second resolution)"
        );
        assert_eq!(
            dialer.dialed.lock().unwrap().as_slice(),
            &[(vec![public_ip], 443)]
        );

        // Denied CONNECT -> 403 and dialer NOT called again.
        evaluator.allow.store(false, Ordering::SeqCst);
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let m = mediator.clone();
            async move { m.handle_connection(server).await.unwrap() }
        });
        client
            .write_all(
                b"CONNECT evil.example.org:443 HTTP/1.1\r\nHost: evil.example.org:443\r\nProxy-Authorization: Bearer valid-jwt-g6b\r\n\r\n",
            )
            .await
            .unwrap();
        let resp = read_all_string(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 403 "));
        assert_eq!(task.await.unwrap(), HandleOutcome::PolicyDenied);
        assert_eq!(dialer.dialed.lock().unwrap().len(), 1);
    }

    /// OPUS-031 G6c: active tunnel is cut live when evaluator switches to deny at T+31s,
    /// and also fails closed if `pinned_resolved_ips` is empty.
    #[tokio::test]
    async fn g6c_periodic_reevaluation_cuts_tunnel_live_on_revocation_and_empty_pins() {
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let reviewer = Arc::new(MockTokenReviewer {
            expected_token: "valid-jwt-g6c".into(),
            pod_uid: "pod-uid-g6c".into(),
            calls: AtomicUsize::new(0),
        });
        let resolver = Arc::new(SequenceResolver {
            responses: Mutex::new(vec![vec![public_ip]]),
            calls: AtomicUsize::new(0),
        });
        let evaluator = Arc::new(MockEvaluator::allowing(10_000_000));
        let (dialer, _remote_peer) = RecordingDialer::new_hanging();
        let dialer = Arc::new(dialer);
        let clock = Arc::new(ManualClock::new(1_000));
        let mediator = WebEgressMediator::new(
            Arc::clone(&reviewer),
            Arc::clone(&resolver),
            Arc::clone(&evaluator),
            Arc::clone(&dialer),
            Arc::clone(&clock),
            MediatorConfig {
                reeval_interval_ms: 30_000,
                reeval_tick_sleep: Duration::from_millis(5),
            },
        );

        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let m = mediator.clone();
            async move { m.handle_connection(server).await.unwrap() }
        });
        client
            .write_all(
                b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer valid-jwt-g6c\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = [0u8; 39];
        client.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        // Revoke permit and advance manual clock by 31 seconds -> next tick cuts tunnel live.
        evaluator.allow.store(false, Ordering::SeqCst);
        clock.advance(31_000);
        let outcome = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("tunnel must close promptly on revocation")
            .unwrap();
        assert_eq!(outcome, HandleOutcome::TunnelRevoked);
        assert!(
            evaluator.calls.load(Ordering::SeqCst) >= 2,
            "periodic re-evaluation must have fired"
        );

        // Empty `pinned_resolved_ips` even when `allowed=true` -> fail-closed 403, never dials.
        evaluator.allow.store(true, Ordering::SeqCst);
        evaluator.return_empty_pinned.store(true, Ordering::SeqCst);
        let (dialer2, _peer2) = RecordingDialer::new_hanging();
        let dialer2 = Arc::new(dialer2);
        let mediator2 = WebEgressMediator::new(
            Arc::clone(&reviewer),
            Arc::clone(&resolver),
            Arc::clone(&evaluator),
            Arc::clone(&dialer2),
            Arc::clone(&clock),
            MediatorConfig::default(),
        );
        let (mut client2, server2) = tokio::io::duplex(4096);
        let task2 =
            tokio::spawn(async move { mediator2.handle_connection(server2).await.unwrap() });
        client2
            .write_all(
                b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer valid-jwt-g6c\r\n\r\n",
            )
            .await
            .unwrap();
        let resp2 = read_all_string(&mut client2).await;
        assert!(resp2.starts_with("HTTP/1.1 403 "));
        assert_eq!(task2.await.unwrap(), HandleOutcome::PolicyDenied);
        assert!(dialer2.dialed.lock().unwrap().is_empty());
    }

    /// CLD-025: one authenticated pod cannot hold more than MAX_TUNNELS_PER_POD tunnels.
    #[tokio::test]
    async fn one_pod_cannot_exceed_per_pod_tunnel_cap() {
        let mediator = WebEgressMediator::new(
            Arc::new(MockTokenReviewer {
                expected_token: "valid-projected-jwt-0123456789".into(),
                pod_uid: "pod-uid-cld025".into(),
                calls: AtomicUsize::new(0),
            }),
            Arc::new(SequenceResolver {
                responses: Mutex::new(vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]]),
                calls: AtomicUsize::new(0),
            }),
            Arc::new(MockEvaluator::allowing(1_000_000)),
            Arc::new(RecordingDialer::new_echo()),
            Arc::new(ManualClock::new(1_000)),
            MediatorConfig::default(),
        );
        let head = b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer valid-projected-jwt-0123456789\r\n\r\n";
        let mut open = Vec::new();
        for i in 0..=MAX_TUNNELS_PER_POD {
            let (mut client, server) = tokio::io::duplex(4096);
            let m = mediator.clone();
            let task = tokio::spawn(async move { m.handle_connection(server).await.unwrap() });
            client.write_all(head).await.unwrap();
            let mut buf = [0u8; 64];
            let n = client.read(&mut buf).await.unwrap();
            if i < MAX_TUNNELS_PER_POD {
                assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
                open.push((client, task));
            } else {
                assert!(
                    buf[..n].starts_with(b"HTTP/1.1 403 "),
                    "tunnel {i} must be refused"
                );
                assert_eq!(task.await.unwrap(), HandleOutcome::PolicyDenied);
            }
        }
        for (_client, task) in open {
            task.abort();
        }
    }

    /// Maps `tok.<uid>` to `<uid>` so one mediator can serve many pods.
    struct UidFromTokenReviewer;
    impl TokenReviewer for UidFromTokenReviewer {
        fn review_token<'a>(
            &'a self,
            token: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, MediatorError>> {
            let uid = token.strip_prefix("tok.").map(str::to_owned);
            Box::pin(async move { Ok(uid) })
        }
    }

    /// CLD-048: pods of one tenant share a per-tenant tunnel cap below the global pool.
    #[tokio::test]
    async fn cld_048_one_tenant_cannot_exceed_per_tenant_tunnel_cap() {
        let mediator = WebEgressMediator::new(
            Arc::new(UidFromTokenReviewer),
            Arc::new(SequenceResolver {
                responses: Mutex::new(vec![vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]]),
                calls: AtomicUsize::new(0),
            }),
            Arc::new(MockEvaluator::allowing(1_000_000)),
            Arc::new(RecordingDialer::new_echo()),
            Arc::new(ManualClock::new(1_000)),
            MediatorConfig::default(),
        );
        let head = |uid: &str| {
            format!(
                "CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer tok.{uid}\r\n\r\n"
            )
        };
        let mut open = Vec::new();
        // 3 pods x 16 tunnels of tenant A = 48 allowed, then every further tunnel is refused.
        for i in 0..MAX_TUNNELS_PER_TENANT {
            let uid = format!("tenant-a/pod-{}", i / MAX_TUNNELS_PER_POD);
            let (mut client, server) = tokio::io::duplex(4096);
            let m = mediator.clone();
            let task = tokio::spawn(async move { m.handle_connection(server).await.unwrap() });
            client.write_all(head(&uid).as_bytes()).await.unwrap();
            let mut buf = [0u8; 64];
            let n = client.read(&mut buf).await.unwrap();
            assert!(
                buf[..n].starts_with(b"HTTP/1.1 200"),
                "tunnel {i} must open"
            );
            open.push((client, task));
        }
        let (mut client, server) = tokio::io::duplex(4096);
        let m = mediator.clone();
        let task = tokio::spawn(async move { m.handle_connection(server).await.unwrap() });
        client
            .write_all(head("tenant-a/pod-9").as_bytes())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert!(
            buf[..n].starts_with(b"HTTP/1.1 403 "),
            "tenant A over cap must be refused"
        );
        assert_eq!(task.await.unwrap(), HandleOutcome::PolicyDenied);
        // Another tenant is unaffected.
        let (mut client_b, server_b) = tokio::io::duplex(4096);
        let m = mediator.clone();
        let task_b = tokio::spawn(async move { m.handle_connection(server_b).await.unwrap() });
        client_b
            .write_all(head("tenant-b/pod-0").as_bytes())
            .await
            .unwrap();
        let n = client_b.read(&mut buf).await.unwrap();
        assert!(
            buf[..n].starts_with(b"HTTP/1.1 200"),
            "tenant B must be accepted"
        );
        open.push((client_b, task_b));
        // Closing a tenant A tunnel frees one slot.
        let (client, task) = open.remove(0);
        drop(client);
        let _ = task.await;
        let (mut client, server) = tokio::io::duplex(4096);
        let m = mediator.clone();
        let task = tokio::spawn(async move { m.handle_connection(server).await.unwrap() });
        client
            .write_all(head("tenant-a/pod-9").as_bytes())
            .await
            .unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert!(
            buf[..n].starts_with(b"HTTP/1.1 200"),
            "slot must be released on close"
        );
        open.push((client, task));
        for (_client, task) in open {
            task.abort();
        }
    }
}
