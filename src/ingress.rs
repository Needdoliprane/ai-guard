//! A fixed-destination HTTP ingress. Authentication remains in the upstream
//! gateway/dashboard; this process has no credentials or business authority.
use axum::{
    Json, Router,
    body::{Body, HttpBody},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use futures_util::StreamExt;
use serde_json::json;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

const MAX_URI: usize = 4096;
const MAX_BODY: usize = 262_144;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 16_384;
const MAX_CONCURRENT: usize = 64;
const MAX_UPLOADS: usize = 16;
// Unauthenticated slow uploads may never consume all upload slots, preserving
// guaranteed upload headroom for authenticated tenant POST bodies.
const MAX_UNAUTHENTICATED_UPLOADS: usize = 8;
// Per-peer-IP fairness cap inside MAX_UPLOADS so a single caller cannot bypass
// unauthenticated upload limits by attaching syntactically valid forged Bearer
// headers before upstream authentication.
const MAX_UPLOADS_PER_CALLER: usize = 4;
// Retained SSE and slow/chunked streaming responses share the total exchange
// cap, but cannot consume it completely. The remaining sixteen slots stay open
// for unary exchanges.
const MAX_SSE_EXCHANGES: usize = 48;
// Per-tenant/per-client fairness ceiling inside MAX_SSE_EXCHANGES so one or two
// tenants cannot monopolize all 48 global streaming slots.
const MAX_STREAMS_PER_KEY: usize = 16;
const MAX_UNARY_RESPONSE_BYTES: u64 = 262_144;

mod control;

/// Gateway-root control relay; callers mount it under the explicit `/control`
/// transport prefix. Authentication remains exclusively in the fixed gateway.
pub fn control_relay_router(upstream: &str) -> anyhow::Result<Router> {
    control::router(upstream)
}

/// Public ingestion and control share the published origin, never their upload
/// or exchange budgets. An unknown control target cannot fall back to public.
pub fn ingress_router_with_control(
    upstream: &str,
    control_upstream: &str,
) -> anyhow::Result<Router> {
    anyhow::ensure!(
        upstream_origin(upstream)? != upstream_origin(control_upstream)?,
        "control upstream must be a distinct dedicated origin"
    );
    Ok(ingress_router(upstream)?.nest("/control", control_relay_router(control_upstream)?))
}

struct StreamFairness {
    max_per_key: usize,
    active: Mutex<std::collections::HashMap<[u8; 16], usize>>,
}
impl StreamFairness {
    fn new(max_per_key: usize) -> Self {
        Self {
            max_per_key,
            active: Mutex::new(std::collections::HashMap::new()),
        }
    }
    fn try_acquire(self: &Arc<Self>, key: [u8; 16]) -> Option<StreamKeyLease> {
        let mut active = match self.active.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let count = active.get(&key).copied().unwrap_or(0);
        if count >= self.max_per_key {
            return None;
        }
        active.insert(key, count + 1);
        Some(StreamKeyLease {
            fairness: Arc::clone(self),
            key,
        })
    }
}
struct StreamKeyLease {
    fairness: Arc<StreamFairness>,
    key: [u8; 16],
}
impl Drop for StreamKeyLease {
    fn drop(&mut self) {
        let mut active = match self.fairness.active.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(count) = active.get_mut(&self.key) {
            if *count <= 1 {
                active.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

struct ExchangeLease {
    permit: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    stream_permit: Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    stream_key: Mutex<Option<StreamKeyLease>>,
    body_done: AtomicBool,
    finished: tokio::sync::Notify,
}
impl ExchangeLease {
    fn release(&self) {
        // The critical section cannot await. Recover a poisoned mutex during
        // cancellation so an already failed exchange cannot retain its slot.
        for permit in [&self.permit, &self.stream_permit] {
            match permit.lock() {
                Ok(mut permit) => {
                    permit.take();
                }
                Err(poisoned) => {
                    poisoned.into_inner().take();
                }
            }
        }
        match self.stream_key.lock() {
            Ok(mut lease) => {
                lease.take();
            }
            Err(poisoned) => {
                poisoned.into_inner().take();
            }
        }
    }
}
struct BodyLease(Arc<ExchangeLease>);
impl Drop for BodyLease {
    fn drop(&mut self) {
        self.0.body_done.store(true, Ordering::Release);
        self.0.release();
        self.0.finished.notify_one();
    }
}
struct PumpLease {
    lease: Arc<ExchangeLease>,
    terminal: Arc<AtomicU8>,
}
impl Drop for PumpLease {
    fn drop(&mut self) {
        if !self.lease.body_done.load(Ordering::Acquire) {
            // Includes timeout, cancellation and task abort before its first
            // poll. An unconsumed body must then expose an error, never EOF.
            self.terminal.store(2, Ordering::Release);
            self.lease.release();
        }
    }
}

#[derive(Clone, Copy)]
struct Timeouts {
    connect: Duration,
    headers: Duration,
    upload_total: Duration,
    upload_idle: Duration,
    chunk: Duration,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            headers: Duration::from_secs(15),
            upload_total: Duration::from_secs(5),
            upload_idle: Duration::from_secs(2),
            chunk: Duration::from_secs(30),
        }
    }
}
#[derive(Clone)]
struct Ingress {
    origin: reqwest::Url,
    client: reqwest::Client,
    uploads: Arc<tokio::sync::Semaphore>,
    unauthenticated_uploads: Arc<tokio::sync::Semaphore>,
    upload_fairness: Arc<StreamFairness>,
    concurrency: Arc<tokio::sync::Semaphore>,
    streams: Arc<tokio::sync::Semaphore>,
    stream_fairness: Arc<StreamFairness>,
    timeouts: Timeouts,
}

pub fn ingress_router(upstream: &str) -> anyhow::Result<Router> {
    router(upstream, Timeouts::default())
}

/// Reverse proxies (Traefik Pods) whose last `X-Forwarded-For` hop names the
/// browser on the dashboard relay (OPUS-028). Set only from operator flags.
#[derive(Clone)]
struct TrustedForwarders(Arc<[crate::egress::IpCidrV1]>);

pub fn trust_forwarders(router: Router, cidrs: Vec<crate::egress::IpCidrV1>) -> Router {
    router.layer(axum::Extension(TrustedForwarders(cidrs.into())))
}

/// Only the hop appended by a trusted forwarder is believed; otherwise the
/// TCP peer is the client. Hashed: no address travels further downstream.
fn relay_client_key(request: &Request) -> Option<axum::http::HeaderValue> {
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()?
        .0
        .ip()
        .to_canonical();
    let forwarded = request
        .extensions()
        .get::<TrustedForwarders>()
        .filter(|trusted| trusted.0.iter().any(|cidr| cidr.contains(peer)))
        .and_then(|_| {
            request
                .headers()
                .get_all("x-forwarded-for")
                .iter()
                .next_back()
        })
        .and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
    axum::http::HeaderValue::from_str(&crate::api::client_key_for_ip(forwarded.unwrap_or(peer)))
        .ok()
}

fn upstream_origin(upstream: &str) -> anyhow::Result<reqwest::Url> {
    let origin =
        reqwest::Url::parse(upstream).map_err(|_| anyhow::anyhow!("invalid upstream origin"))?;
    let authority_and_target = upstream
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    let user_info = authority_and_target
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .contains('@');
    // URL parsing normalizes dot segments and backslashes. Refuse an explicit
    // target before normalization can disguise it as an origin-only config.
    let raw_target = authority_and_target
        .find(['/', '?', '#'])
        .map(|start| &authority_and_target[start..])
        .unwrap_or_default();
    anyhow::ensure!(
        ["http", "https"].contains(&origin.scheme())
            && !authority_and_target.is_empty()
            && origin.host_str().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && !user_info
            && upstream.trim() == upstream
            && !upstream.contains('\\')
            && matches!(raw_target, "" | "/")
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "upstream must be an http(s) origin without credentials, path, query or fragment"
    );
    Ok(origin)
}

fn router(upstream: &str, timeouts: Timeouts) -> anyhow::Result<Router> {
    let state = Ingress {
        origin: upstream_origin(upstream)?,
        client: reqwest::Client::builder()
            .connect_timeout(timeouts.connect)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()?,
        uploads: Arc::new(tokio::sync::Semaphore::new(MAX_UPLOADS)),
        unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(MAX_UNAUTHENTICATED_UPLOADS)),
        upload_fairness: Arc::new(StreamFairness::new(MAX_UPLOADS_PER_CALLER)),
        concurrency: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT)),
        streams: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_EXCHANGES)),
        stream_fairness: Arc::new(StreamFairness::new(MAX_STREAMS_PER_KEY)),
        timeouts,
    };
    // /healthz goes to the real backend, like every other path. It must not
    // manufacture a healthy response when that service is unavailable.
    // /livez is the local process liveness probe ONLY (never queries upstream,
    // so an upstream gateway/dashboard restart never cascades into killing ingress).
    Ok(Router::new()
        .route("/livez", axum::routing::get(ingress_livez))
        .fallback(any(forward))
        .layer(axum::middleware::from_fn(|req, next| {
            crate::observability::http_observability_middleware(
                crate::observability::SERVICE_INGRESS,
                req,
                next,
            )
        }))
        .with_state(state))
}

async fn ingress_livez() -> Response {
    let mut response = (
        StatusCode::OK,
        Json(json!({"status": "ok", "liveness": true, "service": "ai-guard-ingress"})),
    )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

fn failure(status: StatusCode, message: &'static str) -> Response {
    let mut response = (status, Json(json!({"error":message}))).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers.get_all(header::CONTENT_TYPE).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b';')
            .next()
            .is_some_and(|media| {
                media
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"text/event-stream")
            })
    })
}

fn is_streaming_response(upstream: &reqwest::Response) -> bool {
    is_event_stream(upstream.headers())
        || upstream
            .headers()
            .get_all(header::TRANSFER_ENCODING)
            .iter()
            .any(|value| !value.is_empty())
        || upstream
            .content_length()
            .is_none_or(|length| length > MAX_UNARY_RESPONSE_BYTES)
}

fn bounded_headers(headers: &HeaderMap) -> bool {
    if headers.len() > MAX_HEADERS {
        return false;
    }
    let mut bytes = 0usize;
    for (name, value) in headers {
        bytes = bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        if bytes > MAX_HEADER_BYTES {
            return false;
        }
    }
    true
}

fn caller_bearer_digest(headers: &HeaderMap) -> Option<[u8; 16]> {
    use sha2::{Digest, Sha256};
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let token = value.to_str().ok()?.strip_prefix("Bearer ")?;
    if token.is_empty()
        || token.len() > 16_384
        || token
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"ingress-stream-bearer-v1:");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    Some(key)
}

fn upload_caller_key(request: &Request) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"ingress-upload-peer-v1:");
    if let Some(axum::extract::ConnectInfo(addr)) = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        match addr.ip() {
            std::net::IpAddr::V4(ip) => hasher.update(ip.octets()),
            std::net::IpAddr::V6(ip) => hasher.update(ip.octets()),
        }
    } else {
        hasher.update(b"local");
    }
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

fn stream_fairness_key(upstream_headers: &HeaderMap, caller_bearer: Option<[u8; 16]>) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    if let Some(tag) = upstream_headers
        .get(crate::api::STREAM_TENANT_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
    {
        let mut hasher = Sha256::new();
        hasher.update(b"ingress-stream-tenant-v1:");
        hasher.update(tag.as_bytes());
        let digest = hasher.finalize();
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        return key;
    }
    caller_bearer.unwrap_or([0u8; 16])
}

/// Validate all declared Content-Length headers and reject Transfer-Encoding
/// smuggling ambiguity before reading or forwarding the body.
fn validate_content_length(headers: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = lengths.next() else {
        return Ok(());
    };
    if lengths.next().is_some() || headers.contains_key(header::TRANSFER_ENCODING) {
        return Err((StatusCode::BAD_REQUEST, "En-têtes de requête invalides."));
    }
    let raw = first
        .to_str()
        .ok()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or((StatusCode::BAD_REQUEST, "En-têtes de requête invalides."))?;
    let declared = raw
        .parse::<u64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "En-têtes de requête invalides."))?;
    if declared > MAX_BODY as u64 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "Corps de requête trop volumineux.",
        ));
    }
    Ok(())
}

/// Parse all Connection values before deleting the header itself. A caller may
/// nominate any field as hop-by-hop, including fields unknown to this program.
pub(crate) fn end_to_end_headers(headers: &HeaderMap, request: bool) -> Result<HeaderMap, ()> {
    let mut nominated = Vec::new();
    for connection in headers.get_all(header::CONNECTION) {
        for token in connection.to_str().map_err(|_| ())?.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                nominated.push(HeaderName::from_bytes(token.as_bytes()).map_err(|_| ())?);
            }
        }
    }
    let mut filtered = headers.clone();
    for name in nominated {
        filtered.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "http2-settings",
        crate::api::STREAM_TENANT_HEADER,
        crate::api::RELAY_CLIENT_KEY_HEADER,
    ] {
        filtered.remove(name);
    }
    if request {
        filtered.remove(header::HOST);
        filtered.remove("forwarded");
        filtered.remove("x-real-ip");
        let forwarded = filtered
            .keys()
            .filter(|name| name.as_str().starts_with("x-forwarded-"))
            .cloned()
            .collect::<Vec<_>>();
        for name in forwarded {
            filtered.remove(name);
        }
    }
    Ok(filtered)
}

enum BodyFailure {
    Timeout,
    Incomplete,
    TooLarge,
}
impl IntoResponse for BodyFailure {
    fn into_response(self) -> Response {
        match self {
            Self::Timeout => failure(
                StatusCode::REQUEST_TIMEOUT,
                "Délai de lecture de la requête dépassé.",
            ),
            Self::Incomplete => failure(StatusCode::BAD_REQUEST, "Corps de requête incomplet."),
            Self::TooLarge => failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Corps de requête trop volumineux.",
            ),
        }
    }
}
async fn read_request(body: Body, timeout: Duration) -> Result<Vec<u8>, BodyFailure> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    loop {
        let chunk = match tokio::time::timeout(timeout, stream.next()).await {
            Err(_) => {
                return Err(BodyFailure::Timeout);
            }
            Ok(None) => return Ok(bytes),
            Ok(Some(Err(_))) => {
                return Err(BodyFailure::Incomplete);
            }
            Ok(Some(Ok(chunk))) => chunk,
        };
        if chunk.len() > MAX_BODY - bytes.len() {
            return Err(BodyFailure::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Match RFC 3986 / WHATWG dot segments `.` and `..`, including case-insensitive
/// percent-encoded dots (`%2e` / `%2E`).
fn is_dot_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut dots = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'.' {
            dots += 1;
            index += 1;
        } else if index + 2 < bytes.len()
            && bytes[index] == b'%'
            && bytes[index + 1] == b'2'
            && matches!(bytes[index + 2], b'e' | b'E')
        {
            dots += 1;
            index += 3;
        } else {
            return false;
        }
        if dots > 2 {
            return false;
        }
    }
    dots == 1 || dots == 2
}

/// Fail-closed ingress path check before WHATWG URL normalization (`Url::set_path`)
/// or upstream routing. Rejects `.`, `..`, `%2e`/`%2E` dot segments, backslashes,
/// `%5c`/`%5C`, `%2f`/`%2F`, malformed percent escapes, and control bytes.
fn valid_ingress_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.iter().any(|&b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return false;
    }
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return false;
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
            else {
                return false;
            };
            let decoded = (hi << 4) | lo;
            if matches!(decoded, b'/' | b'\\' | 0x00..=0x1f | 0x7f) {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    !path.split('/').any(is_dot_segment)
}

async fn forward(State(state): State<Ingress>, request: Request) -> Response {
    if request.uri().to_string().len() > MAX_URI {
        return failure(StatusCode::URI_TOO_LONG, "URI trop longue.");
    }
    if matches!(*request.method(), Method::CONNECT | Method::TRACE) {
        return failure(StatusCode::METHOD_NOT_ALLOWED, "Méthode non autorisée.");
    }
    if request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !valid_ingress_path(request.uri().path())
    {
        return failure(StatusCode::BAD_REQUEST, "Cible de requête invalide.");
    }
    if request.headers().contains_key(header::UPGRADE)
        || request
            .headers()
            .get_all(header::CONNECTION)
            .iter()
            .any(|value| {
                value.to_str().is_ok_and(|value| {
                    value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
                })
            })
    {
        return failure(
            StatusCode::BAD_REQUEST,
            "Changement de protocole non autorisé.",
        );
    }
    if !bounded_headers(request.headers()) {
        return failure(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "En-têtes de requête trop volumineux.",
        );
    }
    if let Err((status, message)) = validate_content_length(request.headers()) {
        return failure(status, message);
    }
    let caller_bearer = caller_bearer_digest(request.headers());
    let upload_peer = upload_caller_key(&request);
    let client_key = relay_client_key(&request);
    let corr = crate::observability::correlation_from_request(&request);
    let mut headers = match end_to_end_headers(request.headers(), true) {
        Ok(headers) => headers,
        Err(()) => return failure(StatusCode::BAD_REQUEST, "En-têtes de requête invalides."),
    };
    headers.remove(header::CONTENT_LENGTH);
    if let Some(key) = client_key {
        headers.insert(
            HeaderName::from_static(crate::api::RELAY_CLIENT_KEY_HEADER),
            key,
        );
    }
    corr.apply_to_header_map(&mut headers);
    // set_path/set_query preserve the configured authority; Host, forwarded
    // headers, absolute request targets and redirects cannot choose another one.
    let mut destination = state.origin.clone();
    destination.set_path(request.uri().path());
    if destination.origin() != state.origin.origin() || destination.path() != request.uri().path() {
        return failure(StatusCode::BAD_REQUEST, "Cible de requête invalide.");
    }
    destination.set_query(request.uri().query());
    let method = request.method().clone();
    // Bound the complete request before contacting the backend. In particular,
    // a chunked over-limit upload must not be partly applied upstream.
    // A request with an incomplete body must not reserve an exchange needed by
    // a bodyless control read. The body's state, not its method or declared
    // Content-Length, determines whether it needs upload admission.
    let body = request.into_body();
    let body = if body.is_end_stream() {
        Vec::new()
    } else {
        let Some(upload_caller) = state.upload_fairness.try_acquire(upload_peer) else {
            return failure(
                StatusCode::TOO_MANY_REQUESTS,
                "Trop de corps de requête simultanés.",
            );
        };
        let unauth_upload = if caller_bearer.is_none() {
            match state.unauthenticated_uploads.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return failure(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Trop de corps de requête simultanés.",
                    );
                }
            }
        } else {
            None
        };
        let upload = match state.uploads.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return failure(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Trop de corps de requête simultanés.",
                );
            }
        };
        let result = tokio::time::timeout(
            state.timeouts.upload_total,
            read_request(body, state.timeouts.upload_idle),
        )
        .await;
        // Both phases are bounded independently; an upload never holds its
        // permit while waiting for an exchange or streaming a response.
        drop(upload);
        drop(unauth_upload);
        drop(upload_caller);
        match result {
            Ok(Ok(body)) => body,
            Ok(Err(failure)) => return failure.into_response(),
            Err(_) => return BodyFailure::Timeout.into_response(),
        }
    };
    let permit = match state.concurrency.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return failure(
                StatusCode::TOO_MANY_REQUESTS,
                "Trop de requêtes simultanées.",
            );
        }
    };
    let call = state
        .client
        .request(method, destination)
        .headers(headers)
        .body(body)
        .send();
    let upstream = match tokio::time::timeout(state.timeouts.headers, call).await {
        Err(_) => {
            return failure(
                StatusCode::GATEWAY_TIMEOUT,
                "Délai de réponse du service dépassé.",
            );
        }
        Ok(Err(error)) if error.is_timeout() => {
            return failure(
                StatusCode::GATEWAY_TIMEOUT,
                "Délai de réponse du service dépassé.",
            );
        }
        Ok(Err(_)) => return failure(StatusCode::BAD_GATEWAY, "Service inaccessible."),
        Ok(Ok(upstream)) => upstream,
    };
    if upstream.status() == StatusCode::SWITCHING_PROTOCOLS {
        return failure(StatusCode::BAD_GATEWAY, "Réponse du service invalide.");
    }
    // Classify the fixed upstream response, never the request path, Accept
    // header or caller's claimed tenant. Inspect before hop-by-hop filtering,
    // so a Connection nomination cannot erase its streaming classification.
    let (stream_permit, stream_key) = if is_streaming_response(&upstream) {
        let key = stream_fairness_key(upstream.headers(), caller_bearer);
        let Some(key_lease) = state.stream_fairness.try_acquire(key) else {
            return failure(StatusCode::TOO_MANY_REQUESTS, "Trop de flux simultanés.");
        };
        match state.streams.clone().try_acquire_owned() {
            Ok(permit) => (Some(permit), Some(key_lease)),
            Err(_) => {
                return failure(StatusCode::TOO_MANY_REQUESTS, "Trop de flux simultanés.");
            }
        }
    } else {
        (None, None)
    };
    let headers = match end_to_end_headers(upstream.headers(), false) {
        Ok(headers) => headers,
        Err(()) => return failure(StatusCode::BAD_GATEWAY, "Réponse du service invalide."),
    };
    let status = upstream.status();
    let mut stream = upstream.bytes_stream();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    // Only an explicit upstream EOF is a successful terminal state. A pump
    // failure/abort must remain an error after any already queued chunk, even
    // when a full channel could not carry a separate error message.
    let terminal = Arc::new(AtomicU8::new(0));
    let pump_terminal = terminal.clone();
    let lease = Arc::new(ExchangeLease {
        permit: Mutex::new(Some(permit)),
        stream_permit: Mutex::new(stream_permit),
        stream_key: Mutex::new(stream_key),
        body_done: AtomicBool::new(false),
        finished: tokio::sync::Notify::new(),
    });
    let body_lease = BodyLease(lease.clone());
    let pump_lease = PumpLease {
        lease,
        terminal: pump_terminal.clone(),
    };
    tokio::spawn(async move {
        // Normal ownership lasts until Body completion/drop. This independent
        // guard can force release on errors even when that Body is not polled.
        let pump_lease = pump_lease;
        loop {
            let next = tokio::select! {
                biased;
                _ = sender.closed() => return,
                next = tokio::time::timeout(state.timeouts.chunk,stream.next()) => next,
            };
            let chunk = match next {
                Ok(Some(Ok(chunk))) => chunk,
                Ok(None) => {
                    pump_terminal.store(1, Ordering::Release);
                    break;
                }
                Ok(Some(Err(_))) | Err(_) => {
                    pump_terminal.store(2, Ordering::Release);
                    break;
                }
            };
            if !matches!(
                tokio::time::timeout(state.timeouts.chunk, sender.send(chunk)).await,
                Ok(Ok(()))
            ) {
                pump_terminal.store(2, Ordering::Release);
                break;
            }
        }
        drop(stream);
        drop(sender);
        if pump_terminal.load(Ordering::Acquire) == 1 {
            // EOF upstream alone does not consume the downstream body. Bound
            // final delivery too, while allowing its normal EOF/drop to release
            // the slot immediately. Notify remembers a completion before wait.
            let _ =
                tokio::time::timeout(state.timeouts.chunk, pump_lease.lease.finished.notified())
                    .await;
        }
    });
    let output = async_stream::stream! {
        let _lease = body_lease;
        while let Some(chunk) = receiver.recv().await { yield Ok::<_,std::io::Error>(chunk); }
        if terminal.load(Ordering::Acquire) != 1 {
            yield Err(std::io::Error::other("Flux du service interrompu ou délai dépassé."));
        }
    };
    let mut response = Response::new(Body::from_stream(output));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

#[cfg(test)]
#[path = "../tests/ingress_admission/slow_uploads.rs"]
mod admission_tests;

#[cfg(test)]
mod sse_recovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Server {
        url: String,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn serve(router: Router) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Server { url, task }
    }
    fn fast_timeouts() -> Timeouts {
        Timeouts {
            connect: Duration::from_millis(100),
            headers: Duration::from_millis(50),
            upload_total: Duration::from_millis(50),
            upload_idle: Duration::from_millis(50),
            chunk: Duration::from_millis(50),
        }
    }
    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn sse_budget_uses_upstream_media_type_and_releases_on_body_drop() {
        use tower::ServiceExt;
        let upstream = serve(Router::new().fallback(any(|request: Request| async move {
            if request.uri().path() == "/plain" {
                return "available".into_response();
            }
            let stream = async_stream::stream! {
                yield Ok::<_, std::io::Error>("data: ready\n\n");
                std::future::pending::<()>().await;
            };
            let mut response = Response::new(Body::from_stream(stream));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("TeXt/Event-Stream ; charset=utf-8"),
            );
            response.headers_mut().insert(
                header::CONNECTION,
                axum::http::HeaderValue::from_static("content-type"),
            );
            response
        })))
        .await;
        let state = Ingress {
            origin: reqwest::Url::parse(&upstream.url).unwrap(),
            client: client(),
            uploads: Arc::new(tokio::sync::Semaphore::new(MAX_UPLOADS)),
            unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(
                MAX_UNAUTHENTICATED_UPLOADS,
            )),
            upload_fairness: Arc::new(StreamFairness::new(MAX_UPLOADS_PER_CALLER)),
            // Small component budgets exercise the same real HTTP admission;
            // the separate multi-tenant regression uses the production caps.
            concurrency: Arc::new(tokio::sync::Semaphore::new(2)),
            streams: Arc::new(tokio::sync::Semaphore::new(1)),
            stream_fairness: Arc::new(StreamFairness::new(MAX_STREAMS_PER_KEY)),
            timeouts: Timeouts {
                headers: Duration::from_secs(5),
                chunk: Duration::from_secs(10),
                ..Timeouts::default()
            },
        };
        let router = Router::new().fallback(any(forward)).with_state(state);
        let request = |path| Request::builder().uri(path).body(Body::empty()).unwrap();
        let retained = router.clone().oneshot(request("/arbitrary")).await.unwrap();
        assert_eq!(retained.status(), StatusCode::OK);
        assert!(!retained.headers().contains_key(header::CONTENT_TYPE));
        let declined = router.clone().oneshot(request("/another")).await.unwrap();
        assert_eq!(declined.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(declined.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({"error":"Trop de flux simultanés."})
        );
        let ordinary = router.clone().oneshot(request("/plain")).await.unwrap();
        assert_eq!(ordinary.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(ordinary.into_body(), 100)
                .await
                .unwrap(),
            "available"
        );
        drop(retained);
        let next = router.oneshot(request("/arbitrary")).await.unwrap();
        assert_eq!(next.status(), StatusCode::OK);
        drop(next);
    }

    #[tokio::test]
    async fn headers_deadline_returns_generic_504_without_waiting_fifteen_seconds() {
        let upstream = serve(
            Router::new().fallback(any(|| async { std::future::pending::<Response>().await })),
        )
        .await;
        let ingress = serve(router(&upstream.url, fast_timeouts()).unwrap()).await;
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            client()
                .get(format!("{}/private?fixture-value=hidden", ingress.url))
                .bearer_auth("fixture-not-real")
                .send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let body = response.text().await.unwrap();
        for value in ["hidden", "fixture-not-real", &upstream.url] {
            assert!(!body.contains(value));
        }
    }

    #[tokio::test]
    async fn stalled_response_chunk_fails_the_stream_instead_of_a_complete_export() {
        let upstream = serve(Router::new().fallback(any(|| async {
            let stream = async_stream::stream! {
                yield Ok::<_,std::io::Error>("first");
                std::future::pending::<()>().await;
            };
            Response::new(Body::from_stream(stream))
        })))
        .await;
        let ingress = serve(router(&upstream.url, fast_timeouts()).unwrap()).await;
        let mut response = client().get(&ingress.url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.chunk().await.unwrap().unwrap(), "first");
        assert!(
            tokio::time::timeout(Duration::from_secs(2), response.chunk())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn stalled_request_body_times_out_before_contacting_backend() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let upstream = serve(Router::new().fallback(any(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "unexpected"
            }
        })))
        .await;
        let ingress = serve(router(&upstream.url, fast_timeouts()).unwrap()).await;
        let stream = async_stream::stream! {
            yield Ok::<_,std::io::Error>("partial");
            std::future::pending::<()>().await;
        };
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            client()
                .post(&ingress.url)
                .body(reqwest::Body::wrap_stream(stream))
                .send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn continuously_progressing_upload_has_a_total_deadline_and_releases_its_slot() {
        use tower::ServiceExt;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let upstream = serve(Router::new().fallback(any(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "available"
            }
        })))
        .await;
        let uploads = Arc::new(tokio::sync::Semaphore::new(1));
        let exchanges = Arc::new(tokio::sync::Semaphore::new(1));
        let held_exchange = exchanges.clone().try_acquire_owned().unwrap();
        let state = Ingress {
            origin: reqwest::Url::parse(&upstream.url).unwrap(),
            client: client(),
            uploads: uploads.clone(),
            unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(1)),
            upload_fairness: Arc::new(StreamFairness::new(MAX_UPLOADS_PER_CALLER)),
            concurrency: exchanges.clone(),
            streams: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_EXCHANGES)),
            stream_fairness: Arc::new(StreamFairness::new(MAX_STREAMS_PER_KEY)),
            timeouts: Timeouts {
                upload_total: Duration::from_secs(1),
                upload_idle: Duration::from_secs(120),
                ..Timeouts::default()
            },
        };
        let relay = Router::new().fallback(any(forward)).with_state(state);
        let chunks = Arc::new(AtomicUsize::new(0));
        let produced = chunks.clone();
        let stream = async_stream::stream! {
            loop {
                produced.fetch_add(1, Ordering::SeqCst);
                yield Ok::<_,std::io::Error>("x");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            relay.clone().oneshot(
                Request::builder()
                    .method(Method::POST)
                    .body(Body::from_stream(stream))
                    .unwrap(),
            ),
        )
        .await;
        let response = result.expect(
            "HARNESS INCONCLUSIVE: upload deadline did not settle; this is not a latency qualification",
        );
        assert!(
            chunks.load(Ordering::SeqCst) >= 2,
            "HARNESS INCONCLUSIVE: upload did not make progress before its deadline"
        );
        assert_eq!(response.unwrap().status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(uploads.available_permits(), 1);
        assert_eq!(exchanges.available_permits(), 0);
        drop(held_exchange);
        let response = relay
            .oneshot(Request::builder().body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            "available"
        );
        assert_eq!(exchanges.available_permits(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unpolled_export_times_out_releases_slot_and_later_reports_incomplete_body() {
        use tower::ServiceExt;
        let upstream = serve(Router::new().fallback(any(|| async {
            let stream = async_stream::stream! {
                for _ in 0..1024 { yield Ok::<_,std::io::Error>(vec![b'x';65_536]); }
            };
            Response::new(Body::from_stream(stream))
        })))
        .await;
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let state = Ingress {
            origin: reqwest::Url::parse(&upstream.url).unwrap(),
            client: client(),
            uploads: Arc::new(tokio::sync::Semaphore::new(MAX_UPLOADS)),
            unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(
                MAX_UNAUTHENTICATED_UPLOADS,
            )),
            upload_fairness: Arc::new(StreamFairness::new(MAX_UPLOADS_PER_CALLER)),
            concurrency: permits.clone(),
            streams: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_EXCHANGES)),
            stream_fairness: Arc::new(StreamFairness::new(MAX_STREAMS_PER_KEY)),
            timeouts: fast_timeouts(),
        };
        let response = Router::new()
            .fallback(any(forward))
            .with_state(state)
            .oneshot(
                Request::builder()
                    .uri("/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            permits.available_permits(),
            1,
            "unpolled downstream must not suspend the independent send deadline"
        );
        assert!(
            axum::body::to_bytes(response.into_body(), 70 * 1024 * 1024)
                .await
                .is_err(),
            "a queued chunk followed by send timeout must not become a clean EOF"
        );
    }

    #[tokio::test]
    async fn upstream_eof_keeps_slot_until_downstream_body_is_consumed_or_dropped() {
        use tower::ServiceExt;
        struct ActiveBody(Arc<AtomicUsize>);
        impl Drop for ActiveBody {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let active = Arc::new(AtomicUsize::new(0));
        let counter = active.clone();
        let upstream = serve(
            Router::new()
                .route(
                    "/live",
                    any(move || {
                        let counter = counter.clone();
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let guard = ActiveBody(counter);
                            let stream = async_stream::stream! {
                                let _guard = guard;
                                yield Ok::<_,std::io::Error>("pending");
                                std::future::pending::<()>().await;
                            };
                            Response::new(Body::from_stream(stream))
                        }
                    }),
                )
                .fallback(any(|| async { "complete" })),
        )
        .await;
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let mut timeouts = fast_timeouts();
        timeouts.chunk = Duration::from_secs(1);
        let state = Ingress {
            origin: reqwest::Url::parse(&upstream.url).unwrap(),
            client: client(),
            uploads: Arc::new(tokio::sync::Semaphore::new(MAX_UPLOADS)),
            unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(
                MAX_UNAUTHENTICATED_UPLOADS,
            )),
            upload_fairness: Arc::new(StreamFairness::new(MAX_UPLOADS_PER_CALLER)),
            concurrency: permits.clone(),
            streams: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_EXCHANGES)),
            stream_fairness: Arc::new(StreamFairness::new(MAX_STREAMS_PER_KEY)),
            timeouts,
        };
        let router = Router::new().fallback(any(forward)).with_state(state);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            permits.available_permits(),
            0,
            "upstream EOF alone must not release a normal response body slot"
        );
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            "complete"
        );
        assert_eq!(permits.available_permits(), 1);
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(permits.available_permits(), 0);
        drop(response);
        assert_eq!(
            permits.available_permits(),
            1,
            "drop before first poll must release its slot"
        );
        let response = router
            .oneshot(Request::builder().uri("/live").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 1);
        drop(response);
        assert_eq!(permits.available_permits(), 1);
        tokio::time::timeout(Duration::from_millis(500), async {
            while active.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("body drop must cancel upstream before its one-second read deadline");
    }

    #[tokio::test]
    async fn ingress_router_for_http_relay_has_no_control_route_and_rejects_bad_origins() {
        use tower::ServiceExt;
        for invalid in [
            "http://model:8080/prefix",
            "http://user:pass@model:8080",
            "http://model:8080?x=1",
            "ftp://model:8080",
        ] {
            assert!(ingress_router(invalid).is_err(), "{invalid}");
        }
        let upstream = serve(Router::new().fallback(any(|request: Request| async move {
            request.uri().path().to_string()
        })))
        .await;
        let router = ingress_router(&upstream.url).unwrap();
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/control/api/v1/control/protocol")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let forwarded_path = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(forwarded_path, "/control/api/v1/control/protocol");
    }

    #[test]
    fn valid_ingress_path_rejects_traversal_backslash_and_encoded_separators_while_accepting_normalized_paths()
     {
        for rejected in [
            "",
            "relative/path",
            "/.",
            "/..",
            "/api/./v1",
            "/api/../v1",
            "/api/v1/.",
            "/api/v1/..",
            "/%2e",
            "/%2E",
            "/api/%2e/v1",
            "/api/%2E/v1",
            "/api/%2e%2e/v1",
            "/api/%2E%2E/v1",
            "/api/%2e%2E/v1",
            "/api/%2E%2e/v1",
            "/api/.%2e/v1",
            "/api/.%2E/v1",
            "/api/%2e./v1",
            "/api/%2E./v1",
            "/\\",
            "/api\\..\\v1",
            "/api\\v1",
            "/api/%5c/v1",
            "/api/%5C/v1",
            "/api/%5c../v1",
            "/api/%2f/v1",
            "/api/%2F/v1",
            "/api/%2e%2f..",
            "/api/%00/v1",
            "/api/%2",
            "/api/%zz",
        ] {
            assert!(
                !valid_ingress_path(rejected),
                "path must be rejected fail-closed: {rejected:?}"
            );
        }

        for accepted in [
            "/",
            "/healthz",
            "/api/v1/status",
            "/api/v1/human/identity",
            "/api/v1/human/events/evt-1234",
            "/api/v1/workers/worker-1.2/transitions",
            "/assets/index-abc123.js",
            "/favicon.svg",
            "/api/v1/human/events/a%20b",
            "/api/v1/human/events/foo..bar",
        ] {
            assert!(
                valid_ingress_path(accepted),
                "valid normalized path must pass untouched: {accepted:?}"
            );
        }
    }

    #[tokio::test]
    async fn ingress_rejects_traversal_and_encoded_dot_segments_with_400_and_zero_upstream_calls() {
        use tower::ServiceExt;
        let public_calls = Arc::new(AtomicUsize::new(0));
        let public_counter = public_calls.clone();
        let public_upstream = serve(Router::new().fallback(any(move |request: Request| {
            let counter = public_counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                request.uri().path().to_string()
            }
        })))
        .await;
        let control_calls = Arc::new(AtomicUsize::new(0));
        let control_counter = control_calls.clone();
        let control_upstream = serve(Router::new().fallback(any(move |request: Request| {
            let counter = control_counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                request.uri().path().to_string()
            }
        })))
        .await;
        let router =
            ingress_router_with_control(&public_upstream.url, &control_upstream.url).unwrap();

        for rejected in [
            "/.",
            "/..",
            "/api/./v1",
            "/api/../v1/human/identity",
            "/api/v1/..",
            "/%2e",
            "/%2E",
            "/api/%2e/v1",
            "/api/%2E/v1",
            "/api/%2e%2e/control/api/v1/control/protocol",
            "/api/%2E%2E/v1",
            "/api/.%2e/v1",
            "/api/%2e./v1",
            "/api/%5c/v1",
            "/api/%5C../v1",
            "/api/%2f/v1",
            "/api/%2F../v1",
            "/control/%2e%2e/api/v1/human/identity",
            "/control/api/v1/../control/protocol",
            "/control/api/%5c/control/protocol",
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(rejected)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "traversal target must fail closed with 400: {rejected}"
            );
        }
        assert_eq!(
            public_calls.load(Ordering::SeqCst),
            0,
            "zero rejected requests may reach public upstream"
        );
        assert_eq!(
            control_calls.load(Ordering::SeqCst),
            0,
            "zero rejected requests may reach control upstream"
        );

        for valid in [
            "/healthz",
            "/api/v1/human/identity",
            "/assets/app.v1.js",
            "/api/v1/human/events/foo..bar",
        ] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(valid).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "valid path must pass untouched: {valid}"
            );
            let forwarded = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(forwarded, valid);
        }
        assert_eq!(public_calls.load(Ordering::SeqCst), 4);
        assert_eq!(control_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn v02_ingress_isolates_tenant_sse_fairness_slow_non_sse_exports_and_unauthenticated_uploads()
     {
        use tower::ServiceExt;
        let upstream = serve(Router::new().fallback(any(|request: Request| async move {
            let path = request.uri().path().to_string();
            let auth = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            // Upstream never sees client-spoofed internal stream-tenant header.
            assert!(
                request
                    .headers()
                    .get(crate::api::STREAM_TENANT_HEADER)
                    .is_none(),
                "ingress must strip inbound x-aiguard-stream-tenant"
            );
            match path.as_str() {
                "/sse" => {
                    let tenant_tag = if auth.contains("tenant-a") {
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    } else if auth.contains("tenant-b") {
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    } else {
                        "cccccccccccccccccccccccccccccccc"
                    };
                    let stream = async_stream::stream! {
                        yield Ok::<_, std::io::Error>("data: live\n\n");
                        std::future::pending::<()>().await;
                    };
                    let mut response = Response::new(Body::from_stream(stream));
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("text/event-stream"),
                    );
                    response.headers_mut().insert(
                        HeaderName::from_static(crate::api::STREAM_TENANT_HEADER),
                        axum::http::HeaderValue::from_static(tenant_tag),
                    );
                    response
                }
                "/export" => {
                    let stream = async_stream::stream! {
                        yield Ok::<_, std::io::Error>("{\"seq\":1}\n");
                        std::future::pending::<()>().await;
                    };
                    let mut response = Response::new(Body::from_stream(stream));
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        axum::http::HeaderValue::from_static("application/x-ndjson"),
                    );
                    response
                }
                "/unary" => "ok".into_response(),
                "/post" => "accepted".into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        })))
        .await;

        let state = Ingress {
            origin: reqwest::Url::parse(&upstream.url).unwrap(),
            client: client(),
            uploads: Arc::new(tokio::sync::Semaphore::new(2)),
            unauthenticated_uploads: Arc::new(tokio::sync::Semaphore::new(1)),
            upload_fairness: Arc::new(StreamFairness::new(1)),
            concurrency: Arc::new(tokio::sync::Semaphore::new(6)),
            streams: Arc::new(tokio::sync::Semaphore::new(4)),
            stream_fairness: Arc::new(StreamFairness::new(1)),
            timeouts: Timeouts {
                headers: Duration::from_secs(5),
                chunk: Duration::from_secs(10),
                upload_total: Duration::from_secs(5),
                upload_idle: Duration::from_secs(5),
                ..Timeouts::default()
            },
        };
        let router = Router::new().fallback(any(forward)).with_state(state);

        // 1. Per-tenant SSE fairness: tenant-a (with distinct bearers) is capped at 1,
        //    tenant-b at 1, leaving global stream headroom for victim tenant-c.
        let sse_a1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sse")
                    .header(header::AUTHORIZATION, "Bearer tenant-a-user-1")
                    .header(crate::api::STREAM_TENANT_HEADER, "spoofed")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_a1.status(), StatusCode::OK);
        assert!(
            sse_a1
                .headers()
                .get(crate::api::STREAM_TENANT_HEADER)
                .is_none(),
            "ingress must strip outbound x-aiguard-stream-tenant"
        );
        let sse_a2 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sse")
                    .header(header::AUTHORIZATION, "Bearer tenant-a-user-2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_a2.status(), StatusCode::TOO_MANY_REQUESTS);

        let sse_b1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sse")
                    .header(header::AUTHORIZATION, "Bearer tenant-b-user-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_b1.status(), StatusCode::OK);

        let sse_c1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/sse")
                    .header(header::AUTHORIZATION, "Bearer tenant-c-victim")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_c1.status(), StatusCode::OK);

        // 2. Slow non-SSE chunked /export responses consume the streaming sub-pool
        //    (4th of 4 stream slots) so a 5th streaming response is rejected 429
        //    while the 2 reserved unary slots stay open!
        let export_1 = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/export")
                    .header(header::AUTHORIZATION, "Bearer export-client-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_1.status(), StatusCode::OK);

        let export_overflow = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/export")
                    .header(header::AUTHORIZATION, "Bearer export-client-2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_overflow.status(), StatusCode::TOO_MANY_REQUESTS);

        let unary = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/unary")
                    .header(header::AUTHORIZATION, "Bearer tenant-c-victim")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unary.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(unary.into_body(), 1024).await.unwrap(),
            "ok"
        );
        drop((sse_a1, sse_b1, sse_c1, export_1));

        // 3. Saturating per-peer upload fairness / unauthenticated uploads from
        //    attacker IP (127.0.0.10) rejects both unauthenticated and forged-Bearer
        //    uploads from that IP with 429 while a legitimate tenant POST from
        //    another peer IP (127.0.0.20) still succeeds.
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let slow_body = async_stream::stream! {
            let _ = entered_tx.send(());
            yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{"));
            std::future::pending::<()>().await;
        };
        let slow_router = router.clone();
        let slow_task =
            tokio::spawn(async move {
                let mut req = Request::builder()
                    .method(Method::POST)
                    .uri("/post")
                    .body(Body::from_stream(slow_body))
                    .unwrap();
                req.extensions_mut().insert(axum::extract::ConnectInfo(
                    std::net::SocketAddr::from(([127, 0, 0, 10], 41001)),
                ));
                slow_router.oneshot(req).await.unwrap()
            });
        entered_rx.await.unwrap();

        let second_unauth_body = async_stream::stream! {
            yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{"));
            std::future::pending::<()>().await;
        };
        let mut second_unauth_req = Request::builder()
            .method(Method::POST)
            .uri("/post")
            .body(Body::from_stream(second_unauth_body))
            .unwrap();
        second_unauth_req
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 10],
                41002,
            ))));
        let second_unauth = router.clone().oneshot(second_unauth_req).await.unwrap();
        assert_eq!(second_unauth.status(), StatusCode::TOO_MANY_REQUESTS);

        // Even attaching a syntactically valid forged Bearer header from the same
        // attacker peer IP cannot bypass per-peer upload fairness!
        let forged_bearer_body = async_stream::stream! {
            yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{"));
            std::future::pending::<()>().await;
        };
        let mut forged_bearer_req = Request::builder()
            .method(Method::POST)
            .uri("/post")
            .header(header::AUTHORIZATION, "Bearer forged-attacker-token")
            .body(Body::from_stream(forged_bearer_body))
            .unwrap();
        forged_bearer_req
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 10],
                41003,
            ))));
        let forged_bearer = router.clone().oneshot(forged_bearer_req).await.unwrap();
        assert_eq!(forged_bearer.status(), StatusCode::TOO_MANY_REQUESTS);

        let authed_body = async_stream::stream! {
            yield Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{\"ok\":true}"));
        };
        let mut authed_req = Request::builder()
            .method(Method::POST)
            .uri("/post")
            .header(header::AUTHORIZATION, "Bearer tenant-c-victim")
            .body(Body::from_stream(authed_body))
            .unwrap();
        authed_req
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 20],
                42001,
            ))));
        let authed_post = router.clone().oneshot(authed_req).await.unwrap();
        assert_eq!(authed_post.status(), StatusCode::OK);
        slow_task.abort();
    }

    #[tokio::test]
    async fn hardening2_ingress_enforces_header_bounds_and_strict_content_length_validation() {
        use tower::ServiceExt;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let upstream = serve(Router::new().fallback(any(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        })))
        .await;
        let router = ingress_router(&upstream.url).unwrap();

        // > 64 headers rejected with 431.
        let mut too_many = Request::builder().uri("/healthz");
        for i in 0..=MAX_HEADERS {
            too_many = too_many.header(format!("x-h-{i}"), "v");
        }
        let response = router
            .clone()
            .oneshot(too_many.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );

        // > 16 KiB header bytes rejected with 431.
        let oversized_headers = Request::builder()
            .uri("/healthz")
            .header("x-big-a", "a".repeat(9000))
            .header("x-big-b", "b".repeat(9000))
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(oversized_headers).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );

        // Duplicate Content-Length rejected with 400.
        let dup_cl = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/events")
            .header(header::CONTENT_LENGTH, "10")
            .header(header::CONTENT_LENGTH, "10")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(dup_cl).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Non-ASCII-digit Content-Length ("+10") rejected with 400.
        let bad_cl = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/events")
            .header(header::CONTENT_LENGTH, "+10")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(bad_cl).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Content-Length + Transfer-Encoding ambiguity rejected with 400.
        let cl_te = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/events")
            .header(header::CONTENT_LENGTH, "10")
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(cl_te).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // Over-limit Content-Length rejected with 413.
        let big_cl = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/events")
            .header(header::CONTENT_LENGTH, (MAX_BODY + 1).to_string())
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(big_cl).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod opus_028_client_key_tests {
    use super::*;
    use tower::ServiceExt;

    async fn echo_upstream() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(any(|request: Request| async move {
            request
                .headers()
                .get_all(crate::api::RELAY_CLIENT_KEY_HEADER)
                .iter()
                .map(|value| value.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
                .join("|")
        }));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, task)
    }

    async fn relay(router: &Router, peer: [u8; 4], forwarded_for: &str) -> String {
        let forged = crate::api::client_key_for_ip([6, 6, 6, 6].into());
        let mut request = Request::builder()
            .uri("/auth/oidc/start")
            .header("x-forwarded-for", forwarded_for)
            .header(crate::api::RELAY_CLIENT_KEY_HEADER, forged)
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                peer, 40_000,
            ))));
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn opus_028_dashboard_relay_names_the_browser_only_from_a_trusted_forwarder() {
        let (upstream, _server) = echo_upstream().await;
        let key = |ip: [u8; 4]| crate::api::client_key_for_ip(ip.into());
        let traefik = crate::egress::IpCidrV1::parse("10.110.1.0/24").unwrap();
        let trusted = trust_forwarders(ingress_router(&upstream).unwrap(), vec![traefik]);
        // Traefik Pod: only the hop it appended names the browser; a forged key never passes.
        assert_eq!(
            relay(&trusted, [10, 110, 1, 23], "203.0.113.9, 192.168.1.64").await,
            key([192, 168, 1, 64])
        );
        // Any other peer: X-Forwarded-For is ignored, the TCP peer is the client.
        assert_eq!(
            relay(&trusted, [192, 168, 1, 66], "192.168.1.64").await,
            key([192, 168, 1, 66])
        );
        // No trusted forwarder (compose, gateway relay): the TCP peer, never the forged key.
        let plain = ingress_router(&upstream).unwrap();
        assert_eq!(
            relay(&plain, [10, 110, 1, 23], "192.168.1.64").await,
            key([10, 110, 1, 23])
        );
    }
}
