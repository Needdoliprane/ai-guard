//! Canonical OVPT structured JSON (NDJSON) logging and end-to-end request correlation
//! (`X-Request-ID` + W3C `traceparent`) for `ai-guard` (`gateway`, `dashboard`,
//! `ingress`, `setup-prepare`).
//!
//! Contract: `ovtp-ops/docs/logging-contract.md` (Mandat 45).
//! - Every stdout line is a single compact JSON object (`timestamp` RFC 3339 UTC `Z`,
//!   strict lowercase `level`, canonical `service`, `message`).
//! - Zero secrets: never logs `Authorization`, `Cookie`, `Set-Cookie`, tokens, API keys,
//!   PEM keys, query strings, or request/response bodies.
//! - Validates incoming `X-Request-ID` (`^[A-Za-z0-9._-]{8,64}$`) and W3C `traceparent`
//!   (`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`) strictly to prevent CRLF / log forging.

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};
use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use std::{
    io::Write,
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};
use uuid::Uuid;

pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const HEADER_TRACEPARENT: &str = "traceparent";
pub const HEADER_DATA_WORKSPACE_ID: &str = "x-aiguard-data-workspace-id";

pub const SERVICE_GATEWAY: &str = "ai-guard-gateway";
pub const SERVICE_DASHBOARD: &str = "ai-guard-dashboard";
pub const SERVICE_INGRESS: &str = "ai-guard-ingress";
pub const SERVICE_SETUP_PREPARE: &str = "setup-prepare";
pub const SERVICE_HTTP_RELAY: &str = "ai-guard-http-relay";
pub const SERVICE_MODEL_INGRESS: &str = "ai-guard-model-ingress";
pub const SERVICE_WEB_EGRESS_MEDIATOR: &str = "ai-guard-web-egress";

type SharedLogBuffer = Arc<Mutex<Vec<String>>>;

/// Optional in-process sink hook used by integration tests to capture emitted NDJSON lines
/// deterministically alongside normal `stdout` output.
static TEST_LOG_SINK: OnceLock<Mutex<Option<SharedLogBuffer>>> = OnceLock::new();

#[doc(hidden)]
pub struct LogCaptureGuard {
    lines: SharedLogBuffer,
}

impl LogCaptureGuard {
    /// Install a temporary log capture buffer for tests; restored automatically on `Drop`.
    pub fn install() -> Self {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let cell = TEST_LOG_SINK.get_or_init(|| Mutex::new(None));
        if let Ok(mut slot) = cell.lock() {
            *slot = Some(Arc::clone(&lines));
        }
        Self { lines }
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.lines.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for LogCaptureGuard {
    fn drop(&mut self) {
        if let Some(cell) = TEST_LOG_SINK.get()
            && let Ok(mut slot) = cell.lock()
        {
            *slot = None;
        }
    }
}

/// Canonical UTC RFC 3339 timestamp with `Z` suffix (`2026-12-11T10:15:42.123Z`).
pub fn now_rfc3339_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Strictly validate `X-Request-ID` (`^[A-Za-z0-9._-]{8,64}$`) against log forging / CRLF.
pub fn parse_valid_request_id(raw: &str) -> Option<&str> {
    if !(8..=64).contains(&raw.len()) {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Some(raw)
    } else {
        None
    }
}

/// Strictly validate W3C `traceparent` (`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
/// and reject all-zero trace_id or parent_span_id per W3C Trace Context specification.
pub fn parse_valid_traceparent(raw: &str) -> Option<(String, String, String)> {
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version != "00" || trace_id.len() != 32 || parent_span_id.len() != 16 || flags.len() != 2 {
        return None;
    }
    let is_lower_hex = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !is_lower_hex(trace_id) || !is_lower_hex(parent_span_id) || !is_lower_hex(flags) {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }
    Some((
        trace_id.to_owned(),
        parent_span_id.to_owned(),
        flags.to_owned(),
    ))
}

pub fn generate_request_id() -> String {
    format!("req_{}", Uuid::new_v4().simple())
}

pub fn generate_trace_id() -> String {
    Uuid::new_v4().simple().to_string()
}

pub fn generate_span_id() -> String {
    let full = Uuid::new_v4().simple().to_string();
    full[..16].to_owned()
}

/// Per-request correlation context carried in `Request::extensions()` and propagated
/// to every downstream HTTP/WebSocket call and HTTP response header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestCorrelation {
    pub request_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub trace_flags: String,
    pub explicit_request_id: bool,
}

impl RequestCorrelation {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let incoming_req_id = headers
            .get(HEADER_REQUEST_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(parse_valid_request_id);
        let (request_id, explicit_request_id) = match incoming_req_id {
            Some(valid) => (valid.to_owned(), true),
            None => (generate_request_id(), false),
        };
        let incoming_tp = headers
            .get(HEADER_TRACEPARENT)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(parse_valid_traceparent);
        let (trace_id, parent_span_id, trace_flags) = match incoming_tp {
            Some((tid, psid, flags)) => (tid, Some(psid), flags),
            None => (generate_trace_id(), None, "01".to_owned()),
        };
        Self {
            request_id,
            trace_id,
            span_id: generate_span_id(),
            parent_span_id,
            trace_flags,
            explicit_request_id,
        }
    }

    /// W3C `traceparent` header representing THIS hop (`00-<trace_id>-<span_id>-<flags>`).
    pub fn traceparent_value(&self) -> String {
        format!("00-{}-{}-{}", self.trace_id, self.span_id, self.trace_flags)
    }

    /// Attach validated `X-Request-ID` and `traceparent` headers onto a `reqwest::RequestBuilder`.
    pub fn apply_to_reqwest(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        builder
            .header(HEADER_REQUEST_ID, self.request_id.as_str())
            .header(HEADER_TRACEPARENT, self.traceparent_value())
    }

    /// Set (overwriting any invalid/spoofed incoming values) `X-Request-ID` and `traceparent`
    /// onto a `HeaderMap` for downstream forwarding.
    pub fn apply_to_header_map(&self, headers: &mut HeaderMap) {
        if let Ok(req_val) = HeaderValue::from_str(&self.request_id) {
            headers.insert(HeaderName::from_static(HEADER_REQUEST_ID), req_val);
        }
        if let Ok(tp_val) = HeaderValue::from_str(&self.traceparent_value()) {
            headers.insert(HeaderName::from_static(HEADER_TRACEPARENT), tp_val);
        }
    }

    /// Attach `X-Request-ID` and `traceparent` headers onto an outgoing HTTP `Response`.
    pub fn apply_to_response(&self, response: &mut Response) {
        self.apply_to_header_map(response.headers_mut());
    }
}

/// Optional structured response enrichment inserted by handlers into `Response::extensions()`.
#[derive(Clone, Debug, Default)]
pub struct ResponseLogMeta {
    pub tenant_id: Option<String>,
    pub data_workspace_id: Option<String>,
    pub actor_type: Option<&'static str>,
    pub error_code: Option<String>,
}

/// Defense-in-depth scrubbing of any free-form string before JSON serialization.
/// Guarantees zero raw Bearer tokens, JWTs, API keys, PEM blocks, or control chars in logs.
pub fn sanitize_log_text(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = clean.trim();
    if trimmed.contains("BEGIN ") && trimmed.contains("PRIVATE KEY") {
        return "[REDACTED_PEM]".to_owned();
    }
    let mut words = Vec::new();
    let mut prev_bearer = false;
    for token in trimmed.split_whitespace() {
        if prev_bearer {
            words.push("[REDACTED]");
            prev_bearer = false;
            continue;
        }
        if token.eq_ignore_ascii_case("bearer") {
            words.push("Bearer");
            prev_bearer = true;
            continue;
        }
        let looks_secret = token.starts_with("eyJ") && token.matches('.').count() >= 2
            || token.starts_with("sk-") && token.len() >= 16
            || token.starts_with("AIza") && token.len() >= 20
            || token.starts_with("dckr_pat_")
            || token.starts_with("dckr_oat_");
        if looks_secret {
            words.push("[REDACTED]");
        } else {
            words.push(token);
        }
    }
    words.join(" ")
}

/// Sanitize an HTTP path for logging: strictly strip any query/fragment (`?` / `#`)
/// and control characters so `?code=`, `?token=`, `?ticket=`, `?state=` can never leak.
pub fn sanitize_http_path(raw_path: &str) -> String {
    let base = raw_path.split(['?', '#']).next().unwrap_or("/");
    let clean: String = base.chars().filter(|c| !c.is_control()).take(256).collect();
    if clean.is_empty() {
        "/".to_owned()
    } else {
        clean
    }
}

fn emit_json_object(obj: &Map<String, Value>, to_stderr: bool) {
    let Ok(line) = serde_json::to_string(&Value::Object(obj.clone())) else {
        return;
    };
    if let Some(cell) = TEST_LOG_SINK.get()
        && let Ok(guard) = cell.lock()
        && let Some(sink) = guard.as_ref()
        && let Ok(mut buf) = sink.lock()
    {
        buf.push(line.clone());
    }
    if to_stderr {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{line}");
    } else {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
    }
}

/// Emit a canonical OVPT NDJSON lifecycle/service event (`service.started`, `service.stopped`, etc.)
/// to `stdout` (or `stderr` only for fatal startup/shutdown errors).
pub fn log_service_event(service: &str, level: &str, message: &str, extra: &[(&str, Value)]) {
    let normalized_level = match level {
        "debug" | "info" | "warn" | "error" => level,
        _ => "info",
    };
    let mut map = Map::new();
    map.insert("timestamp".into(), json!(now_rfc3339_utc()));
    map.insert("level".into(), json!(normalized_level));
    map.insert("service".into(), json!(service));
    map.insert("message".into(), json!(sanitize_log_text(message)));
    for (k, v) in extra {
        let safe_val = match v {
            Value::String(s) => Value::String(sanitize_log_text(s)),
            other => other.clone(),
        };
        map.insert((*k).to_owned(), safe_val);
    }
    emit_json_object(&map, false);
}

/// Non-fatal gateway warning (kill-switch, revocation, reconciliation) as one canonical
/// NDJSON `warn` line on `stdout`, instead of raw `eprintln!` text outside the contract.
pub(crate) fn gateway_warn(message: &str) {
    log_service_event(SERVICE_GATEWAY, "warn", message, &[]);
}

/// [`gateway_warn`] with structured `tenant_id` and optional `data_workspace_id` context fields.
pub(crate) fn gateway_warn_with(
    message: &str,
    tenant_id: Option<&str>,
    data_workspace_id: Option<Uuid>,
) {
    let mut extra = Vec::with_capacity(3);
    if let Some(tenant) = tenant_id.filter(|t| !t.is_empty()) {
        extra.push(("tenant_id", json!(tenant)));
    }
    if let Some(dws) = data_workspace_id.filter(|id| !id.is_nil()) {
        let dws_str = dws.to_string();
        extra.push(("workspace_id", json!(dws_str)));
        extra.push(("data_workspace_id", json!(dws_str)));
    }
    log_service_event(SERVICE_GATEWAY, "warn", message, &extra);
}

/// [`gateway_warn`] counterpart for a kill-switch background task that panicked.
pub(crate) fn gateway_error(message: &str) {
    log_service_event(SERVICE_GATEWAY, "error", message, &[]);
}

/// [`gateway_error`] with structured `tenant_id` and optional `data_workspace_id` context fields.
pub(crate) fn gateway_error_with(
    message: &str,
    tenant_id: Option<&str>,
    data_workspace_id: Option<Uuid>,
) {
    let mut extra = Vec::with_capacity(3);
    if let Some(tenant) = tenant_id.filter(|t| !t.is_empty()) {
        extra.push(("tenant_id", json!(tenant)));
    }
    if let Some(dws) = data_workspace_id.filter(|id| !id.is_nil()) {
        let dws_str = dws.to_string();
        extra.push(("workspace_id", json!(dws_str)));
        extra.push(("data_workspace_id", json!(dws_str)));
    }
    log_service_event(SERVICE_GATEWAY, "error", message, &extra);
}

fn default_error_code(status: StatusCode) -> Option<&'static str> {
    match status.as_u16() {
        400 => Some("HTTP_400_BAD_REQUEST"),
        401 => Some("HTTP_401_UNAUTHORIZED"),
        403 => Some("HTTP_403_FORBIDDEN"),
        404 => Some("HTTP_404_NOT_FOUND"),
        405 => Some("HTTP_405_METHOD_NOT_ALLOWED"),
        408 => Some("HTTP_408_REQUEST_TIMEOUT"),
        409 => Some("HTTP_409_CONFLICT"),
        413 => Some("HTTP_413_PAYLOAD_TOO_LARGE"),
        429 => Some("HTTP_429_TOO_MANY_REQUESTS"),
        500 => Some("HTTP_500_INTERNAL_ERROR"),
        502 => Some("HTTP_502_BAD_GATEWAY"),
        503 => Some("HTTP_503_SERVICE_UNAVAILABLE"),
        504 => Some("HTTP_504_GATEWAY_TIMEOUT"),
        code if code >= 500 => Some("HTTP_5XX_SERVER_ERROR"),
        code if code >= 400 => Some("HTTP_4XX_CLIENT_ERROR"),
        _ => None,
    }
}

fn infer_actor_type(path: &str, headers: &HeaderMap) -> &'static str {
    if path == "/healthz" || path == "/api/v1/status" || path == "/api/v1/gateway/status" {
        return "system";
    }
    if path.starts_with("/api/v1/installations") || path == "/v1" || path.starts_with("/v1/") {
        return "service";
    }
    if path.starts_with("/control/") || path == "/control" {
        return "worker";
    }
    if path.starts_with("/api/v1/human")
        || path.starts_with("/auth/oidc")
        || path.starts_with("/ui-proxy/")
    {
        let has_auth =
            headers.contains_key(header::AUTHORIZATION) || headers.contains_key(header::COOKIE);
        return if has_auth { "user" } else { "anonymous" };
    }
    "anonymous"
}

fn log_level_for_status(status: StatusCode) -> &'static str {
    if status.is_server_error() {
        "error"
    } else if status.is_client_error() {
        "warn"
    } else {
        "info"
    }
}

/// Axum middleware enforcing Mandat 45 on every HTTP surface (`ingress`, `dashboard`, `gateway`):
/// - Validates or initializes `(request_id, trace_id, span_id, parent_span_id)`.
/// - Injects `RequestCorrelation` into `request.extensions()` for downstream propagation.
/// - Attaches `X-Request-ID` and `traceparent` on EVERY HTTP response.
/// - Emits 1 compact OVPT NDJSON line on stdout (suppressing routine 200 `/healthz` Kubelet probes
///   unless the caller explicitly sent `X-Request-ID`).
pub async fn http_observability_middleware(
    service: &'static str,
    mut request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = request.method().as_str().to_owned();
    let path = sanitize_http_path(request.uri().path());
    let corr = RequestCorrelation::from_headers(request.headers());
    let default_actor = infer_actor_type(&path, request.headers());
    let header_data_workspace_id = request
        .headers()
        .get(HEADER_DATA_WORKSPACE_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|raw| {
            Uuid::parse_str(raw)
                .ok()
                .filter(|id| !id.is_nil() && id.to_string() == raw)
        })
        .map(|id| id.to_string());
    request.extensions_mut().insert(corr.clone());

    let mut response = next.run(request).await;
    let status = response.status();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    corr.apply_to_response(&mut response);

    // Avoid flooding VictoriaLogs with routine 5-second Kubelet /healthz probes,
    // while still logging /healthz failures or explicitly traced /healthz requests.
    let suppress_routine_healthz =
        path == "/healthz" && status == StatusCode::OK && !corr.explicit_request_id;
    if !suppress_routine_healthz {
        let meta = response.extensions().get::<ResponseLogMeta>().cloned();
        let actor_type = meta
            .as_ref()
            .and_then(|m| m.actor_type)
            .unwrap_or(default_actor);
        let mut map = Map::new();
        map.insert("timestamp".into(), json!(now_rfc3339_utc()));
        map.insert("level".into(), json!(log_level_for_status(status)));
        map.insert("service".into(), json!(service));
        map.insert("message".into(), json!("http.request.completed"));
        map.insert("request_id".into(), json!(corr.request_id));
        map.insert("trace_id".into(), json!(corr.trace_id));
        map.insert("span_id".into(), json!(corr.span_id));
        if let Some(parent) = &corr.parent_span_id {
            map.insert("parent_span_id".into(), json!(parent));
        }
        if let Some(tenant) = meta.as_ref().and_then(|m| m.tenant_id.as_deref())
            && !tenant.is_empty()
        {
            map.insert("tenant_id".into(), json!(sanitize_log_text(tenant)));
        }
        if let Some(dws) = meta
            .as_ref()
            .and_then(|m| m.data_workspace_id.as_deref())
            .or(header_data_workspace_id.as_deref())
            && !dws.is_empty()
        {
            let safe_dws = sanitize_log_text(dws);
            map.insert("workspace_id".into(), json!(safe_dws));
            map.insert("data_workspace_id".into(), json!(safe_dws));
        }
        map.insert("actor_type".into(), json!(actor_type));
        map.insert("http_method".into(), json!(method));
        map.insert("http_path".into(), json!(path));
        map.insert("http_status".into(), json!(status.as_u16()));
        map.insert("duration_ms".into(), json!(duration_ms));
        if let Some(code) = meta
            .as_ref()
            .and_then(|m| m.error_code.as_deref())
            .or_else(|| default_error_code(status))
        {
            map.insert("error_code".into(), json!(code));
        }
        emit_json_object(&map, false);
    }

    response
}

/// Extract correlation from `request.extensions()` or fall back to headers if middleware was bypassed.
pub fn correlation_from_request(request: &Request) -> RequestCorrelation {
    request
        .extensions()
        .get::<RequestCorrelation>()
        .cloned()
        .unwrap_or_else(|| RequestCorrelation::from_headers(request.headers()))
}
