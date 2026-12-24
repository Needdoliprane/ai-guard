//! Zero-Trust Web UI Reverse Proxy for Persistent Unleash Workspaces (Mandat 41).
//!
//! Surface mounted ONLY when Mode 2 AIFM is active (`state.aifm.is_some()`):
//! - `POST /ui-proxy/workspaces/{workspace_id}/_auth/exchange`
//! - `ANY      /ui-proxy/workspaces/{workspace_id}` with or without a trailing slash
//! - `ANY      /ui-proxy/workspaces/{workspace_id}/{*rest}`
//!
//! Security guarantees:
//! - Single-use `ui-ticket` exchanged atomically into an `HttpOnly; Secure; SameSite=Strict`
//!   `__Secure-aiguard_ws_ui` cookie bound cryptographically to `(tenant_id, owner_principal_id,
//!   workspace_id, generation)`.
//! - Every HTTP request, SSE stream, and WebSocket upgrade re-verifies session validity,
//!   exact workspace/owner/tenant scope (zero IDOR -> `403`), `RUNNING` state, and live
//!   `KillSwitchCoordinator` status.
//! - Subscribes to both `AifmService::subscribe_workspace_ui_revocations()` (pause/kill)
//!   and `KillSwitchCoordinator::subscribe()` (GuardPort revocations) to tear down live
//!   WebSockets (`CloseCode::Policy 1008`) and SSE streams immediately upon revocation.
//! - Strips all browser `Cookie`, `Authorization`, and client-supplied `x-aiguard-*` headers
//!   before injecting HMAC-SHA256 signed `x-aiguard-*` identity headers for `unleash-web`.

mod lifetime;

use super::GatewayState;
use crate::aifm::persistent_workspaces::{
    UI_PROXY_COOKIE_NAME, UI_PROXY_PATH_PREFIX, UiProxyAccessError, VerifiedUiProxySessionV1,
    sign_proxy_identity_headers_scoped,
};
use crate::guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message as WsMessage,
        protocol::{CloseFrame, Role, frame::coding::CloseCode},
    },
};
use uuid::Uuid;

const WS_RFC6455_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn derive_ws_accept_key(client_key: &[u8]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(client_key);
    ctx.update(WS_RFC6455_GUID);
    BASE64_STANDARD.encode(ctx.finish().as_ref())
}

fn generate_ws_client_key() -> Result<String, ()> {
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| ())?;
    Ok(BASE64_STANDARD.encode(nonce))
}

/// Perform a bounded RFC 6455 HTTP/1.1 WebSocket client upgrade on `tcp` with the
/// AI-Guard signed identity headers, returning the negotiated `Sec-WebSocket-Protocol`
/// (if any) and the upgraded `WebSocketStream<TcpStream>`.
async fn connect_upstream_websocket(
    mut tcp: TcpStream,
    host_header: &str,
    target_path: &str,
    subprotocol: Option<&str>,
    signed_headers: &[(&'static str, String)],
) -> Result<(WebSocketStream<TcpStream>, Option<String>), ()> {
    // CDX-GUARD-004: Validate upstream target path & authority via `http::Uri`
    // to prevent request-line smuggling or CR/LF injection.
    if host_header
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_control() || c.is_whitespace())
        || target_path
            .chars()
            .any(|c| c == '\r' || c == '\n' || c.is_control() || c.is_whitespace())
    {
        return Err(());
    }
    let validated_uri = axum::http::Uri::builder()
        .scheme("http")
        .authority(host_header)
        .path_and_query(target_path)
        .build()
        .map_err(|_| ())?;
    let safe_path_and_query = validated_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .ok_or(())?;

    let ws_key = generate_ws_client_key()?;
    let expected_accept = derive_ws_accept_key(ws_key.as_bytes());
    let mut req = format!(
        "GET {safe_path_and_query} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(proto) = subprotocol
        && !proto
            .chars()
            .any(|c| c == '\r' || c == '\n' || c.is_control())
    {
        req.push_str("Sec-WebSocket-Protocol: ");
        req.push_str(proto);
        req.push_str("\r\n");
    }
    for (k, v) in signed_headers {
        if !v.chars().any(|c| c == '\r' || c == '\n' || c.is_control()) {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes()).await.map_err(|_| ())?;
    tcp.flush().await.map_err(|_| ())?;

    // Read HTTP/1.1 101 Switching Protocols response headers (bounded to 8 KiB).
    let mut resp_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    let header_end = loop {
        if resp_buf.len() >= 8192 {
            return Err(());
        }
        let n = tcp.read(&mut byte).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break resp_buf.len();
        }
    };
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Response::new(&mut headers);
    let status = parsed.parse(&resp_buf[..header_end]).map_err(|_| ())?;
    if !status.is_complete() || parsed.code != Some(101) {
        return Err(());
    }
    let mut accept_ok = false;
    let mut negotiated_proto = None;
    for h in parsed.headers {
        if h.name.eq_ignore_ascii_case("sec-websocket-accept")
            && std::str::from_utf8(h.value).ok().map(str::trim) == Some(expected_accept.as_str())
        {
            accept_ok = true;
        } else if h.name.eq_ignore_ascii_case("sec-websocket-protocol")
            && let Ok(p) = std::str::from_utf8(h.value)
        {
            negotiated_proto = Some(p.trim().to_owned());
        }
    }
    if !accept_ok {
        return Err(());
    }
    let ws = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    Ok((ws, negotiated_proto))
}

pub(super) const UI_PROXY_EXCHANGE_TEMPLATE: &str =
    "/ui-proxy/workspaces/{workspace_id}/_auth/exchange";
pub(super) const UI_PROXY_ROOT_TEMPLATE: &str = "/ui-proxy/workspaces/{workspace_id}";
const UI_PROXY_INDEX_TEMPLATE: &str = "/ui-proxy/workspaces/{workspace_id}/";
pub(super) const UI_PROXY_WILDCARD_TEMPLATE: &str = "/ui-proxy/workspaces/{workspace_id}/{*rest}";

/// CSP for `/ui-proxy/workspaces/{workspace_id}/*`. It replaces the `unleash-web` CSP, so it must
/// stay at least as strict; CSP3 `'self'` already covers same-origin WebSockets and SSE. The
/// `style-src` hash is React Aria's static `usePress` style (A04-102), as in `unleash-web`
/// `STRICT_CSP`. PISTE-GUARD-04: `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`.
pub(super) const UI_PROXY_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const MAX_EXCHANGE_BODY_BYTES: usize = 4 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_HTTP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeTicketBody {
    ticket: String,
    #[serde(default)]
    data_workspace_id: Option<Uuid>,
}

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        // PISTE-GUARD-04: ticket exchange is strictly POST-only (no GET query-string ticket,
        // no cross-site GET login-CSRF exemption).
        .route(UI_PROXY_EXCHANGE_TEMPLATE, post(exchange_ticket_post))
        .route(UI_PROXY_ROOT_TEMPLATE, any(proxy_workspace_root))
        .route(UI_PROXY_INDEX_TEMPLATE, any(proxy_workspace_root))
        .route(UI_PROXY_WILDCARD_TEMPLATE, any(proxy_workspace_subpath))
}

pub(super) fn is_ui_proxy_template(template: &str) -> bool {
    matches!(
        template,
        UI_PROXY_EXCHANGE_TEMPLATE
            | UI_PROXY_ROOT_TEMPLATE
            | UI_PROXY_INDEX_TEMPLATE
            | UI_PROXY_WILDCARD_TEMPLATE
    )
}

pub(super) fn is_ui_proxy_path(path: &str) -> bool {
    path.strip_prefix(UI_PROXY_PATH_PREFIX)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
}

/// OPUS-033: canonical workspace targeted by a `/ui-proxy/workspaces/{id}/…` path.
pub(super) fn workspace_id_from_path(path: &str) -> Option<Uuid> {
    let tail = path.strip_prefix(UI_PROXY_PATH_PREFIX)?.strip_prefix('/')?;
    parse_workspace_id(tail.split('/').next()?)
}

fn parse_workspace_id(raw: &str) -> Option<Uuid> {
    let parsed = Uuid::parse_str(raw).ok()?;
    if parsed.is_nil() || parsed.to_string() != raw {
        return None;
    }
    Some(parsed)
}

fn invalid_workspace_id_response() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "invalid_workspace_id" })),
    )
        .into_response()
}

fn access_error_response(err: UiProxyAccessError) -> Response {
    match err {
        UiProxyAccessError::Unauthorized(reason) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "reason": reason })),
        )
            .into_response(),
        UiProxyAccessError::Forbidden(reason) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden", "reason": reason })),
        )
            .into_response(),
        UiProxyAccessError::Unavailable(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "service_unavailable", "reason": reason })),
        )
            .into_response(),
    }
}

fn apply_ui_proxy_security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(UI_PROXY_CSP),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// Strictly workspace-scoped session cookie (`PISTE-GUARD-04`):
/// `Path=/ui-proxy/workspaces/{workspace_id}; Secure; HttpOnly; SameSite=Strict`.
/// Never transmitted to `/auth/oidc/*`, `/api/v1/human/*`, or sibling workspaces.
fn build_session_cookie_header(workspace_id: Uuid, session_token: &str) -> Option<HeaderValue> {
    let raw = format!(
        "{UI_PROXY_COOKIE_NAME}={session_token}; Path={UI_PROXY_PATH_PREFIX}/{workspace_id}; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
    );
    HeaderValue::from_str(&raw).ok()
}

/// OPUS-195: Browsers send longer-`Path` cookies first (RFC 6265bis 5.8.3), so a sibling
/// origin can plant same-name cookies ahead of the session. Bounds validation work per request.
const MAX_SESSION_COOKIE_CANDIDATES: usize = 32;

fn extract_session_cookies(headers: &HeaderMap) -> Vec<String> {
    let mut found = Vec::new();
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((name, value)) = trimmed.split_once('=')
                && name.trim() == UI_PROXY_COOKIE_NAME
            {
                let v = value.trim();
                if !v.is_empty() && v.len() <= 256 {
                    found.push(v.to_owned());
                    if found.len() == MAX_SESSION_COOKIE_CANDIDATES {
                        return found;
                    }
                }
            }
        }
    }
    found
}

fn extract_optional_data_workspace_header(
    headers: &HeaderMap,
) -> Result<Option<Uuid>, &'static str> {
    let mut vals = headers
        .get_all(crate::observability::HEADER_DATA_WORKSPACE_ID)
        .iter();
    let Some(val) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err("duplicate_data_workspace_id");
    }
    let raw = val
        .to_str()
        .map_err(|_| "invalid_data_workspace_id")?
        .trim();
    let Some(parsed) = parse_workspace_id(raw) else {
        return Err("invalid_data_workspace_id");
    };
    Ok(Some(parsed))
}

fn shared_proxy_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
                .timeout(UPSTREAM_HTTP_TIMEOUT)
                .build()
                .ok()
        })
        .as_ref()
}

fn decode_form_component(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
                let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn parse_exchange_form_body(bytes: &[u8]) -> Result<ExchangeTicketBody, ()> {
    let raw = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut ticket: Option<String> = None;
    let mut data_workspace_id: Option<Uuid> = None;
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').ok_or(())?;
        let key = decode_form_component(k_raw)?;
        let value = decode_form_component(v_raw)?;
        match key.as_str() {
            "ticket" => {
                if ticket.is_some() {
                    return Err(());
                }
                ticket = Some(value);
            }
            "data_workspace_id" => {
                if data_workspace_id.is_some() {
                    return Err(());
                }
                if !value.trim().is_empty() {
                    let parsed = parse_workspace_id(value.trim()).ok_or(())?;
                    data_workspace_id = Some(parsed);
                }
            }
            _ => return Err(()),
        }
    }
    let ticket = ticket.filter(|t| !t.is_empty()).ok_or(())?;
    Ok(ExchangeTicketBody {
        ticket,
        data_workspace_id,
    })
}

fn spawn_touch_workspace_activity(
    service: &Arc<crate::aifm::AifmService>,
    session: &VerifiedUiProxySessionV1,
) {
    let svc = Arc::clone(service);
    let sess = session.clone();
    tokio::task::spawn_blocking(move || {
        svc.touch_persistent_workspace_activity_now(&sess);
    });
}

async fn exchange_ticket_post(
    State(state): State<GatewayState>,
    Path(workspace_raw): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(service) = state.aifm.as_ref().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(workspace_id) = parse_workspace_id(&workspace_raw) else {
        return invalid_workspace_id_response();
    };
    let header_dws = match extract_optional_data_workspace_header(&headers) {
        Ok(v) => v,
        Err(reason) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason }))).into_response();
        }
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_EXCHANGE_BODY_BYTES).await else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request" })),
        )
            .into_response();
    };
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(';').next().is_some_and(|mime| {
                mime.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        });
    let req: ExchangeTicketBody = if is_form {
        match parse_exchange_form_body(&bytes) {
            Ok(parsed) => parsed,
            Err(()) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            }
        }
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_request" })),
                )
                    .into_response();
            }
        }
    };
    if let (Some(body_id), Some(hdr_id)) = (req.data_workspace_id, header_dws)
        && body_id != hdr_id
    {
        return access_error_response(UiProxyAccessError::Forbidden(
            "data_workspace_scope_mismatch",
        ));
    }
    if req.data_workspace_id.is_some_and(|id| id.is_nil()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_data_workspace_id" })),
        )
            .into_response();
    }
    let expected_data_workspace_id = req.data_workspace_id.or(header_dws);
    let ks = std::sync::Arc::clone(state.kill_switch());
    let result = tokio::task::spawn_blocking(move || {
        service.exchange_persistent_workspace_ui_ticket_scoped(
            workspace_id,
            &req.ticket,
            expected_data_workspace_id,
            &ks,
        )
    })
    .await;
    let (raw_session, verified) = match result {
        Ok(Ok(ok)) => ok,
        Ok(Err(err)) => return access_error_response(err),
        Err(_) => return access_error_response(UiProxyAccessError::Unavailable("worker_failed")),
    };
    let Some(cookie) = build_session_cookie_header(workspace_id, &raw_session) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut payload = json!({
        "authenticated": true,
        "workspace_id": verified.workspace_id,
        "tenant_id": verified.tenant_id,
        "owner_principal_id": verified.owner_principal_id,
        "generation": verified.generation,
        "ui_base_path": format!("{UI_PROXY_PATH_PREFIX}/{}", verified.workspace_id),
        "expires_at": verified.expires_at,
    });
    if let Some(dws) = verified.data_workspace_id {
        payload["data_workspace_id"] = json!(dws);
    }
    if let Some(slug) = &verified.data_workspace_slug {
        payload["data_workspace_slug"] = json!(slug);
    }
    let mut resp = if is_form {
        let redirect_target = format!("{UI_PROXY_PATH_PREFIX}/{}/", verified.workspace_id);
        let Ok(location) = HeaderValue::from_str(&redirect_target) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
    } else {
        (StatusCode::OK, Json(payload)).into_response()
    };
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    resp.extensions_mut()
        .insert(crate::observability::ResponseLogMeta {
            tenant_id: Some(verified.tenant_id.to_string()),
            data_workspace_id: verified.data_workspace_id.map(|id| id.to_string()),
            actor_type: Some("user"),
            error_code: None,
        });
    apply_ui_proxy_security_headers(&mut resp);
    resp
}

async fn proxy_workspace_root(
    State(state): State<GatewayState>,
    Path(workspace_raw): Path<String>,
    request: Request,
) -> Response {
    proxy_workspace_inner(state, &workspace_raw, "", request).await
}

async fn proxy_workspace_subpath(
    State(state): State<GatewayState>,
    Path((workspace_raw, rest)): Path<(String, String)>,
    request: Request,
) -> Response {
    proxy_workspace_inner(state, &workspace_raw, &rest, request).await
}

fn signed_identity_headers(
    session: &VerifiedUiProxySessionV1,
    ts_unix: i64,
) -> Option<Vec<(&'static str, String)>> {
    let sig = sign_proxy_identity_headers_scoped(
        &session.proxy_hmac_key,
        session.tenant_id,
        &session.owner_principal_id,
        &session.owner_display_name,
        session.workspace_id,
        session.data_workspace_id,
        session.generation,
        ts_unix,
    )
    .ok()?;
    let mut out = vec![
        ("x-aiguard-tenant-id", session.tenant_id.to_string()),
        (
            "x-aiguard-owner-principal",
            session.owner_principal_id.clone(),
        ),
        (
            "x-aiguard-owner-display-name",
            session.owner_display_name.clone(),
        ),
        ("x-aiguard-workspace-id", session.workspace_id.to_string()),
        ("x-aiguard-generation", session.generation.to_string()),
        ("x-aiguard-auth-ts", ts_unix.to_string()),
        ("x-aiguard-auth-sig", sig),
    ];
    if let Some(dws_id) = session.data_workspace_id {
        out.push(("x-aiguard-data-workspace-id", dws_id.to_string()));
    }
    if let Some(slug) = &session.data_workspace_slug {
        out.push(("x-aiguard-data-workspace-slug", slug.clone()));
    }
    Some(out)
}

fn is_hop_by_hop_or_stripped_request_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-aiguard-")
        || matches!(
            lower.as_str(),
            "host"
                | "cookie"
                | "authorization"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
        )
}

/// OPUS-033: allowlist of upstream response headers. Origin-wide headers
/// (`Service-Worker-Allowed`, `Clear-Site-Data`, `Access-Control-*`, `Refresh`, `Link`,
/// `Set-Cookie`, CSP/XFO…) are never relayed; `Location` must stay inside the workspace.
fn forwarded_upstream_response_header(
    name: &HeaderName,
    value: &HeaderValue,
    request_path: &str,
    workspace_prefix: &str,
) -> bool {
    match name.as_str() {
        "location" => {
            let Ok(base) = reqwest::Url::parse(&format!("https://ws.invalid{request_path}")) else {
                return false;
            };
            value
                .to_str()
                .ok()
                .and_then(|raw| base.join(raw).ok())
                .is_some_and(|u| {
                    u.origin() == base.origin() && u.path().starts_with(workspace_prefix)
                })
        }
        "content-type"
        | "content-length"
        | "content-encoding"
        | "content-language"
        | "content-disposition"
        | "content-range"
        | "accept-ranges"
        | "cache-control"
        | "etag"
        | "last-modified"
        | "expires"
        | "vary"
        | "retry-after" => true,
        _ => false,
    }
}

fn revocation_matches_session(
    record: &KillSwitchRecord,
    session: &VerifiedUiProxySessionV1,
) -> bool {
    let my_tenant = session.tenant_id.to_string();
    if let KillSwitchScope::DataWorkspace {
        tenant_id,
        data_workspace_id,
    } = &record.scope
    {
        return *tenant_id == my_tenant && session.data_workspace_id == Some(*data_workspace_id);
    }
    crate::aifm::service::kill_switch_revokes_workspace_ui(
        record,
        &my_tenant,
        &session.owner_principal_id,
        session.workspace_id,
    )
}

fn build_upstream_target_path(rest: &str, query: Option<&str>) -> String {
    let clean_rest = rest.trim_start_matches('/');
    let mut path = format!("/{clean_rest}");
    if let Some(q) = query
        && !q.is_empty()
    {
        path.push('?');
        path.push_str(q);
    }
    path
}

async fn proxy_workspace_inner(
    state: GatewayState,
    workspace_raw: &str,
    rest: &str,
    request: Request,
) -> Response {
    let Some(service) = state.aifm.as_ref().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(workspace_id) = parse_workspace_id(workspace_raw) else {
        return invalid_workspace_id_response();
    };
    // OPUS-033: no Service Worker may be registered on the workspace UI origin.
    if request.headers().contains_key("service-worker") {
        return access_error_response(UiProxyAccessError::Forbidden("service_worker_refused"));
    }
    let candidates = extract_session_cookies(request.headers());
    if candidates.is_empty() {
        return access_error_response(UiProxyAccessError::Unauthorized("missing_session_cookie"));
    }
    // CDX-GUARD-005: Subscribe to revocation channels BEFORE validating the session so
    // zero window exists between durable check and live kill-switch/pause subscription.
    let mut ws_rev_rx = service.subscribe_workspace_ui_revocations();
    let mut ks_rx = state.kill_switch().subscribe();

    let ks = std::sync::Arc::clone(state.kill_switch());
    let svc_for_val = std::sync::Arc::clone(&service);
    let verified = match tokio::task::spawn_blocking(move || {
        let mut first_err = UiProxyAccessError::Unauthorized("missing_session_cookie");
        for (i, cookie_val) in candidates.iter().enumerate() {
            match svc_for_val.validate_persistent_workspace_ui_session(
                workspace_id,
                cookie_val,
                &ks,
            ) {
                Ok(v) => return Ok(v),
                Err(err) if i == 0 => first_err = err,
                Err(_) => {}
            }
        }
        Err(first_err)
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(err)) => return access_error_response(err),
        Err(_) => return access_error_response(UiProxyAccessError::Unavailable("worker_failed")),
    };

    // Vite emits ./assets/* links. A browser needs a directory URL to keep the workspace ID.
    if rest.is_empty()
        && !request.uri().path().ends_with('/')
        && request.method() == axum::http::Method::GET
        && !request.headers().contains_key(header::UPGRADE)
        && request
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| {
                accept
                    .split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case("text/html"))
            })
    {
        let mut location = format!("{UI_PROXY_PATH_PREFIX}/{workspace_id}/");
        if let Some(query) = request.uri().query() {
            location.push('?');
            location.push_str(query);
        }
        let mut response = (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, location)],
        )
            .into_response();
        apply_ui_proxy_security_headers(&mut response);
        return response;
    }

    let ts_unix = service.now_unix();
    let Some(signed_headers) = signed_identity_headers(&verified, ts_unix) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let is_ws_upgrade = request
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && request.headers().contains_key("sec-websocket-key");

    // The upstream and the downstream queue must observe the same end of access.
    let log_meta = crate::observability::ResponseLogMeta {
        tenant_id: Some(verified.tenant_id.to_string()),
        data_workspace_id: verified.data_workspace_id.map(|id| id.to_string()),
        actor_type: Some("user"),
        error_code: None,
    };
    let remaining = service.ui_session_remaining(verified.expires_at);
    let endpoint = verified.internal_ui_endpoint.clone();
    let activity_session = verified.clone();
    let end = lifetime::session_end(remaining, async move {
        wait_for_session_revocation(&mut ws_rev_rx, &mut ks_rx, &verified).await
    });
    let mut response = if is_ws_upgrade {
        proxy_websocket(
            &endpoint,
            signed_headers,
            rest,
            request,
            end,
            Arc::clone(&service),
            activity_session,
        )
        .await
    } else {
        proxy_http_or_sse(
            &endpoint,
            signed_headers,
            rest,
            request,
            end,
            Arc::clone(&service),
            activity_session,
        )
        .await
    };
    response.extensions_mut().insert(log_meta);
    response
}

async fn wait_for_session_revocation(
    ws_rev_rx: &mut tokio::sync::broadcast::Receiver<(Uuid, u64)>,
    ks_rx: &mut tokio::sync::broadcast::Receiver<(
        crate::guard_v1::kill_switch::KillSwitchRecord,
        Vec<String>,
    )>,
    session: &VerifiedUiProxySessionV1,
) {
    loop {
        tokio::select! {
            biased;
            rev = ws_rev_rx.recv() => {
                match rev {
                    Ok((ws_id, rev_gen))
                        if ws_id.is_nil()
                            || (ws_id == session.workspace_id && session.generation <= rev_gen) =>
                    {
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => return,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    _ => {}
                }
            }
            ks_ev = ks_rx.recv() => {
                match ks_ev {
                    Ok((record, _)) if revocation_matches_session(&record, session) => return,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => return,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    _ => {}
                }
            }
        }
    }
}

async fn proxy_http_or_sse(
    endpoint: &str,
    signed_headers: Vec<(&'static str, String)>,
    rest: &str,
    request: Request,
    end: lifetime::SessionEnd,
    service: Arc<crate::aifm::AifmService>,
    activity_session: VerifiedUiProxySessionV1,
) -> Response {
    let target_path = build_upstream_target_path(rest, request.uri().query());
    let base = endpoint.trim_end_matches('/');
    let upstream_url = format!("{base}{target_path}");
    let Ok(parsed_url) = reqwest::Url::parse(&upstream_url) else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return StatusCode::BAD_GATEWAY.into_response();
    }

    let corr = crate::observability::correlation_from_request(&request);
    let method = request.method().clone();
    let req_headers = request.headers().clone();
    let request_path = request.uri().path().to_owned();
    let workspace_prefix = format!(
        "{}/",
        request_path
            .splitn(5, '/')
            .take(4)
            .collect::<Vec<_>>()
            .join("/")
    );
    let body = tokio::select! {
        biased;
        _ = end.clone() => return access_error_response(UiProxyAccessError::Forbidden("workspace_revoked")),
        body = axum::body::to_bytes(request.into_body(), MAX_PROXY_BODY_BYTES) => body,
    };
    let Ok(body_bytes) = body else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };

    let Some(client) = shared_proxy_http_client() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };
    let mut builder = client.request(req_method, parsed_url);
    for (name, value) in &req_headers {
        if !is_hop_by_hop_or_stripped_request_header(name.as_str())
            && !name
                .as_str()
                .eq_ignore_ascii_case(crate::observability::HEADER_REQUEST_ID)
            && !name
                .as_str()
                .eq_ignore_ascii_case(crate::observability::HEADER_TRACEPARENT)
        {
            builder = builder.header(name.as_str(), value.as_bytes());
        }
    }
    builder = corr.apply_to_reqwest(builder);
    for (k, v) in &signed_headers {
        builder = builder.header(*k, v.as_str());
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    // CDX-GUARD-005: Cancel in-flight upstream HTTP/SSE dispatch immediately on revocation.
    let upstream_resp = tokio::select! {
        biased;
        _ = end.clone() => {
            return access_error_response(UiProxyAccessError::Forbidden("workspace_revoked"));
        }
        res = builder.send() => match res {
            Ok(resp) => resp,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_builder = Response::builder().status(status);
    for (name, value) in upstream_resp.headers() {
        if forwarded_upstream_response_header(name, value, &request_path, &workspace_prefix) {
            resp_builder = resp_builder.header(name, value);
        }
    }

    // Stream upstream chunks (supporting SSE `text/event-stream`) while watching Kill-Switch/Pause,
    // including during slow-client backpressure (`tx.send`).
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(16);
    let mut upstream_stream = upstream_resp.bytes_stream();
    let upstream_end = end.clone();
    let mut last_touch_unix = service.now_unix();
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                biased;
                _ = upstream_end.clone() => {
                    break;
                }
                chunk = upstream_stream.next() => chunk,
            };
            match chunk {
                Some(Ok(bytes)) => {
                    if !bytes.is_empty() {
                        let now = service.now_unix();
                        if now != last_touch_unix {
                            last_touch_unix = now;
                            spawn_touch_workspace_activity(&service, &activity_session);
                        }
                    }
                    let sent = tokio::select! {
                        biased;
                        _ = upstream_end.clone() => false,
                        res = tokio::time::timeout(Duration::from_secs(10), tx.send(Ok(bytes))) => {
                            matches!(res, Ok(Ok(())))
                        }
                    };
                    if !sent {
                        break;
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
    });

    let body = Body::from_stream(lifetime::buffered(rx, end));
    let mut resp = resp_builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    apply_ui_proxy_security_headers(&mut resp);
    resp
}

async fn proxy_websocket(
    endpoint: &str,
    signed_headers: Vec<(&'static str, String)>,
    rest: &str,
    request: Request,
    end: lifetime::SessionEnd,
    service: Arc<crate::aifm::AifmService>,
    activity_session: VerifiedUiProxySessionV1,
) -> Response {
    let Some(client_ws_key) = request
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let subprotocol = request
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let target_path = build_upstream_target_path(rest, request.uri().query());
    let Ok(base_url) = reqwest::Url::parse(endpoint) else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let Some(host) = base_url.host_str().map(str::to_owned) else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let Some(port) = base_url.port_or_known_default() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let host_header = format!("{host}:{port}");

    // CDX-GUARD-005: Cancel upstream TCP connect & WS handshake immediately on revocation.
    let tcp = tokio::select! {
        biased;
        _ = end.clone() => {
            return access_error_response(UiProxyAccessError::Forbidden("workspace_revoked"));
        }
        res = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port))) => {
            match res {
                Ok(Ok(stream)) => stream,
                _ => return StatusCode::BAD_GATEWAY.into_response(),
            }
        }
    };

    let corr = crate::observability::correlation_from_request(&request);
    let mut ws_upstream_headers = signed_headers;
    ws_upstream_headers.push((
        crate::observability::HEADER_REQUEST_ID,
        corr.request_id.clone(),
    ));
    ws_upstream_headers.push((
        crate::observability::HEADER_TRACEPARENT,
        corr.traceparent_value(),
    ));

    let (mut upstream_ws, negotiated_proto) = tokio::select! {
        biased;
        _ = end.clone() => {
            return access_error_response(UiProxyAccessError::Forbidden("workspace_revoked"));
        }
        res = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connect_upstream_websocket(
                tcp,
                &host_header,
                &target_path,
                subprotocol.as_deref(),
                &ws_upstream_headers,
            ),
        ) => match res {
            Ok(Ok(pair)) => pair,
            _ => return StatusCode::BAD_GATEWAY.into_response(),
        }
    };

    let accept_key = derive_ws_accept_key(client_ws_key.as_bytes());

    let on_upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let upgraded = tokio::select! {
            biased;
            _ = end.clone() => {
                let _ = upstream_ws.close(None).await;
                return;
            }
            res = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, on_upgrade) => match res {
                Ok(Ok(u)) => u,
                _ => {
                    let _ = upstream_ws.close(None).await;
                    return;
                }
            }
        };
        let mut client_ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        let close_revoked = WsMessage::Close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "workspace_revoked".into(),
        }));
        let mut last_touch_unix = service.now_unix();
        loop {
            tokio::select! {
                biased;
                _ = end.clone() => {
                    let _ = tokio::time::timeout(Duration::from_secs(2), client_ws.send(close_revoked.clone())).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), upstream_ws.send(close_revoked.clone())).await;
                    break;
                }
                msg = client_ws.next() => {
                    match msg {
                        Some(Ok(m)) => {
                            let is_close = matches!(m, WsMessage::Close(_));
                            let is_activity = matches!(m, WsMessage::Text(_) | WsMessage::Binary(_));
                            if is_activity {
                                let now = service.now_unix();
                                if now != last_touch_unix {
                                    last_touch_unix = now;
                                    service.touch_persistent_workspace_activity_now(&activity_session);
                                }
                            }
                            let ok = tokio::select! {
                                biased;
                                _ = end.clone() => {
                                    let _ = tokio::time::timeout(Duration::from_secs(2), client_ws.send(close_revoked.clone())).await;
                                    let _ = tokio::time::timeout(Duration::from_secs(2), upstream_ws.send(close_revoked.clone())).await;
                                    false
                                }
                                res = tokio::time::timeout(Duration::from_secs(10), upstream_ws.send(m)) => {
                                    matches!(res, Ok(Ok(())))
                                }
                            };
                            if !ok || is_close {
                                break;
                            }
                        }
                        Some(Err(_)) | None => {
                            let _ = upstream_ws.close(None).await;
                            break;
                        }
                    }
                }
                msg = upstream_ws.next() => {
                    match msg {
                        Some(Ok(m)) => {
                            let is_close = matches!(m, WsMessage::Close(_));
                            let is_activity = matches!(m, WsMessage::Text(_) | WsMessage::Binary(_));
                            if is_activity {
                                let now = service.now_unix();
                                if now != last_touch_unix {
                                    last_touch_unix = now;
                                    service.touch_persistent_workspace_activity_now(&activity_session);
                                }
                            }
                            let ok = tokio::select! {
                                biased;
                                _ = end.clone() => {
                                    let _ = tokio::time::timeout(Duration::from_secs(2), client_ws.send(close_revoked.clone())).await;
                                    let _ = tokio::time::timeout(Duration::from_secs(2), upstream_ws.send(close_revoked.clone())).await;
                                    false
                                }
                                res = tokio::time::timeout(Duration::from_secs(10), client_ws.send(m)) => {
                                    matches!(res, Ok(Ok(())))
                                }
                            };
                            if !ok || is_close {
                                break;
                            }
                        }
                        Some(Err(_)) | None => {
                            let _ = client_ws.close(None).await;
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut resp_builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key);
    if let Some(proto) = negotiated_proto {
        resp_builder = resp_builder.header("sec-websocket-protocol", proto);
    }
    resp_builder
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod opus_034_tests {
    use super::*;

    #[test]
    fn opus_034_guardport_owner_and_control_plane_revocations_end_the_ui_session() {
        let tenant = Uuid::new_v4();
        let workspace_id = Uuid::new_v4();
        let data_workspace_id = Uuid::new_v4();
        let session = VerifiedUiProxySessionV1 {
            session_id: Uuid::new_v4(),
            workspace_id,
            installation_id: Uuid::new_v4(),
            tenant_id: tenant,
            owner_principal_id: "alice@entreprise-a".into(),
            owner_display_name: "Alice Martin".into(),
            generation: 2,
            internal_ui_endpoint: "http://127.0.0.1:9".into(),
            proxy_hmac_key: vec![7; 32],
            expires_at: i64::MAX,
            data_workspace_id: Some(data_workspace_id),
            data_workspace_slug: None,
        };
        let matches = |scope: KillSwitchScope| {
            let record = KillSwitchRecord {
                revocation_id: "rev-opus-034".into(),
                scope,
                reason: "account_compromised".into(),
                actor_id: "security-admin".into(),
                revoked_at_ms: 1,
            };
            revocation_matches_session(&record, &session)
        };
        let subject = |tenant_id: Uuid, kind: &str, key: &str| KillSwitchScope::Subject {
            tenant_id: tenant_id.to_string(),
            subject_kind: kind.into(),
            subject_key: key.into(),
        };

        assert!(matches(subject(
            tenant,
            "principal",
            "principal:alice@entreprise-a"
        )));
        assert!(matches(subject(
            tenant,
            "control_plane",
            "control_plane:emergency-stop"
        )));

        assert!(!matches(subject(
            tenant,
            "principal",
            "principal:bob@entreprise-a"
        )));
        assert!(!matches(subject(
            Uuid::new_v4(),
            "principal",
            "principal:alice@entreprise-a"
        )));
        assert!(!matches(subject(
            Uuid::new_v4(),
            "control_plane",
            "control_plane:emergency-stop"
        )));
        assert!(!matches(KillSwitchScope::ProjectSubject {
            tenant_id: tenant.to_string(),
            project_id: "project-a".into(),
            subject_kind: "principal".into(),
            subject_key: "principal:alice@entreprise-a".into(),
        }));
        assert!(matches(KillSwitchScope::Tenant {
            tenant_id: tenant.to_string(),
        }));
        assert!(matches(KillSwitchScope::Mission {
            tenant_id: tenant.to_string(),
            mission_id: workspace_id,
        }));
        assert!(matches(KillSwitchScope::WorkerEgress {
            tenant_id: tenant.to_string(),
            session_id: workspace_id.to_string(),
            worker_id: String::new(),
        }));
        assert!(matches(KillSwitchScope::DataWorkspace {
            tenant_id: tenant.to_string(),
            data_workspace_id,
        }));
        assert!(!matches(KillSwitchScope::DataWorkspace {
            tenant_id: tenant.to_string(),
            data_workspace_id: Uuid::new_v4(),
        }));
    }
}

#[cfg(test)]
mod opus_111_tests {
    use super::*;

    fn directive<'a>(csp: &'a str, name: &str) -> &'a str {
        csp.split(';')
            .map(str::trim)
            .find_map(|item| item.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("directive {name} absente de {csp}"))
    }

    /// The proxy replaces the `unleash-web` CSP (`STRICT_CSP`), so it must not be weaker.
    #[test]
    fn opus_111_ui_proxy_csp_is_not_weaker_than_unleash_web() {
        let mut response = StatusCode::OK.into_response();
        apply_ui_proxy_security_headers(&mut response);
        let csp = response
            .headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok())
            .expect("CSP du proxy UI");

        assert_eq!(directive(csp, "connect-src"), "'self'");
        assert_eq!(
            directive(csp, "style-src"),
            "'self' 'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='"
        );
        assert!(!csp.contains("unsafe-inline"));
        assert_eq!(directive(csp, "img-src"), "'self' data:");
        assert_eq!(directive(csp, "font-src"), "'self'");
        assert_eq!(directive(csp, "script-src"), "'self'");
        assert_eq!(directive(csp, "frame-ancestors"), "'none'");
    }
}
