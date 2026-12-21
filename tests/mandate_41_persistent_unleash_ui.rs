//! Mandat 41 — Qualification & Red-Team Integration Suite:
//! Persistent Unleash Workspaces (`aifm.persistent-workspace.v1`) + Zero-Trust Web UI Proxy.
//!
//! Exercises the REAL Axum gateway (`axum::serve`), REAL Mode 2 SQLite store (`aifm_control.sqlite`),
//! REAL `KillSwitchCoordinator`, REAL HTTP + SSE + RFC 6455 WebSocket proxying to a live loopback
//! `unleash-web` server verifying HMAC-SHA256 `x-aiguard-*` identity headers, full Red-Team matrix,
//! Docker & Kubernetes confinement audit, Mode 1 Standalone `404` non-regression, and live Docker
//! daemon `--internal` enforcement when Docker is running locally.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineRole, AifmService,
        AifmServiceRuntimeOptions, DockerPersistentWorkspaceBackend,
        PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceRecordV1, UI_PROXY_COOKIE_NAME,
        build_docker_run_args, build_kubernetes_workspace_network_policy,
        build_kubernetes_workspace_pod, build_kubernetes_workspace_pvc,
        verify_proxy_identity_signature,
    },
    api::{GatewayState, gateway_router},
    audit::Store,
    guard_v1::kill_switch::{KillSwitchRecord, KillSwitchScope},
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesJobError,
        MissionResourceProfileV1, MissionRuntimeBackend, ObservedJob, ObservedJobPod,
        RuntimeClassObservation,
    },
};
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use futures_util::{SinkExt, StreamExt};
use ring::digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as WsMessage, protocol::Role},
};
use uuid::Uuid;

const AIFM_OP_TOKEN: &str = "m41-aifm-operator-token-0000000000000001";
const AIFM_READ_TOKEN: &str = "m41-aifm-reader-token-0000000000000002";
const IMAGE_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const IMAGE_REF: &str = "docker.io/dolicorp/unleash-worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const READINESS_POLICY_JSON: &str = r#"{
  "allowed_argv": [["/usr/local/bin/unleash-worker"]],
  "denied_executables": [
    "sh","bash","curl","wget","rm","dd","mkfs","mount","umount",
    "sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"
  ]
}"#;
const BASE_NOW: i64 = 1_893_500_000;
const WS_RFC6455_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn derive_ws_accept(key: &[u8]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key);
    ctx.update(WS_RFC6455_GUID);
    BASE64_STANDARD.encode(ctx.finish().as_ref())
}

struct ManualClock(AtomicI64);
impl ManualClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }
    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::AcqRel);
    }
}
impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Minimal `MissionRuntimeBackend` stub (Mode 2 missions aren't launched in this suite).
struct NoopMissionBackend;
impl MissionRuntimeBackend for NoopMissionBackend {
    fn cluster_id(&self) -> &str {
        "m41-test-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async { Ok(None) })
    }
    fn create_job<'a>(&'a self, _: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        Box::pin(async { Err(KubernetesJobError::AlreadyExists) })
    }
    fn get_job<'a>(&'a self, _: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async { Ok(None) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async { Ok(DeleteJobOutcome::AlreadyAbsent) })
    }
}

/// Live loopback HTTP + SSE + RFC 6455 WebSocket server simulating `unleash-web` (Mandat 42).
/// Verifies `x-aiguard-*` HMAC-SHA256 signature on EVERY request and persists files to `volume_dir`.
struct LiveUnleashServer {
    endpoint: String,
    handle: JoinHandle<()>,
}

impl Drop for LiveUnleashServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn verify_incoming_signed_headers(
    headers: &HashMap<String, String>,
    hmac_key: &[u8],
) -> Result<(String, String, u64), &'static str> {
    // Ensure browser cookies were stripped by AI-Guard proxy.
    if headers.contains_key("cookie") || headers.contains_key("authorization") {
        return Err("browser_secret_header_leaked");
    }
    let tenant_raw = headers
        .get("x-aiguard-tenant-id")
        .ok_or("missing_tenant_id")?;
    let owner = headers
        .get("x-aiguard-owner-principal")
        .ok_or("missing_owner")?;
    let display = headers
        .get("x-aiguard-owner-display-name")
        .ok_or("missing_display_name")?;
    let ws_raw = headers
        .get("x-aiguard-workspace-id")
        .ok_or("missing_workspace_id")?;
    let gen_raw = headers
        .get("x-aiguard-generation")
        .ok_or("missing_generation")?;
    let ts_raw = headers.get("x-aiguard-auth-ts").ok_or("missing_ts")?;
    let sig = headers.get("x-aiguard-auth-sig").ok_or("missing_sig")?;

    let tenant_id = Uuid::parse_str(tenant_raw).map_err(|_| "bad_tenant_uuid")?;
    let workspace_id = Uuid::parse_str(ws_raw).map_err(|_| "bad_ws_uuid")?;
    let generation: u64 = gen_raw.parse().map_err(|_| "bad_generation")?;
    let ts_unix: i64 = ts_raw.parse().map_err(|_| "bad_ts")?;
    if !verify_proxy_identity_signature(
        hmac_key,
        tenant_id,
        owner,
        display,
        workspace_id,
        generation,
        ts_unix,
        sig,
    ) {
        return Err("invalid_hmac_signature");
    }
    Ok((owner.clone(), display.clone(), generation))
}

fn spawn_live_unleash_server(
    volume_dir: PathBuf,
    hmac_key: Vec<u8>,
) -> Result<LiveUnleashServer, PersistentWorkspaceBackendError> {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("bind mock unleash-web: {e}"), true)
    })?;
    std_listener.set_nonblocking(true).map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("set_nonblocking failed: {e}"), true)
    })?;
    let addr = std_listener.local_addr().map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("local_addr failed: {e}"), true)
    })?;
    let listener = TcpListener::from_std(std_listener).map_err(|e| {
        PersistentWorkspaceBackendError::new(format!("tokio listener failed: {e}"), true)
    })?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let vol = volume_dir.clone();
            let key = hmac_key.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut byte = [0u8; 1];
                while buf.len() < 16_384 {
                    match stream.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            buf.push(byte[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let mut raw_headers = [httparse::EMPTY_HEADER; 48];
                let mut req = httparse::Request::new(&mut raw_headers);
                if !matches!(req.parse(&buf), Ok(httparse::Status::Complete(_))) {
                    return;
                }
                let method = req.method.unwrap_or("GET").to_owned();
                let path = req.path.unwrap_or("/").to_owned();
                let mut headers = HashMap::new();
                for h in req.headers {
                    if let Ok(v) = std::str::from_utf8(h.value) {
                        headers.insert(h.name.to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let content_len: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; content_len];
                if content_len > 0 && stream.read_exact(&mut body).await.is_err() {
                    return;
                }

                let verified = match verify_incoming_signed_headers(&headers, &key) {
                    Ok(ok) => ok,
                    Err(reason) => {
                        let msg = format!(r#"{{"error":"{reason}"}}"#);
                        let resp = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            msg.len(),
                            msg
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                };
                let (owner, display, generation) = verified;

                // 1. WebSocket upgrade `/ws`
                if headers
                    .get("upgrade")
                    .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                    && let Some(ws_key) = headers.get("sec-websocket-key")
                {
                    let accept = derive_ws_accept(ws_key.as_bytes());
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
                    while let Some(Ok(msg)) = ws.next().await {
                        match msg {
                            WsMessage::Text(txt) => {
                                let reply = format!("echo:{txt}:owner={owner}:gen={generation}");
                                if ws.send(WsMessage::Text(reply.into())).await.is_err() {
                                    break;
                                }
                            }
                            WsMessage::Close(_) => break,
                            _ => {}
                        }
                    }
                    return;
                }

                // 2. SSE stream `/sse`
                if path == "/sse" {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n";
                    if stream.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for i in 1..=100 {
                        let ev = format!("data: tick-{i}-owner-{owner}\n\n");
                        if stream.write_all(ev.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                    return;
                }

                // 2b. Slow HTTP endpoint `/slow-http` (CDX-GUARD-005 in-flight cancellation test)
                if path == "/slow-http" {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    let msg = r#"{"slow":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        msg.len(),
                        msg
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                // OPUS-033: hostile origin-wide upstream response headers.
                if path == "/hostile-headers" {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nService-Worker-Allowed: /\r\nClear-Site-Data: \"*\"\r\nAccess-Control-Allow-Origin: https://evil.example\r\nAccess-Control-Allow-Credentials: true\r\nRefresh: 0; url=https://evil.example/\r\nContent-Length: 0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                // 3. Persistent workspace file write `/api/write`
                let state_file = vol.join("state.txt");
                if method == "POST" && path == "/api/write" {
                    let text = String::from_utf8_lossy(&body).to_string();
                    let _ = fs::write(&state_file, text.as_bytes());
                    let out = json!({
                        "written": text,
                        "owner": owner,
                        "generation": generation,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                // 4. Default HTTP state read `/api/state` or `/`
                let persisted = fs::read_to_string(&state_file).unwrap_or_default();
                let out = json!({
                    "service": "unleash-web",
                    "path": path,
                    "owner": owner,
                    "display_name": display,
                    "generation": generation,
                    "persisted_state": persisted,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    out.len(),
                    out
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(LiveUnleashServer {
        endpoint: format!("http://{addr}"),
        handle,
    })
}

/// Holds the next checkpoint once its archive is written: (written signal, release).
type CheckpointHold = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

/// Persistent backend using real on-disk workspace volumes + real loopback `unleash-web` servers.
struct LoopbackPersistentWorkspaceBackend {
    volumes_root: PathBuf,
    running: Mutex<HashMap<Uuid, LiveUnleashServer>>,
    fail_kill: std::sync::atomic::AtomicBool,
    fail_start: std::sync::atomic::AtomicBool,
    hold_checkpoint: Mutex<Option<CheckpointHold>>,
    /// Holds the next start inside the runtime call, before it touches the volume.
    hold_start: Mutex<Option<CheckpointHold>>,
}

impl LoopbackPersistentWorkspaceBackend {
    fn new(volumes_root: PathBuf) -> Self {
        fs::create_dir_all(&volumes_root).expect("create volumes_root");
        Self {
            volumes_root,
            running: Mutex::new(HashMap::new()),
            fail_kill: std::sync::atomic::AtomicBool::new(false),
            fail_start: std::sync::atomic::AtomicBool::new(false),
            hold_checkpoint: Mutex::new(None),
            hold_start: Mutex::new(None),
        }
    }

    fn volume_dir(&self, volume_name: &str) -> PathBuf {
        self.volumes_root.join(volume_name)
    }
}

impl PersistentWorkspaceBackend for LoopbackPersistentWorkspaceBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        proxy_hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        let hold = self.hold_start.lock().expect("lock hold").take();
        if let Some((entered, release)) = hold {
            let _ = entered.send(());
            let _ = release.recv();
        }
        let vol_dir = self.volume_dir(&record.volume_name);
        fs::create_dir_all(&vol_dir).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("create volume dir failed: {e}"), true)
        })?;
        let srv = spawn_live_unleash_server(vol_dir, proxy_hmac_key.to_vec())?;
        let endpoint = srv.endpoint.clone();
        self.running
            .lock()
            .expect("lock running")
            .insert(record.workspace_id, srv);
        if self.fail_start.load(Ordering::Acquire) {
            return Err(PersistentWorkspaceBackendError::new(
                "simulated failure after the workload was launched",
                true,
            ));
        }
        Ok(endpoint)
    }

    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        // Drop live server while keeping volume_dir intact!
        self.running
            .lock()
            .expect("lock running")
            .remove(&record.workspace_id);
        Ok(())
    }

    fn checkpoint_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        output_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        let vol_dir = self.volume_dir(&record.volume_name);
        let file = fs::File::create(output_path).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("create checkpoint tar.gz: {e}"), true)
        })?;
        let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(".", &vol_dir).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("tar workspace dir: {e}"), true)
        })?;
        let enc = tar
            .into_inner()
            .map_err(|e| PersistentWorkspaceBackendError::new(format!("finish tar: {e}"), true))?;
        enc.finish()
            .map_err(|e| PersistentWorkspaceBackendError::new(format!("finish gzip: {e}"), true))?;
        let bytes = fs::read(output_path).map_err(|e| {
            PersistentWorkspaceBackendError::new(format!("read checkpoint: {e}"), true)
        })?;
        let sha = hex::encode(Sha256::digest(&bytes));
        let hold = self.hold_checkpoint.lock().expect("lock hold").take();
        if let Some((written, release)) = hold {
            let _ = written.send(());
            let _ = release.recv();
        }
        Ok((sha, bytes.len() as u64))
    }

    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        if self.fail_kill.load(Ordering::Acquire) {
            return Err(PersistentWorkspaceBackendError::new(
                "simulated runtime destroy failure",
                true,
            ));
        }
        self.running
            .lock()
            .expect("lock running")
            .remove(&record.workspace_id);
        if remove_volume {
            let vol_dir = self.volume_dir(&record.volume_name);
            if vol_dir.exists() {
                fs::remove_dir_all(&vol_dir).map_err(|e| {
                    PersistentWorkspaceBackendError::new(format!("remove volume: {e}"), true)
                })?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct TestGatewayHarness {
    _temp: TempDir,
    addr: SocketAddr,
    tenant_id: Uuid,
    installation_id: Uuid,
    clock: Arc<ManualClock>,
    service: Arc<AifmService>,
    backend: Arc<LoopbackPersistentWorkspaceBackend>,
    state: GatewayState,
    server_task: JoinHandle<()>,
}

impl Drop for TestGatewayHarness {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

async fn boot_test_gateway() -> TestGatewayHarness {
    boot_test_gateway_with_origin(TEST_UI_PROXY_ORIGIN).await
}

async fn boot_test_gateway_with_origin(ui_proxy_origin: &str) -> TestGatewayHarness {
    let temp = TempDir::new().expect("tempdir");
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let aifm_dir = temp.path().join("aifm_state");
    fs::create_dir_all(&aifm_dir).expect("aifm_state");
    fs::set_permissions(&aifm_dir, fs::Permissions::from_mode(0o700)).expect("chmod aifm_state");
    let volumes_root = temp.path().join("volumes");

    let tenant_id = Uuid::new_v4();
    let installation_id = Uuid::new_v4();
    let clock = ManualClock::new(BASE_NOW);
    let initial_policy: Policy = serde_json::from_str(READINESS_POLICY_JSON).expect("policy");
    let options = AifmServiceRuntimeOptions {
        tenant_id,
        installation_id,
        max_active_missions: 8,
        policy_freshness_window_seconds: 30,
        watched_policy_file: None,
        worker_service_account: "ai-guard-unleash-workspace-worker".into(),
        workload_issuer: "https://issuer.local.invalid".into(),
        projected_token_audience: "aifm-c12".into(),
        projected_token_expiration_seconds: 600,
        gvisor_runtime_class_name: Some("gvisor".into()),
        gvisor_runtime_class_handler: Some("runsc".into()),
        worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
        allowed_images: vec![AifmAllowedImageV1 {
            image_digest: IMAGE_DIGEST.into(),
            image_ref: IMAGE_REF.into(),
        }],
    };
    let op_tok_path = temp.path().join("op.token");
    fs::write(&op_tok_path, AIFM_OP_TOKEN).expect("write op token");
    fs::set_permissions(&op_tok_path, fs::Permissions::from_mode(0o600)).expect("chmod op token");
    let read_tok_path = temp.path().join("read.token");
    fs::write(&read_tok_path, AIFM_READ_TOKEN).expect("write read token");
    fs::set_permissions(&read_tok_path, fs::Permissions::from_mode(0o600))
        .expect("chmod read token");

    let credentials = vec![
        AifmMachineCredentialConfig {
            credential_id: "aifm-op".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::MissionOperator,
            token_file: op_tok_path,
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineCredentialConfig {
            credential_id: "aifm-read".into(),
            principal_id: Uuid::new_v4(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::Read,
            token_file: read_tok_path,
            mtls_allowed_identities: Vec::new(),
        },
    ];
    let (service, _policy_handle, redactor) = AifmService::new(
        &aifm_dir,
        options,
        &credentials,
        initial_policy.clone(),
        READINESS_POLICY_JSON.as_bytes(),
        Arc::new(NoopMissionBackend),
        clock.clone(),
        &Redactor::new(Vec::new()),
    )
    .expect("AifmService::new");
    let backend = Arc::new(LoopbackPersistentWorkspaceBackend::new(volumes_root));
    service
        .attach_persistent_workspace_backend(backend.clone())
        .expect("attach backend");
    service
        .attach_ui_proxy_origin(ui_proxy_origin)
        .expect("attach ui_proxy_origin");

    let db_path = temp.path().join("gateway.sqlite");
    let store =
        Store::open(&db_path, Redactor::new(Vec::new()), 10_000).expect("open gateway store");
    let state = GatewayState::new(
        Arc::new(store),
        "runner-token-m41".into(),
        "viewer-token-m41".into(),
        initial_policy,
        None,
        Redactor::new(Vec::new()),
    )
    .with_aifm(service.clone(), redactor)
    .expect("with_aifm");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let addr = listener.local_addr().expect("local_addr");
    let router = gateway_router(state.clone());
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    TestGatewayHarness {
        _temp: temp,
        addr,
        tenant_id,
        installation_id,
        clock,
        service,
        backend,
        state,
        server_task,
    }
}

fn create_workspace_payload(owner: &str, display: &str, label: &str) -> Value {
    json!({
        "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
        "owner_principal_id": owner,
        "owner_display_name": display,
        "label": label,
        "image_digest": IMAGE_DIGEST,
        "runtime_kind": "docker",
        "resources": {
            "cpu_millicores": 1000,
            "memory_mib": 1024,
            "storage_gib": 10,
            "pids_limit": 256
        },
        "idle_sleep_secs": 1800,
        "ttl_secs": 86400,
        "c14_relay_config": {
            "relay_url": "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
            "model_profile_id": "claude-sonnet-managed",
            "mtls_secret_name": "unleash-worker-mtls",
            "guardport_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "return_url": "https://hector.dev.ovpt.test/workspaces",
            "internal_ui_port": 3000
        }
    })
}

#[test]
fn workspace_start_must_still_be_valid_when_the_runtime_returns() {
    use agentsandbox::aifm::{PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1};

    let mut record = workspace_record(PersistentWorkspaceRuntimeKindV1::Kubernetes);
    for state in [
        PersistentWorkspaceStateV1::Provisioning,
        PersistentWorkspaceStateV1::Paused,
    ] {
        record.state = state;
        let clock = ManualClock::new(record.expires_at - 1);
        assert!(record.can_start_at(clock.now_unix()));
        clock.advance(1);
        assert!(
            !record.can_start_at(clock.now_unix()),
            "{state:?} at expiry"
        );
        clock.advance(1);
        assert!(!record.can_start_at(clock.now_unix()));
    }
    record.state = PersistentWorkspaceStateV1::Killed;
    assert!(!record.can_start_at(BASE_NOW));
}

#[test]
fn workspace_start_cannot_outlive_a_pending_kill_request() {
    use agentsandbox::aifm::{PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1};

    let mut record = workspace_record(PersistentWorkspaceRuntimeKindV1::Kubernetes);
    for state in [
        PersistentWorkspaceStateV1::Provisioning,
        PersistentWorkspaceStateV1::Paused,
    ] {
        record.state = state;
        record.kill_reason = None;
        assert!(record.can_start_at(BASE_NOW));
        record.kill_reason = Some("operator stop".into());
        assert!(record.killed_at.is_none());
        assert!(!record.can_start_at(BASE_NOW), "{state:?} pending stop");
    }
}

#[test]
fn same_second_workspace_checkpoints_preserve_both_archives() {
    use agentsandbox::aifm::persistent_workspaces::workspace_checkpoint_target;

    let dir = TempDir::new().unwrap();
    let workspace_id = Uuid::new_v4();
    let (first_id, first) = workspace_checkpoint_target(workspace_id, BASE_NOW);
    let (second_id, second) = workspace_checkpoint_target(workspace_id, BASE_NOW);
    assert_ne!(first_id, second_id);
    fs::write(dir.path().join(&first), b"first").unwrap();
    fs::write(dir.path().join(&second), b"second").unwrap();
    assert_eq!(fs::read(dir.path().join(&first)).unwrap(), b"first");
    assert_eq!(fs::read(dir.path().join(&second)).unwrap(), b"second");
    assert_eq!(
        first,
        format!("ws-{workspace_id}-{BASE_NOW}-{first_id}.tar.gz")
    );
    assert_eq!(
        second,
        format!("ws-{workspace_id}-{BASE_NOW}-{second_id}.tar.gz")
    );
}

const TEST_UI_PROXY_ORIGIN: &str = "https://ws.aiguard.example.test";

fn extract_host_cookie_value(set_cookie: &str, expected_workspace_id: &str) -> String {
    assert!(
        set_cookie.starts_with(&format!("{UI_PROXY_COOKIE_NAME}=")),
        "expected {UI_PROXY_COOKIE_NAME} cookie, got: {set_cookie}"
    );
    let expected_path = format!("Path=/ui-proxy/workspaces/{expected_workspace_id}");
    assert!(
        set_cookie.contains(&expected_path),
        "PISTE-GUARD-04: cookie must be strictly scoped to {expected_path}, got: {set_cookie}"
    );
    assert!(
        !set_cookie.contains("Path=/;"),
        "PISTE-GUARD-04: cookie must never use broad Path=/, got: {set_cookie}"
    );
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(
        set_cookie.contains("SameSite=Strict"),
        "PISTE-GUARD-04: cookie must use SameSite=Strict, got: {set_cookie}"
    );
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned()
}

/// Dial a real RFC 6455 WebSocket directly against the gateway's `/ui-proxy/workspaces/{id}/ws`
/// endpoint with real browser `Origin` / `Sec-Fetch-Site` / `Sec-Fetch-Mode` headers (`NEW-GUARD-01`),
/// returning `(http_status, Option<WebSocketStream>)`.
async fn dial_proxy_websocket_with_origin(
    addr: SocketAddr,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> (u16, Option<WebSocketStream<TcpStream>>) {
    let mut tcp = TcpStream::connect(addr).await.expect("connect gateway ws");
    let ws_key = BASE64_STANDARD.encode(b"0123456789abcdef");
    let expected_accept = derive_ws_accept(ws_key.as_bytes());
    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: ws.aiguard.example.test\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-Fetch-Mode: websocket\r\n\
         x-aiguard-owner-principal: spoofed-ws-attacker\r\n"
    );
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    if let Some(sfs) = sec_fetch_site {
        req.push_str(&format!("Sec-Fetch-Site: {sfs}\r\n"));
    }
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {UI_PROXY_COOKIE_NAME}={c}\r\n"));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes()).await.expect("write ws req");
    tcp.flush().await.expect("flush ws req");

    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while resp_buf.len() < 8192 {
        let n = tcp.read(&mut byte).await.expect("read ws resp");
        if n == 0 {
            break;
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Response::new(&mut headers);
    parsed.parse(&resp_buf).expect("parse ws response");
    let code = parsed.code.expect("ws response status");
    if code != 101 {
        return (code, None);
    }
    let accept_ok = parsed.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("sec-websocket-accept")
            && std::str::from_utf8(h.value).ok().map(str::trim) == Some(expected_accept.as_str())
    });
    assert!(accept_ok, "gateway returned invalid Sec-WebSocket-Accept");
    let ws = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    (code, Some(ws))
}

async fn dial_proxy_websocket(
    addr: SocketAddr,
    path: &str,
    cookie: Option<&str>,
) -> (u16, Option<WebSocketStream<TcpStream>>) {
    dial_proxy_websocket_with_origin(
        addr,
        path,
        cookie,
        Some(TEST_UI_PROXY_ORIGIN),
        Some("same-origin"),
    )
    .await
}

// Hold the SQLite writer so a late subscriber can join after the initial broadcast cutoff
// and before the durable revocation commits, without relying on timing sleeps.
async fn revoke_with_late_subscriber(
    gw: &TestGatewayHarness,
    request: reqwest::RequestBuilder,
    workspace_id: &str,
    generation: u64,
) -> reqwest::Response {
    let mut observer = rusqlite::Connection::open(gw.service.store().db_path()).unwrap();
    let writer = observer
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let mut early = gw.service.subscribe_workspace_ui_revocations();
    let pending = tokio::spawn(request.send());
    let cutoff = tokio::time::timeout(Duration::from_secs(3), early.recv())
        .await
        .expect("cut existing streams before waiting for SQLite")
        .unwrap();
    assert_eq!(cutoff, (Uuid::parse_str(workspace_id).unwrap(), generation));
    let mut late = gw.service.subscribe_workspace_ui_revocations();
    writer.rollback().unwrap();
    let response = pending.await.unwrap().unwrap();
    assert_eq!(
        late.try_recv()
            .expect("confirm revocation after committing the change"),
        cutoff
    );
    response
}

async fn provision_workspace(
    gw: &TestGatewayHarness,
    client: &reqwest::Client,
) -> (String, String, String) {
    let base = format!("http://{}", gw.addr);
    let inst = gw.installation_id;

    // 1. Create workspace
    let create_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&create_workspace_payload(
            "alice@entreprise-a",
            "Alice Martin",
            "Audit Unleash Tâche X-Y",
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
    let volume_name = created["volume_name"].as_str().unwrap().to_owned();
    assert_eq!(created["state"], "PROVISIONING");
    assert_eq!(created["generation"], 1);
    assert_eq!(
        created["ui_base_path"],
        format!("/ui-proxy/workspaces/{ws_id}")
    );

    // 2. List & Get with owner header filter
    let list_resp = client
        .get(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_READ_TOKEN)
        .header("x-aiguard-owner-principal", "alice@entreprise-a")
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value = list_resp.json().await.unwrap();
    assert_eq!(list_json["items"].as_array().unwrap().len(), 1);

    // 3. Start workspace
    let start_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let started: Value = start_resp.json().await.unwrap();
    assert_eq!(started["state"], "RUNNING");
    assert_eq!(started["generation"], 2);

    // A repeated start/resume on a RUNNING workspace MUST return 409 without replacing the container.
    for action in ["start", "resume"] {
        let duplicate = client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/{action}"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    }

    // 4. Issue single-use UI ticket
    let ticket_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "alice@entreprise-a",
            "owner_display_name": "Alice Martin",
            "ttl_seconds": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::CREATED);
    let ticket_json: Value = ticket_resp.json().await.unwrap();
    let ticket = ticket_json["ticket"].as_str().unwrap().to_owned();
    assert_eq!(ticket.len(), 64);
    (ws_id, volume_name, ticket)
}

async fn open_workspace_ui(
    client: &reqwest::Client,
    base: &str,
    ws_id: &str,
    ticket: &str,
) -> String {
    // Valid same-origin POST exchange with real browser Origin header -> 200 OK
    let exch_resp = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("host", "ws.aiguard.example.test")
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch_resp.status(), StatusCode::OK);
    let set_cookie = exch_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    extract_host_cookie_value(set_cookie, ws_id)
}

#[tokio::test]
async fn m41_browser_resolves_relative_assets_inside_the_workspace() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let root = format!("/ui-proxy/workspaces/{ws_id}");
    let fetch = |url: reqwest::Url| {
        client
            .get(url)
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
            .header("accept", "text/html,application/xhtml+xml")
            .send()
    };
    let entry = reqwest::Url::parse(&format!("{base}{root}?view=tasks")).unwrap();
    let first = fetch(entry.clone()).await.unwrap();
    assert_eq!(first.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = first.headers().get("location").unwrap().to_str().unwrap();
    assert_eq!(location, format!("{root}/?view=tasks"));
    let canonical = entry.join(location).unwrap();
    let index = fetch(canonical.clone()).await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    let asset = canonical.join("./assets/app.js").unwrap();
    assert_eq!(asset.path(), format!("{root}/assets/app.js"));
    let response = fetch(asset).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap()["path"],
        "/assets/app.js"
    );
}

#[tokio::test]
async fn m41_full_lifecycle_http_sse_websocket_pause_resume_checkpoint_kill() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let inst = gw.installation_id;

    let (ws_id, volume_name, ticket) = provision_workspace(&gw, &client).await;

    // 5. PISTE-GUARD-04: GET ticket exchange is refused (405 Method Not Allowed, no login-CSRF),
    // and cross-site POST exchange is refused (403 Forbidden).
    let get_exch_resp = client
        .get(format!(
            "{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange?ticket={ticket}"
        ))
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(get_exch_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let cross_site_exch = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "cross-site")
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site_exch.status(), StatusCode::FORBIDDEN);

    let evil_origin_exch = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_origin_exch.status(), StatusCode::FORBIDDEN);

    let cookie_gen2 = open_workspace_ui(&client, &base, &ws_id, &ticket).await;

    // PISTE-GUARD-04: workspace Host MUST be refused on admin/OIDC routes
    let admin_from_ws_host = client
        .get(format!("{base}/auth/oidc/status"))
        .header("host", "ws.aiguard.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_from_ws_host.status(), StatusCode::FORBIDDEN);

    // 6. Authenticated HTTP GET with spoofed x-aiguard-* header (must be stripped & replaced!)
    let http_resp = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .header("x-aiguard-owner-principal", "spoofed-evil-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::OK);
    let csp = http_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("connect-src 'self';"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        http_resp
            .headers()
            .get("x-frame-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "DENY"
    );
    let state_body: Value = http_resp.json().await.unwrap();
    assert_eq!(state_body["owner"], "alice@entreprise-a");
    assert_eq!(state_body["generation"], 2);

    // 7. NEW-GUARD-01: Browser POST with foreign Origin -> 403; with exact Origin -> 200
    let evil_write = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/api/write"))
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "same-origin")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .body("should-not-write")
        .send()
        .await
        .unwrap();
    assert_eq!(evil_write.status(), StatusCode::FORBIDDEN);

    let admin_origin_write = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/api/write"))
        .header("origin", "https://aiguard.example.test")
        .header("sec-fetch-site", "same-origin")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .body("admin-origin-must-be-isolated")
        .send()
        .await
        .unwrap();
    assert_eq!(admin_origin_write.status(), StatusCode::FORBIDDEN);

    let write_resp = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/api/write"))
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .body("persisted-artifact-v1")
        .send()
        .await
        .unwrap();
    assert_eq!(write_resp.status(), StatusCode::OK);

    // 8. NEW-GUARD-01: Anti-CSWSH WebSocket checks (foreign Origin -> 403, valid Origin -> 101)
    let (evil_ws_code, _) = dial_proxy_websocket_with_origin(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws"),
        Some(&cookie_gen2),
        Some("https://evil.example"),
        Some("cross-site"),
    )
    .await;
    assert_eq!(evil_ws_code, 403);

    let (ws_code, ws_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws"),
        Some(&cookie_gen2),
    )
    .await;
    assert_eq!(ws_code, 101);
    let mut ws = ws_opt.expect("upgraded ws");
    ws.send(WsMessage::Text("hello-unleash".into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws reply timeout")
        .expect("ws stream open")
        .expect("ws ok frame");
    assert_eq!(
        reply.into_text().unwrap().as_str(),
        "echo:hello-unleash:owner=alice@entreprise-a:gen=2"
    );

    // 9. Pause workspace -> live WebSocket MUST close immediately with Policy (1008)
    let pause_req = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/pause"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "idle_sleep" }));
    let pause_resp = revoke_with_late_subscriber(&gw, pause_req, &ws_id, 2).await;
    assert_eq!(pause_resp.status(), StatusCode::OK);
    let paused: Value = pause_resp.json().await.unwrap();
    assert_eq!(paused["state"], "PAUSED");

    let closed_frame = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws must close promptly on pause");
    match closed_frame {
        Some(Ok(WsMessage::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), 1008);
        }
        None | Some(Ok(WsMessage::Close(None))) => {}
        other => panic!("expected immediate Close frame on pause, got: {other:?}"),
    }

    // Old cookie MUST be rejected with 403 while paused
    let paused_http = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(paused_http.status(), StatusCode::FORBIDDEN);

    // 10. Resume workspace -> volume persists, generation increments to 3, old cookie stays 403
    let resume_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/resume"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resume_resp.status(), StatusCode::OK);
    let resumed: Value = resume_resp.json().await.unwrap();
    assert_eq!(resumed["state"], "RUNNING");
    assert_eq!(resumed["generation"], 3);

    let stale_cookie_resp = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(stale_cookie_resp.status(), StatusCode::FORBIDDEN);

    // Fresh ticket + POST exchange
    let ticket2: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "alice@entreprise-a"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let post_exch = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "ticket": ticket2["ticket"].as_str().unwrap() }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_exch.status(), StatusCode::OK);
    let cookie_gen3 = extract_host_cookie_value(
        post_exch
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
        &ws_id,
    );

    // Verify `/workspace/state.txt` survived pause -> resume intact!
    let resumed_state: Value = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen3}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resumed_state["persisted_state"], "persisted-artifact-v1");
    assert_eq!(resumed_state["generation"], 3);

    // 11. Checkpoint workspace -> verified .tar.gz SHA-256 + chained audit_seq
    let ckpt_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/checkpoint"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ckpt_resp.status(), StatusCode::OK);
    let ckpt: Value = ckpt_resp.json().await.unwrap();
    assert_eq!(ckpt["sha256"].as_str().unwrap().len(), 64);
    assert!(ckpt["size_bytes"].as_u64().unwrap() > 0);
    assert!(ckpt["audit_seq"].as_i64().unwrap() > 0);

    // 12. Open live WebSocket + live SSE stream, then fire Kill-Switch (`remove_volume: false`)
    let (ws2_code, ws2_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws"),
        Some(&cookie_gen3),
    )
    .await;
    assert_eq!(ws2_code, 101);
    let mut ws2 = ws2_opt.expect("ws2");
    ws2.send(WsMessage::Text("before-kill".into()))
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), ws2.next())
        .await
        .unwrap();

    let sse_resp = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/sse"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen3}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.bytes_stream();
    let first_sse = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("first sse tick")
        .expect("sse open")
        .expect("sse bytes");
    assert!(String::from_utf8_lossy(&first_sse).contains("tick-1-owner-alice@entreprise-a"));

    // Fire Kill-Switch (keep volume)
    let kill_req = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/kill"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "security_incident", "remove_volume": false }));
    let kill_resp = revoke_with_late_subscriber(&gw, kill_req, &ws_id, u64::MAX).await;
    assert_eq!(kill_resp.status(), StatusCode::OK);
    let killed: Value = kill_resp.json().await.unwrap();
    assert_eq!(killed["state"], "KILLED");
    assert_eq!(killed["volume_removed"], false);
    assert!(killed["ui_sessions_revoked"].as_u64().unwrap() >= 1);
    assert!(gw.backend.volume_dir(&volume_name).exists());

    // Live WebSocket closes immediately with Policy (1008)
    let ws2_end = tokio::time::timeout(Duration::from_secs(3), ws2.next())
        .await
        .expect("ws2 must terminate immediately on kill-switch");
    match ws2_end {
        Some(Ok(WsMessage::Close(Some(frame)))) => assert_eq!(u16::from(frame.code), 1008),
        None | Some(Ok(WsMessage::Close(None))) => {}
        other => panic!("expected immediate Close on kill-switch, got: {other:?}"),
    }

    // Live SSE stream terminates promptly (without waiting 4s for 100 ticks)
    let sse_ended = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(Ok(_)) = sse_stream.next().await {}
    })
    .await;
    assert!(
        sse_ended.is_ok(),
        "SSE stream must terminate immediately on kill-switch"
    );

    // Subsequent HTTP & WS access returns 403 Forbidden
    let post_kill_http = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_gen3}"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_kill_http.status(), StatusCode::FORBIDDEN);
    let (post_kill_ws, _) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws"),
        Some(&cookie_gen3),
    )
    .await;
    assert_eq!(post_kill_ws, 403);

    // 13. DELETE with `remove_volume: true` deletes the volume on disk
    let del_resp = client
        .delete(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "cleanup", "remove_volume": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let deleted: Value = del_resp.json().await.unwrap();
    assert_eq!(deleted["volume_removed"], true);
    assert!(!gw.backend.volume_dir(&volume_name).exists());

    // 14. Verify full AIFM audit chain integrity
    assert!(gw.service.store().verify_audit_chain().is_ok());
}

#[tokio::test]
async fn m41_red_team_security_matrix_zero_idor_zero_replay_zero_secret() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let inst = gw.installation_id;

    // Create & start Alice's workspace A and Bob's workspace B (same tenant!)
    let ws_a: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&create_workspace_payload("alice", "Alice", "WS Alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_a_id = ws_a["workspace_id"].as_str().unwrap().to_owned();
    let ws_b: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&create_workspace_payload("bob", "Bob", "WS Bob"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_b_id = ws_b["workspace_id"].as_str().unwrap().to_owned();

    for id in [&ws_a_id, &ws_b_id] {
        let r = client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{id}/start"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Red-Team 1: Missing cookie on HTTP and WebSocket -> 401 Unauthorized
    assert_eq!(
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_a_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (ws_no_cookie, _) =
        dial_proxy_websocket(gw.addr, &format!("/ui-proxy/workspaces/{ws_a_id}/ws"), None).await;
    assert_eq!(ws_no_cookie, 401);

    // Red-Team 2: Forged cookie -> 401 Unauthorized
    assert_eq!(
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_a_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header(
                "cookie",
                format!("{UI_PROXY_COOKIE_NAME}=forged-token-0000")
            )
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Red-Team 3: Cross-owner UI ticket request -> 403 Forbidden
    assert_eq!(
        client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a_id}/ui-ticket"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&json!({
                "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                "owner_principal_id": "bob"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Red-Team 4: Cross-owner inspect with owner header -> 403 Forbidden
    assert_eq!(
        client
            .get(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a_id}"
            ))
            .bearer_auth(AIFM_READ_TOKEN)
            .header("x-aiguard-owner-principal", "bob")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Red-Team 5: Read role attempting mutation -> 403 Forbidden
    assert_eq!(
        client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a_id}/kill"
            ))
            .bearer_auth(AIFM_READ_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Red-Team 6: Cross-tenant create & unallowlisted image -> 403 Forbidden
    let mut bad_tenant = create_workspace_payload("alice", "Alice", "Bad Tenant");
    bad_tenant["tenant_id"] = json!(Uuid::new_v4());
    assert_eq!(
        client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&bad_tenant)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut bad_image = create_workspace_payload("alice", "Alice", "Bad Image");
    bad_image["image_digest"] =
        json!("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    assert_eq!(
        client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&bad_image)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Red-Team 7: Valid session for Bob (WS B) attempting IDOR on Alice's WS A -> 403 Forbidden!
    let bob_ticket: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_b_id}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "bob"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_raw_ticket = bob_ticket["ticket"].as_str().unwrap();

    // Ticket for WS B presented on WS A exchange -> 403 Forbidden
    assert_eq!(
        client
            .post(format!(
                "{base}/ui-proxy/workspaces/{ws_a_id}/_auth/exchange"
            ))
            .header("origin", TEST_UI_PROXY_ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "ticket": bob_raw_ticket }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Exchange Bob's ticket on WS B -> 200 OK
    let bob_exch = client
        .post(format!(
            "{base}/ui-proxy/workspaces/{ws_b_id}/_auth/exchange"
        ))
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "ticket": bob_raw_ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_exch.status(), StatusCode::OK);
    let bob_cookie = extract_host_cookie_value(
        bob_exch
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
        &ws_b_id,
    );

    // Red-Team 8: Ticket replay -> 401 Unauthorized
    assert_eq!(
        client
            .post(format!(
                "{base}/ui-proxy/workspaces/{ws_b_id}/_auth/exchange"
            ))
            .header("origin", TEST_UI_PROXY_ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "ticket": bob_raw_ticket }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Bob's valid cookie trying to access Alice's WS A (HTTP + WS) -> 403 Forbidden (zero IDOR!)
    assert_eq!(
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_a_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={bob_cookie}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let (idor_ws, _) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_a_id}/ws"),
        Some(&bob_cookie),
    )
    .await;
    assert_eq!(idor_ws, 403);

    // Red-Team 9: Expired ticket -> 401 Unauthorized
    let exp_ticket: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a_id}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "alice",
            "ttl_seconds": 15
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    gw.clock.advance(20);
    assert_eq!(
        client
            .post(format!(
                "{base}/ui-proxy/workspaces/{ws_a_id}/_auth/exchange"
            ))
            .header("origin", TEST_UI_PROXY_ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "ticket": exp_ticket["ticket"].as_str().unwrap() }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Red-Team 10: Tenant-wide GuardPort Kill-Switch cuts Bob's live WebSocket & returns 403!
    let (bob_ws_code, bob_ws_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_b_id}/ws"),
        Some(&bob_cookie),
    )
    .await;
    assert_eq!(bob_ws_code, 101);
    let mut bob_ws = bob_ws_opt.expect("bob ws");

    let _ = gw.state.kill_switch().activate(KillSwitchRecord {
        revocation_id: "rev_tenant_m41".into(),
        scope: KillSwitchScope::Tenant {
            tenant_id: gw.tenant_id.to_string(),
        },
        reason: "tenant_compromised".into(),
        actor_id: "security-admin".into(),
        revoked_at_ms: BASE_NOW * 1000,
    });
    let cut = tokio::time::timeout(Duration::from_secs(3), bob_ws.next())
        .await
        .expect("tenant kill-switch must close ws immediately");
    match cut {
        Some(Ok(WsMessage::Close(Some(frame)))) => assert_eq!(u16::from(frame.code), 1008),
        None | Some(Ok(WsMessage::Close(None))) => {}
        other => panic!("expected immediate Close on tenant kill-switch, got: {other:?}"),
    }
    assert_eq!(
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_b_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={bob_cookie}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Red-Team 11: Confinement & Zero-Secret Audit (Docker argv + Kubernetes manifests)
    let mut record: PersistentWorkspaceRecordV1 = serde_json::from_value(ws_a).unwrap();
    record.resources.cpu_millicores = 256;
    let docker_args = build_docker_run_args(
        &record,
        "aiguard-ws-internal",
        "runsc",
        Some(Path::new("/run/aiguard/ws.key")),
        Some("aiguard-mtls-vol"),
        Some(TEST_UI_PROXY_ORIGIN),
    )
    .expect("docker args");
    assert!(
        docker_args
            .windows(2)
            .any(|pair| pair == ["--cpus", "0.256"])
    );
    assert!(docker_args.contains(&"--pull=never".to_owned()));
    assert!(docker_args.contains(&"--read-only".to_owned()));
    assert!(docker_args.contains(&"--cap-drop=ALL".to_owned()));
    assert!(docker_args.contains(&"--security-opt=no-new-privileges:true".to_owned()));
    assert!(docker_args.contains(&"1000:1000".to_owned()));
    assert!(
        !docker_args
            .iter()
            .any(|a| a == "-p" || a.starts_with("--publish"))
    );
    let joined_args = docker_args.join(" ");
    for forbidden in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "GOOGLE_API_KEY",
    ] {
        assert!(
            !joined_args.contains(forbidden),
            "Zero-Secret violated: {forbidden}"
        );
    }

    let pvc = build_kubernetes_workspace_pvc("ai-guard", &record, "local-path");
    assert_eq!(pvc["spec"]["accessModes"][0], "ReadWriteOncePod");

    let netpol = build_kubernetes_workspace_network_policy("ai-guard", &record);
    assert_eq!(
        netpol["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]["app"],
        "gateway"
    );
    assert_eq!(netpol["spec"]["egress"][0]["ports"][0]["port"], 8443);
    assert_eq!(
        netpol["spec"]["egress"][1]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
        "ovpt-aifm"
    );

    let pod = build_kubernetes_workspace_pod(
        "ai-guard",
        &record,
        "ai-guard-unleash-workspace-worker",
        "gvisor",
        Some("unleash-worker-mtls"),
        "ws-hmac-secret",
        Some(TEST_UI_PROXY_ORIGIN),
    )
    .expect("k8s pod");
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        "256m"
    );
    assert_eq!(pod["spec"]["automountServiceAccountToken"], false);
    assert_eq!(pod["spec"]["runtimeClassName"], "gvisor");
    assert_eq!(pod["spec"]["securityContext"]["runAsNonRoot"], true);
    assert_eq!(
        pod["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
        true
    );
    assert_eq!(
        pod["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"],
        false
    );
    assert_eq!(
        pod["spec"]["containers"][0]["securityContext"]["capabilities"]["drop"][0],
        "ALL"
    );
    // Unqualified runtimeClass (`runc`) MUST be refused fail-closed!
    assert!(
        build_kubernetes_workspace_pod(
            "ai-guard",
            &record,
            "ai-guard-unleash-workspace-worker",
            "runc",
            None,
            "ws-hmac-secret",
            Some(TEST_UI_PROXY_ORIGIN),
        )
        .is_err()
    );

    // Red-Team 12: Mode 1 Standalone (without with_aifm) returns opaque 404 on both surfaces!
    let standalone_dir = TempDir::new().unwrap();
    fs::set_permissions(standalone_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let standalone_store = Store::open(
        &standalone_dir.path().join("s.sqlite"),
        Redactor::new(Vec::new()),
        10_000,
    )
    .unwrap();
    let standalone_policy: Policy = serde_json::from_str(READINESS_POLICY_JSON).unwrap();
    let standalone_state = GatewayState::new(
        Arc::new(standalone_store),
        "r".into(),
        "v".into(),
        standalone_policy,
        None,
        Redactor::new(Vec::new()),
    );
    let sl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = sl.local_addr().unwrap();
    let stask = tokio::spawn(async move {
        let _ = axum::serve(sl, gateway_router(standalone_state)).await;
    });
    assert_eq!(
        client
            .get(format!(
                "http://{saddr}/api/v1/installations/{inst}/persistent-workspaces"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("http://{saddr}/ui-proxy/workspaces/{ws_a_id}/"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    stask.abort();
}

#[test]
#[ignore = "requires docker daemon (NEW-GUARD-02: never skip silently)"]
fn m41_docker_backend_refuses_non_internal_network_fail_closed() {
    // Runs against real local Docker daemon: fails loudly if Docker is unavailable (no silent green skip).
    let docker_info = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .expect("docker binary must be available when running ignored docker tests");
    assert!(
        docker_info.status.success(),
        "docker daemon must be reachable when running ignored docker tests: {}",
        String::from_utf8_lossy(&docker_info.stderr)
    );
    let tmp = TempDir::new().unwrap();
    let backend = DockerPersistentWorkspaceBackend::new(
        PathBuf::from("docker"),
        "bridge".to_owned(),
        "runsc".to_owned(),
        tmp.path().join("keys"),
        None,
    );
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Docker);
    let err = backend
        .start_workspace(&record, &[0x42u8; 32])
        .expect_err("bridge network MUST be refused fail-closed");
    assert!(
        err.message.contains("not --internal"),
        "unexpected error: {err}"
    );
}

#[test]
fn m41_kubernetes_workspace_routes_to_guard_and_workspace_engine() {
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Kubernetes);
    let policy = build_kubernetes_workspace_network_policy("ai-guard", &record);
    let egress = &policy["spec"]["egress"];
    assert_eq!(egress[0]["ports"][0]["port"], 8443);
    assert_eq!(
        egress[0]["to"][0]["podSelector"]["matchLabels"]["app"],
        "gateway"
    );
    assert_eq!(
        egress[1],
        json!({
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ovpt-aifm"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "engine-v1"}}
            }],
            "ports": [{"protocol": "TCP", "port": 8447}]
        })
    );
}

/// OPUS-107: workspace DNS egress reaches only the CoreDNS Pods, not every `kube-system` Pod, in
/// both the policy the backend applies and the static component policy.
#[test]
fn opus_107_kubernetes_workspace_dns_egress_reaches_only_coredns() {
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Kubernetes);
    let policy = build_kubernetes_workspace_network_policy("ai-guard", &record);
    assert_eq!(
        policy["spec"]["egress"][2],
        json!({
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]
        }),
        "OPUS-107: DNS egress must reach only CoreDNS Pods"
    );
    let component = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "deploy/kubernetes/homelab/components/persistent-unleash-workspaces/networkpolicy.yaml",
    ))
    .unwrap();
    // Same peer as the namespace selector: a separate peer would leave kube-system open.
    assert!(
        component.contains(
            "kubernetes.io/metadata.name: kube-system\n          podSelector:\n            matchLabels:\n              k8s-app: kube-dns\n"
        ),
        "OPUS-107: the component policy must also restrict DNS to CoreDNS Pods"
    );
}

fn workspace_record(
    runtime_kind: agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1,
) -> PersistentWorkspaceRecordV1 {
    let ws_id = Uuid::new_v4();
    PersistentWorkspaceRecordV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id: ws_id,
        installation_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        data_workspace_id: None,
        data_workspace_slug: None,
        owner_principal_id: "alice".into(),
        owner_display_name: "Alice".into(),
        label: "Workspace network".into(),
        state: agentsandbox::aifm::PersistentWorkspaceStateV1::Provisioning,
        generation: 1,
        runtime_kind,
        image_digest: IMAGE_DIGEST.into(),
        image_ref: IMAGE_REF.into(),
        volume_name: "aig-pw-test-bridge".into(),
        workload_name: "aig-pw-ws-testbridge".into(),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
        resources: Default::default(),
        idle_sleep_secs: 1800,
        ttl_secs: 86400,
        c14_relay_config: agentsandbox::aifm::PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447".into(),
            model_profile_id: "default".into(),
            mtls_secret_name: None,
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
            return_url: None,
            internal_ui_port: 3000,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at: BASE_NOW,
        updated_at: BASE_NOW,
        last_active_at: BASE_NOW,
        expires_at: BASE_NOW + 86400,
        killed_at: None,
        kill_reason: None,
    }
}

/// CDX-GUARD-002, CDX-GUARD-003, CDX-GUARD-004, CDX-GUARD-005 & CDX-GUARD-024 (workspace RBAC):
/// - Backend config validation + 503 fail-closed when no runtime backend is attached (`002`).
/// - Backend kill failure keeps DB state non-`killed` (503) while immediately severing UI access (`003`).
/// - Strict named-origin isolation (`admin` vs `ws` hosts) (`004`).
/// - In-flight HTTP request to slow upstream is cancelled immediately (< 2s) on revocation (`005`).
#[tokio::test]
async fn cdx_guard_002_003_004_005_config_failure_origin_and_inflight_revocation() {
    // 1. CDX-GUARD-002: Config validation for `PersistentWorkspaceBackendConfigV1`.
    let valid_docker: agentsandbox::aifm::PersistentWorkspaceBackendConfigV1 =
        serde_json::from_value(json!({
            "kind": "docker",
            "internal_network": "aig-ws-internal",
            "runtime": "runsc"
        }))
        .unwrap();
    assert!(valid_docker.validate().is_ok());

    let bad_k8s_rc: agentsandbox::aifm::PersistentWorkspaceBackendConfigV1 =
        serde_json::from_value(json!({
            "kind": "kubernetes",
            "namespace": "ai-guard",
            "storage_class_name": "local-path",
            "service_account_name": "ai-guard-unleash-workspace-worker",
            "runtime_class_name": "runc"
        }))
        .unwrap();
    assert!(
        bad_k8s_rc.validate().is_err(),
        "runc RuntimeClass MUST be refused fail-closed in persistent_workspaces config"
    );

    // 2. CDX-GUARD-002 + 024: Without a backend attached, POST /persistent-workspaces returns 503
    //    (never silently creates a DB-only workspace), and `policy_admin` gets 403 on GET list.
    let no_backend_dir = TempDir::new().unwrap();
    fs::set_permissions(no_backend_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let aifm_dir = no_backend_dir.path().join("aifm");
    fs::create_dir_all(&aifm_dir).unwrap();
    fs::set_permissions(&aifm_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let op_tok = no_backend_dir.path().join("op.tok");
    let pa_tok = no_backend_dir.path().join("pa.tok");
    fs::write(&op_tok, AIFM_OP_TOKEN).unwrap();
    fs::set_permissions(&op_tok, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&pa_tok, "m41-aifm-policy-admin-token-000000003").unwrap();
    fs::set_permissions(&pa_tok, fs::Permissions::from_mode(0o600)).unwrap();
    let inst_nb = Uuid::new_v4();
    let tenant_nb = Uuid::new_v4();
    let nb_opts = AifmServiceRuntimeOptions {
        tenant_id: tenant_nb,
        installation_id: inst_nb,
        max_active_missions: 4,
        policy_freshness_window_seconds: 30,
        watched_policy_file: None,
        worker_service_account: "ai-guard-unleash-workspace-worker".into(),
        workload_issuer: "https://issuer.local.invalid".into(),
        projected_token_audience: "aifm-c12".into(),
        projected_token_expiration_seconds: 600,
        gvisor_runtime_class_name: Some("gvisor".into()),
        gvisor_runtime_class_handler: Some("runsc".into()),
        worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
        allowed_images: vec![AifmAllowedImageV1 {
            image_digest: IMAGE_DIGEST.into(),
            image_ref: IMAGE_REF.into(),
        }],
    };
    let nb_creds = vec![
        AifmMachineCredentialConfig {
            credential_id: "nb-op".into(),
            principal_id: Uuid::new_v4(),
            tenant_id: tenant_nb,
            installation_id: inst_nb,
            role: AifmMachineRole::MissionOperator,
            token_file: op_tok,
            mtls_allowed_identities: Vec::new(),
        },
        AifmMachineCredentialConfig {
            credential_id: "nb-pa".into(),
            principal_id: Uuid::new_v4(),
            tenant_id: tenant_nb,
            installation_id: inst_nb,
            role: AifmMachineRole::PolicyAdmin,
            token_file: pa_tok,
            mtls_allowed_identities: Vec::new(),
        },
    ];
    let pol: Policy = serde_json::from_str(READINESS_POLICY_JSON).unwrap();
    let (nb_svc, _, nb_red) = AifmService::new(
        &aifm_dir,
        nb_opts,
        &nb_creds,
        pol.clone(),
        READINESS_POLICY_JSON.as_bytes(),
        Arc::new(NoopMissionBackend),
        ManualClock::new(BASE_NOW),
        &Redactor::new(Vec::new()),
    )
    .unwrap();
    let nb_store = Store::open(
        &no_backend_dir.path().join("gw.sqlite"),
        Redactor::new(Vec::new()),
        10_000,
    )
    .unwrap();
    let nb_state = GatewayState::new(
        Arc::new(nb_store),
        "r".into(),
        "v".into(),
        pol,
        None,
        nb_red.clone(),
    )
    .with_aifm(nb_svc, nb_red)
    .unwrap();
    let nb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nb_addr = nb_listener.local_addr().unwrap();
    let nb_task = tokio::spawn(async move {
        let _ = axum::serve(nb_listener, gateway_router(nb_state)).await;
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    // Missing backend -> 503 on create
    let create_nb = client
        .post(format!(
            "http://{nb_addr}/api/v1/installations/{inst_nb}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "user:alice",
            "owner_display_name": "Alice",
            "label": "No Backend Workspace",
            "image_digest": IMAGE_DIGEST,
            "c14_relay_config": {
                "relay_url": "https://aifm-c14.local:8443/v1/relay",
                "model_profile_id": "default",
                "guardport_url": "https://guardport.local:8443"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_nb.status(), StatusCode::SERVICE_UNAVAILABLE);
    // policy_admin -> 403 on list
    let pa_list = client
        .get(format!(
            "http://{nb_addr}/api/v1/installations/{inst_nb}/persistent-workspaces"
        ))
        .bearer_auth("m41-aifm-policy-admin-token-000000003")
        .send()
        .await
        .unwrap();
    assert_eq!(pa_list.status(), StatusCode::FORBIDDEN);
    nb_task.abort();

    // 3. Boot full harness for CDX-GUARD-003, 004, 005
    let h = boot_test_gateway().await;
    let base = format!("http://{}", h.addr);
    let inst = h.installation_id;

    let ws: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "user:alice",
            "owner_display_name": "Alice",
            "label": "CDX Kill/Revocation Test",
            "image_digest": IMAGE_DIGEST,
            "c14_relay_config": {
                "relay_url": "https://aifm-c14.local:8443/v1/relay",
                "model_profile_id": "default",
                "guardport_url": "https://guardport.local:8443"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = ws["workspace_id"].as_str().unwrap().to_owned();

    let start_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);

    let ticket: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "user:alice"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_ticket = ticket["ticket"].as_str().unwrap();

    // CDX-GUARD-004: Admin origin MUST be rejected on /ui-proxy/* (strict origin separation)
    let admin_host_reject = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("host", "admin.aiguard.example.test")
        .header("origin", "https://admin.aiguard.example.test")
        .json(&json!({ "ticket": raw_ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_host_reject.status(), StatusCode::FORBIDDEN);

    // Exchange on dedicated ws origin succeeds
    let ex = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("host", "ws.aiguard.example.test")
        .header("origin", "https://ws.aiguard.example.test")
        .json(&json!({ "ticket": raw_ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(ex.status(), StatusCode::OK);
    let cookie_val = ex
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{UI_PROXY_COOKIE_NAME}="))
        .unwrap()
        .to_owned();

    // CDX-GUARD-005: Start a slow in-flight HTTP request (10s upstream) and kill mid-flight.
    // The proxy MUST abort the in-flight HTTP request immediately (< 2s) with 403!
    // Simultaneously test CDX-GUARD-003 by making `kill_workspace` fail on the first attempt.
    h.backend.fail_kill.store(true, Ordering::Release);
    let slow_client = client.clone();
    let slow_url = format!("{base}/ui-proxy/workspaces/{ws_id}/slow-http");
    let slow_cookie = cookie_val.clone();
    let slow_started = std::time::Instant::now();
    let slow_task = tokio::spawn(async move {
        slow_client
            .get(slow_url)
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={slow_cookie}"))
            .send()
            .await
            .unwrap()
            .status()
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let failed_kill = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/kill"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "cdx_003_kill_failure_probe", "remove_volume": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        failed_kill.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "CDX-GUARD-003: backend kill failure must return 503, never false 200"
    );

    // Slow in-flight request MUST have been aborted immediately with 403 (well under 10s)!
    let slow_status = tokio::time::timeout(Duration::from_secs(3), slow_task)
        .await
        .expect("CDX-GUARD-005: in-flight HTTP request must abort immediately on revocation")
        .unwrap();
    assert_eq!(slow_status, StatusCode::FORBIDDEN);
    assert!(
        slow_started.elapsed() < Duration::from_secs(3),
        "in-flight HTTP request was not cancelled promptly"
    );

    // CDX-GUARD-003: State MUST NOT be `killed` yet (backend failed), yet UI access IS already revoked!
    let ws_after_fail: Value = client
        .get(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(
        ws_after_fail["state"], "KILLED",
        "workspace state must NOT be marked KILLED before runtime confirms destruction"
    );
    let ui_after_fail = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_val}"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ui_after_fail.status(),
        StatusCode::FORBIDDEN,
        "UI session must already be severed even when runtime kill fails"
    );

    // Once runtime succeeds, retry kill transitions cleanly to `killed`.
    h.backend.fail_kill.store(false, Ordering::Release);
    let ok_kill = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/kill"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "cdx_003_kill_retry", "remove_volume": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_kill.status(), StatusCode::OK);
    let killed_body: Value = ok_kill.json().await.unwrap();
    assert_eq!(killed_body["state"], "KILLED");
    assert_eq!(killed_body["volume_removed"], true);
}

/// HYP-GRD-003 / HYP-GRD-033:
/// Real loopback proxy test with UTF-8 accented display name (`Élodie Préférences`),
/// simultaneous HTTP + WebSocket + SSE + slow HTTP reader on Workspace A, and an independent
/// Workspace B running concurrently:
/// - Pausing Workspace A immediately terminates A's slow HTTP, WS, and SSE streams and rejects
///   A's Gen #2 cookie while leaving Workspace B's HTTP & WS completely unaffected;
/// - Resuming Workspace A (Gen #3) keeps Gen #2 cookie rejected while fresh Gen #3 works;
/// - Killing Workspace A immediately cuts Gen #3 streams while Workspace B remains alive.
#[tokio::test]
async fn hyp_grd_003_033_accented_elodie_concurrent_http_ws_sse_slow_reader_and_session_isolation()
{
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let inst = gw.installation_id;

    // Helper: create + start + issue UI ticket + exchange cookie for a named owner.
    let create_and_open = |owner: &'static str, display: &'static str, label: &'static str| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let created: Value = client
                .post(format!(
                    "{base}/api/v1/installations/{inst}/persistent-workspaces"
                ))
                .bearer_auth(AIFM_OP_TOKEN)
                .json(&create_workspace_payload(owner, display, label))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
            let start = client
                .post(format!(
                    "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start"
                ))
                .bearer_auth(AIFM_OP_TOKEN)
                .send()
                .await
                .unwrap();
            assert_eq!(start.status(), StatusCode::OK);
            let ticket_json: Value = client
                .post(format!(
                    "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/ui-ticket"
                ))
                .bearer_auth(AIFM_OP_TOKEN)
                .json(&json!({
                    "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                    "owner_principal_id": owner,
                    "owner_display_name": display,
                    "ttl_seconds": 60
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let ticket = ticket_json["ticket"].as_str().unwrap().to_owned();
            let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
            (ws_id, cookie)
        }
    };

    let (ws_a, cookie_a_gen2) = create_and_open(
        "elodie@entreprise-a",
        "Élodie Préférences",
        "Workspace Élodie UTF-8",
    )
    .await;
    let (ws_b, cookie_b) =
        create_and_open("bruno@entreprise-a", "Bruno Martin", "Workspace Bruno").await;

    // 1. Verify UTF-8 accented display name passes signed HMAC verification end-to-end on HTTP.
    let state_a = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_a}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_a_gen2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(state_a.status(), StatusCode::OK);
    let state_a_json: Value = state_a.json().await.unwrap();
    assert_eq!(state_a_json["owner"], "elodie@entreprise-a");
    assert_eq!(state_a_json["display_name"], "Élodie Préférences");
    assert_eq!(state_a_json["generation"], 2);

    // 2. Open simultaneous WS + SSE + slow HTTP on Workspace A, AND WS on Workspace B.
    let (ws_a_status, ws_a_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_a}/ws"),
        Some(&cookie_a_gen2),
    )
    .await;
    assert_eq!(ws_a_status, 101);
    let mut ws_stream_a = ws_a_opt.expect("WS A dial failed");
    ws_stream_a
        .send(WsMessage::Text("ping-elodie".into()))
        .await
        .unwrap();
    let reply_a = ws_stream_a.next().await.unwrap().unwrap();
    assert!(reply_a.to_text().unwrap().contains("ping-elodie"));

    let (ws_b_status, ws_b_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_b}/ws"),
        Some(&cookie_b),
    )
    .await;
    assert_eq!(ws_b_status, 101);
    let mut ws_stream_b = ws_b_opt.expect("WS B dial failed");
    ws_stream_b
        .send(WsMessage::Text("ping-bruno-before".into()))
        .await
        .unwrap();
    let reply_b0 = ws_stream_b.next().await.unwrap().unwrap();
    assert!(reply_b0.to_text().unwrap().contains("ping-bruno-before"));

    let mut sse_resp_a = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_a}/sse"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_a_gen2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp_a.status(), StatusCode::OK);
    let first_sse_chunk = tokio::time::timeout(Duration::from_secs(3), sse_resp_a.chunk())
        .await
        .expect("first SSE chunk timed out")
        .unwrap()
        .expect("expected first SSE chunk");
    assert!(!first_sse_chunk.is_empty());

    let slow_client = client.clone();
    let slow_url = format!("{base}/ui-proxy/workspaces/{ws_a}/slow-http");
    let slow_cookie = cookie_a_gen2.clone();
    let slow_task = tokio::spawn(async move {
        slow_client
            .get(&slow_url)
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={slow_cookie}"))
            .send()
            .await
            .map(|r| r.status())
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 3. Pause Workspace A -> ALL active streams on A (slow HTTP, WS, SSE) terminate promptly!
    let pause_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a}/pause"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pause_resp.status(), StatusCode::OK);

    let slow_status = tokio::time::timeout(Duration::from_secs(3), slow_task)
        .await
        .expect("slow HTTP must abort on pause")
        .unwrap()
        .unwrap();
    assert_eq!(slow_status, StatusCode::FORBIDDEN);

    // WS A must close cleanly (Close frame or EOF) within 3s.
    let ws_a_closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws_stream_a.next().await {
                None | Some(Ok(WsMessage::Close(_))) | Some(Err(_)) => break true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .expect("WS A must terminate promptly on pause");
    assert!(ws_a_closed);

    // SSE A must reach EOF (or error) promptly without hanging on remaining upstream frames.
    let sse_a_ended = tokio::time::timeout(Duration::from_secs(3), async {
        while let Ok(Some(_)) = sse_resp_a.chunk().await {}
        true
    })
    .await
    .expect("SSE A must terminate promptly on pause");
    assert!(sse_a_ended);

    // Workspace B MUST remain 100% alive and unaffected!
    ws_stream_b
        .send(WsMessage::Text("ping-bruno-after-pause-a".into()))
        .await
        .unwrap();
    let reply_b1 = tokio::time::timeout(Duration::from_secs(3), ws_stream_b.next())
        .await
        .expect("WS B must stay alive when A pauses")
        .unwrap()
        .unwrap();
    assert!(
        reply_b1
            .to_text()
            .unwrap()
            .contains("ping-bruno-after-pause-a")
    );
    let state_b = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_b}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_b}"))
        .send()
        .await
        .unwrap();
    assert_eq!(state_b.status(), StatusCode::OK);

    // 4. Resume Workspace A (Gen #3): old Gen #2 cookie MUST remain rejected (403); fresh Gen #3 works.
    let resume_resp = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a}/resume"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resume_resp.status(), StatusCode::OK);

    let stale_a = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_a}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_a_gen2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        stale_a.status(),
        StatusCode::FORBIDDEN,
        "old generation cookie must stay rejected after resume"
    );

    let ticket3_json: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "elodie@entreprise-a",
            "owner_display_name": "Élodie Préférences",
            "ttl_seconds": 60
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cookie_a_gen3 = open_workspace_ui(
        &client,
        &base,
        &ws_a,
        ticket3_json["ticket"].as_str().unwrap(),
    )
    .await;
    let state_a3: Value = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_a}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_a_gen3}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state_a3["display_name"], "Élodie Préférences");
    assert_eq!(state_a3["generation"], 3);

    // 5. Kill Workspace A -> Gen #3 rejected, Workspace B STILL unaffected!
    let kill_a = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_a}/kill"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "hyp_grd_003_kill_a", "remove_volume": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(kill_a.status(), StatusCode::OK);
    let after_kill_a = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_a}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_a_gen3}"))
        .send()
        .await
        .unwrap();
    assert_eq!(after_kill_a.status(), StatusCode::FORBIDDEN);

    ws_stream_b
        .send(WsMessage::Text("ping-bruno-after-kill-a".into()))
        .await
        .unwrap();
    let reply_b2 = tokio::time::timeout(Duration::from_secs(3), ws_stream_b.next())
        .await
        .expect("WS B must stay alive when A is killed")
        .unwrap()
        .unwrap();
    assert!(
        reply_b2
            .to_text()
            .unwrap()
            .contains("ping-bruno-after-kill-a")
    );
}

#[tokio::test]
async fn opus_034_owner_principal_revocation_cuts_the_ui_and_refuses_new_access() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let inst = gw.installation_id;
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let issue_ticket = || {
        client
            .post(format!(
                "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/ui-ticket"
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&json!({
                "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                "owner_principal_id": "alice@entreprise-a",
                "ttl_seconds": 60
            }))
            .send()
    };
    let pending = issue_ticket().await.unwrap();
    assert_eq!(pending.status(), StatusCode::CREATED);
    let pending_ticket = pending.json::<Value>().await.unwrap()["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let (code, ws) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws"),
        Some(&cookie),
    )
    .await;
    assert_eq!(code, 101);
    let mut ws = ws.expect("alice ws");

    let _ = gw.state.kill_switch().activate(KillSwitchRecord {
        revocation_id: "rev_opus_034_principal".into(),
        scope: KillSwitchScope::Subject {
            tenant_id: gw.tenant_id.to_string(),
            subject_kind: "principal".into(),
            subject_key: "principal:alice@entreprise-a".into(),
        },
        reason: "account_compromised".into(),
        actor_id: "security-admin".into(),
        revoked_at_ms: BASE_NOW * 1000,
    });

    match tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("principal revocation must close the live WebSocket")
    {
        Some(Ok(WsMessage::Close(Some(frame)))) => assert_eq!(u16::from(frame.code), 1008),
        None | Some(Ok(WsMessage::Close(None))) => {}
        other => panic!("expected Close on principal revocation, got: {other:?}"),
    }
    let state = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(state.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        issue_ticket().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let exchange = client
        .post(format!("{base}/ui-proxy/workspaces/{ws_id}/_auth/exchange"))
        .header("host", "ws.aiguard.example.test")
        .header("origin", TEST_UI_PROXY_ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .json(&json!({ "ticket": pending_ticket }))
        .send()
        .await
        .unwrap();
    assert_eq!(exchange.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn opus_035_ui_proxy_traffic_keeps_the_workspace_awake() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let workspace_id = Uuid::parse_str(&ws_id).unwrap();
    let last_active = || {
        gw.service
            .store()
            .get_persistent_workspace(gw.installation_id, gw.tenant_id, workspace_id)
            .unwrap()
            .unwrap()
            .last_active_at
    };
    let browse = || {
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
            .send()
    };
    assert_eq!(last_active(), BASE_NOW);

    gw.clock.advance(1700);
    assert_eq!(browse().await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        last_active(),
        BASE_NOW + 1700,
        "UI proxy traffic must count as workspace activity"
    );

    gw.clock.advance(59);
    assert_eq!(browse().await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        last_active(),
        BASE_NOW + 1700,
        "at most one write per minute"
    );

    gw.clock.advance(1);
    assert_eq!(browse().await.unwrap().status(), StatusCode::OK);
    assert_eq!(last_active(), BASE_NOW + 1760);
}

#[tokio::test]
async fn opus_035_minimum_idle_sleep_is_touched_before_the_threshold() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let api = format!(
        "{base}/api/v1/installations/{}/persistent-workspaces",
        gw.installation_id
    );
    let mut payload = create_workspace_payload("alice@entreprise-a", "Alice Martin", "Idle 60");
    payload["idle_sleep_secs"] = json!(60);
    let send = |req: reqwest::RequestBuilder| req.bearer_auth(AIFM_OP_TOKEN).send();
    let created: Value = send(client.post(&api).json(&payload))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
    let started = send(client.post(format!("{api}/{ws_id}/start")))
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::OK);
    let ticket: Value = send(
        client
            .post(format!("{api}/{ws_id}/ui-ticket"))
            .json(&json!({
                "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                "owner_principal_id": "alice@entreprise-a",
                "owner_display_name": "Alice Martin",
                "ttl_seconds": 60
            })),
    )
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let ticket = ticket["ticket"].as_str().unwrap();
    let cookie = open_workspace_ui(&client, &base, &ws_id, ticket).await;
    let workspace_id = Uuid::parse_str(&ws_id).unwrap();
    let last_active = || {
        gw.service
            .store()
            .get_persistent_workspace(gw.installation_id, gw.tenant_id, workspace_id)
            .unwrap()
            .unwrap()
            .last_active_at
    };
    let browse = || {
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
            .send()
    };
    assert_eq!(last_active(), BASE_NOW);

    gw.clock.advance(30);
    assert_eq!(browse().await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        last_active(),
        BASE_NOW + 30,
        "idle_sleep_secs = 60 needs a touch every 30 s"
    );

    gw.clock.advance(29);
    assert_eq!(browse().await.unwrap().status(), StatusCode::OK);
    assert_eq!(last_active(), BASE_NOW + 30);
}

/// OPUS-038: a start that fails after the runtime launched the workload destroys it, keeps the
/// volume and leaves the workspace startable.
#[tokio::test]
async fn opus_038_failed_start_destroys_the_launched_workload() {
    let h = boot_test_gateway().await;
    let client = reqwest::Client::new();
    let base = format!("http://{}", h.addr);
    let inst = h.installation_id;
    let created: Value = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&create_workspace_payload(
            "alice@entreprise-a",
            "Alice Martin",
            "OPUS-038 start failure",
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
    let workspace_id = Uuid::parse_str(&ws_id).unwrap();
    let volume_dir = h
        .backend
        .volume_dir(created["volume_name"].as_str().unwrap());
    let start_url =
        format!("{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_id}/start");

    h.backend.fail_start.store(true, Ordering::Release);
    let failed = client
        .post(&start_url)
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        !h.backend
            .running
            .lock()
            .unwrap()
            .contains_key(&workspace_id),
        "OPUS-038: the workload launched by the failed start is still running"
    );
    assert!(volume_dir.exists(), "the volume must survive the cleanup");

    h.backend.fail_start.store(false, Ordering::Release);
    let started: Value = client
        .post(&start_url)
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(started["state"], "RUNNING");
    assert_eq!(started["generation"], 2);
}

/// Helper: minimal in-process pinned-TLS Kubernetes API mock for OPUS-032 / OPUS-038 tests.
struct M41MockK8sState {
    policies: Value,
    ready_after_gets: usize,
    pod_gets: usize,
    applied: bool,
}

async fn start_m41_mock_k8s(
    dir: &Path,
    state: Arc<Mutex<M41MockK8sState>>,
) -> (
    agentsandbox::aifm::KubernetesPersistentWorkspaceBackend,
    JoinHandle<()>,
) {
    use agentsandbox::control_fs::PrivateFile;
    use agentsandbox::runtime::kubernetes::{KubernetesAuthorityV1, KubernetesCredentials};
    use std::process::Command;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            self,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };

    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca_key = dir.join("k8s-ca.key");
    let ca_crt = dir.join("k8s-ca.crt");
    let srv_key = dir.join("k8s-srv.key");
    let srv_csr = dir.join("k8s-srv.csr");
    let srv_crt = dir.join("k8s-srv.crt");
    let srv_ext = dir.join("k8s-srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();
    for args in [
        vec![
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=m41-k8s-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        vec![
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=127.0.0.1",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            srv_ext.to_str().unwrap(),
            "-out",
            srv_crt.to_str().unwrap(),
            "-days",
            "2",
        ],
    ] {
        let out = Command::new("openssl").args(&args).output().unwrap();
        assert!(out.status.success());
    }
    fs::set_permissions(&ca_crt, fs::Permissions::from_mode(0o600)).unwrap();
    let ca_sha = hex::encode(Sha256::digest(fs::read(&ca_crt).unwrap()));
    let tok_path = dir.join("k8s.tok");
    fs::write(
        &tok_path,
        "m41-k8s-bearer-token-000000000000000000000000001",
    )
    .unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&srv_crt)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let mut content_len: usize = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut discard = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut discard).await;
                }
                let (status, body) = {
                    let mut s = st.lock().unwrap();
                    if method == "GET" && target == "/apis/node.k8s.io/v1/runtimeclasses/gvisor" {
                        (
                            200,
                            json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"gvisor"},"handler":"runsc"}),
                        )
                    } else if method == "GET"
                        && target
                            == "/apis/storage.k8s.io/v1/storageclasses/truenas-nfs-dev-workspaces"
                    {
                        (
                            200,
                            json!({
                                "metadata": {
                                    "name": "truenas-nfs-dev-workspaces",
                                    "labels": { "ovtp.io/purpose": "ai-guard-workspaces" }
                                },
                                "provisioner": "nfs.csi.k8s.io",
                                "reclaimPolicy": "Delete",
                                "parameters": { "onDelete": "delete" }
                            }),
                        )
                    } else if method == "GET"
                        && target
                            == "/apis/networking.k8s.io/v1/namespaces/ai-guard/networkpolicies"
                    {
                        (200, s.policies.clone())
                    } else if method == "POST" {
                        s.applied = true;
                        (
                            201,
                            json!({"apiVersion":"v1","kind":"Status","status":"Success"}),
                        )
                    } else if method == "DELETE" {
                        (404, json!({"status":"Failure","code":404}))
                    } else if method == "GET"
                        && target.starts_with("/api/v1/namespaces/ai-guard/pods/")
                    {
                        s.pod_gets += 1;
                        if s.pod_gets >= s.ready_after_gets {
                            (
                                200,
                                json!({
                                    "status": {
                                        "phase": "Running",
                                        "podIP": "10.0.0.9",
                                        "conditions": [{"type":"Ready","status":"True"}]
                                    }
                                }),
                            )
                        } else {
                            (
                                200,
                                json!({
                                    "status": {
                                        "phase": "Pending",
                                        "conditions": [{"type":"Ready","status":"False"}]
                                    }
                                }),
                            )
                        }
                    } else {
                        (404, json!({"status":"Failure","code":404}))
                    }
                };
                let payload = serde_json::to_vec(&body).unwrap();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let mut stream = reader.into_inner();
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.flush().await;
            });
        }
    });

    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        &format!("https://127.0.0.1:{}", addr.port()),
        "11111111-1111-4111-8111-111111111111",
        "ai-guard",
        "22222222-2222-4222-8222-222222222222",
        &ca_sha,
    )
    .unwrap();
    let backend = agentsandbox::aifm::KubernetesPersistentWorkspaceBackend::connect(
        &authority,
        KubernetesCredentials::bearer(
            PrivateFile::open(&ca_crt, 65_536).unwrap(),
            PrivateFile::open(&tok_path, 8192).unwrap(),
        ),
        "ai-guard".into(),
        "truenas-nfs-dev-workspaces".into(),
        "ai-guard-unleash-workspace-worker".into(),
        "gvisor".into(),
        None,
    )
    .unwrap()
    .with_ready_timeouts(Duration::from_secs(5), Duration::from_millis(10));
    (backend, handle)
}

/// OPUS-038: `.status.podIP` is empty right after Pod creation; the backend must wait for the
/// Pod to be Ready before reading it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opus_038_kubernetes_start_waits_for_pod_ready_before_reading_pod_ip() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let state = Arc::new(Mutex::new(M41MockK8sState {
        policies: json!({ "items": [] }),
        ready_after_gets: 2,
        pod_gets: 0,
        applied: false,
    }));
    let (backend, handle) = start_m41_mock_k8s(&root, Arc::clone(&state)).await;
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Kubernetes);
    assert_eq!(
        backend.start_workspace(&record, &[0x42u8; 32]),
        Ok("http://10.0.0.9:3000".to_owned())
    );
    assert!(
        state.lock().unwrap().pod_gets >= 2,
        "OPUS-038: backend must poll Pod status until Ready=True before returning podIP"
    );
    handle.abort();
}

/// OPUS-032: NetworkPolicies add up. The Ops `ovtp-app-baseline` (`app NotIn [gateway]`) selects
/// workspace Pods, which carry no `app` label, and opens the namespace and 0.0.0.0/0:443. The start
/// must be refused before anything is applied; the DEV overlay that excludes workspace Pods passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opus_032_kubernetes_start_refuses_an_additive_wildcard_egress_policy() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mut baseline = json!({
        "metadata": { "name": "ovtp-app-baseline", "namespace": "ai-guard" },
        "spec": {
            "podSelector": {
                "matchExpressions": [{ "key": "app", "operator": "NotIn", "values": ["gateway"] }]
            },
            "policyTypes": ["Ingress", "Egress"],
            "egress": [
                { "to": [{ "podSelector": {} }] },
                {
                    "to": [{ "ipBlock": { "cidr": "0.0.0.0/0", "except": ["10.110.0.0/16"] } }],
                    "ports": [{ "protocol": "TCP", "port": 443 }]
                }
            ]
        }
    });
    let state = Arc::new(Mutex::new(M41MockK8sState {
        policies: json!({ "apiVersion": "v1", "kind": "List", "items": [baseline.clone()] }),
        ready_after_gets: 1,
        pod_gets: 0,
        applied: false,
    }));
    let (backend, handle) = start_m41_mock_k8s(&root, Arc::clone(&state)).await;
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Kubernetes);

    let err = backend
        .start_workspace(&record, &[0x42u8; 32])
        .expect_err("OPUS-032: an additive wildcard-egress NetworkPolicy must block the start");
    assert!(
        err.message.contains("ovtp-app-baseline"),
        "unexpected error: {err}"
    );
    assert!(
        !state.lock().unwrap().applied,
        "OPUS-032: nothing may be applied before the policy check"
    );

    // ovtp-ops DEV/QA overlay: workspace Pods are excluded from the shared baseline.
    baseline["spec"]["podSelector"]["matchExpressions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "key": "ai-guard.ovpt.io/component",
            "operator": "NotIn",
            "values": ["persistent-unleash-workspace"]
        }));
    state.lock().unwrap().policies = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            baseline,
            build_kubernetes_workspace_network_policy("ai-guard", &record)
        ]
    });
    assert_eq!(
        backend.start_workspace(&record, &[0x42u8; 32]),
        Ok("http://10.0.0.9:3000".to_owned())
    );
    handle.abort();
}

/// OPUS-032: like the Job, the workspace Pod mounts only `tls.crt`, `tls.key` and `ca.crt` from
/// the worker mTLS Secret.
#[test]
fn opus_032_kubernetes_workspace_mounts_only_the_worker_mtls_keys() {
    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Kubernetes);
    let pod = build_kubernetes_workspace_pod(
        "ai-guard",
        &record,
        "ai-guard-unleash-workspace-worker",
        "gvisor",
        Some("unleash-worker-mtls"),
        "ws-hmac-secret",
        Some(TEST_UI_PROXY_ORIGIN),
    )
    .unwrap();
    let mtls = pod["spec"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|volume| volume["name"] == "worker-mtls")
        .unwrap();
    assert_eq!(
        mtls["secret"]["items"],
        json!([
            { "key": "tls.crt", "path": "tls.crt" },
            { "key": "tls.key", "path": "tls.key" },
            { "key": "ca.crt", "path": "ca.crt" }
        ]),
        "OPUS-032: the whole worker mTLS Secret is mounted"
    );
}

#[tokio::test]
async fn opus_036_checkpoints_keep_only_the_five_newest_archives() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::new();
    let (ws_id, _, _) = provision_workspace(&gw, &client).await;
    let url = format!(
        "http://{}/api/v1/installations/{}/persistent-workspaces/{ws_id}/checkpoint",
        gw.addr, gw.installation_id
    );
    let mut receipts = Vec::new();
    for _ in 0..7 {
        gw.clock.advance(1);
        let resp = client
            .post(&url)
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let receipt: Value = resp.json().await.unwrap();
        receipts.push((
            receipt["checkpoint_id"].as_str().unwrap().to_owned(),
            format!(
                "ws-{ws_id}-{}-{}.tar.gz",
                receipt["created_at"].as_i64().unwrap(),
                receipt["checkpoint_id"].as_str().unwrap()
            ),
        ));
    }
    let dir = gw
        ._temp
        .path()
        .join("aifm_state/persistent-workspace-checkpoints");
    let archives_of_workspace = || -> Vec<String> {
        fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(&format!("ws-{ws_id}-")))
            .collect()
    };
    let mut kept = archives_of_workspace();
    kept.sort();
    let mut newest: Vec<String> = receipts[2..].iter().map(|(_, a)| a.clone()).collect();
    newest.sort();
    assert_eq!(
        kept, newest,
        "only the five newest checkpoint archives stay on disk"
    );
    let db = rusqlite::Connection::open(gw.service.store().db_path()).unwrap();
    let last: String = db
        .query_row(
            "SELECT payload_json FROM aifm_audit_events
             WHERE kind = 'persistent_workspace.checkpointed' ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let last: Value = serde_json::from_str(&last).unwrap();
    assert_eq!(last["pruned_checkpoint_ids"], json!([receipts[1].0]));
    assert!(gw.service.store().verify_audit_chain().is_ok());

    let kill = client
        .post(url.replace("/checkpoint", "/kill"))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "opus_036", "remove_volume": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(kill.status(), StatusCode::OK);
    let killed: Value = kill.json().await.unwrap();
    assert_eq!(killed["state"], "KILLED");
    assert_eq!(
        archives_of_workspace(),
        Vec::<String>::new(),
        "a confirmed kill removes every checkpoint archive of the workspace"
    );
}

#[tokio::test]
async fn opus_037_remove_volume_kill_leaves_no_checkpoint_archive_or_receipt() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::new();
    let (ws_id, _, _) = provision_workspace(&gw, &client).await;
    let base = format!(
        "http://{}/api/v1/installations/{}/persistent-workspaces/{ws_id}",
        gw.addr, gw.installation_id
    );
    let checkpoint = || {
        client
            .post(format!("{base}/checkpoint"))
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
    };
    let dir = gw
        ._temp
        .path()
        .join("aifm_state/persistent-workspace-checkpoints");
    let archives = || {
        fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with(&format!("ws-{ws_id}-"))
            })
            .count()
    };
    let db = rusqlite::Connection::open(gw.service.store().db_path()).unwrap();
    let receipts = || -> i64 {
        db.query_row(
            "SELECT COUNT(*) FROM persistent_workspace_checkpoints WHERE workspace_id = ?1",
            rusqlite::params![ws_id],
            |row| row.get(0),
        )
        .unwrap()
    };
    let summary = || -> Option<String> {
        db.query_row(
            "SELECT latest_checkpoint_sha256 FROM persistent_workspaces WHERE workspace_id = ?1",
            rusqlite::params![ws_id],
            |row| row.get(0),
        )
        .unwrap()
    };

    for _ in 0..2 {
        assert_eq!(checkpoint().await.unwrap().status(), StatusCode::OK);
    }
    // A third capture finishes on disk, then the kill commits before it is recorded.
    let (written_tx, written) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    *gw.backend.hold_checkpoint.lock().unwrap() = Some((written_tx, release_rx));
    let racing = tokio::spawn(checkpoint());
    tokio::time::timeout(Duration::from_secs(5), written)
        .await
        .expect("racing archive written")
        .unwrap();
    assert_eq!((archives(), receipts()), (3, 2));
    assert!(summary().is_some());

    let removed = client
        .post(format!("{base}/kill"))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "opus_037", "remove_volume": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::OK);
    assert_eq!(
        removed.json::<Value>().await.unwrap()["volume_removed"],
        true
    );
    release.send(()).unwrap();
    assert_eq!(
        racing.await.unwrap().unwrap().status(),
        StatusCode::CONFLICT
    );

    assert_eq!(archives(), 0, "no archive of a removed volume may stay");
    assert_eq!(
        receipts(),
        0,
        "checkpoint receipts must go with their archives"
    );
    assert_eq!(
        summary(),
        None,
        "a killed workspace must not advertise a deleted checkpoint"
    );
    let killed: String = db
        .query_row(
            "SELECT payload_json FROM aifm_audit_events
             WHERE kind = 'persistent_workspace.killed' ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let killed: Value = serde_json::from_str(&killed).unwrap();
    assert_eq!(killed["checkpoints_purged"], 2);
    assert!(gw.service.store().verify_audit_chain().is_ok());
}

/// OPUS-115: a resume that loses the race against `DELETE {remove_volume: true}` must not leave
/// behind the volume it recreated, so the `volume_removed: true` receipt stays true.
#[tokio::test]
async fn opus_115_resume_racing_a_volume_removing_kill_leaves_no_volume() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::new();
    let (ws_id, volume_name, _) = provision_workspace(&gw, &client).await;
    let ws_url = format!(
        "http://{}/api/v1/installations/{}/persistent-workspaces/{ws_id}",
        gw.addr, gw.installation_id
    );
    let paused = client
        .post(format!("{ws_url}/pause"))
        .bearer_auth(AIFM_OP_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(paused.status(), StatusCode::OK);

    // The resume passes admission, then the kill completes before the runtime call goes on.
    let (entered_tx, entered) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    *gw.backend.hold_start.lock().unwrap() = Some((entered_tx, release_rx));
    let resume = tokio::spawn(
        client
            .post(format!("{ws_url}/resume"))
            .bearer_auth(AIFM_OP_TOKEN)
            .send(),
    );
    tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("resume inside the runtime call")
        .unwrap();
    let killed: Value = client
        .delete(&ws_url)
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "offboarding", "remove_volume": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(killed["state"], "KILLED");
    assert_eq!(killed["volume_removed"], true);
    release.send(()).unwrap();

    assert_eq!(
        resume.await.unwrap().unwrap().status(),
        StatusCode::CONFLICT
    );
    assert!(
        !gw.backend.volume_dir(&volume_name).exists(),
        "OPUS-115: the resume recreated the volume removed by the confirmed kill"
    );
}

#[test]
fn opus_110_docker_workspaces_never_fall_back_to_default_runc() {
    let accepted = |runtime: Option<&str>| {
        let mut config = json!({"kind": "docker", "internal_network": "aig-ws-internal"});
        if let Some(runtime) = runtime {
            config["runtime"] = json!(runtime);
        }
        serde_json::from_value::<agentsandbox::aifm::PersistentWorkspaceBackendConfigV1>(config)
            .is_ok_and(|config| config.validate().is_ok())
    };
    assert!(
        !accepted(None),
        "a docker backend without an explicit sandboxed runtime runs workspaces under the daemon default runc"
    );
    for refused in ["runc", "crun", "", "kata --privileged"] {
        assert!(
            !accepted(Some(refused)),
            "runtime {refused:?} must be refused"
        );
    }
    for sandboxed in ["runsc", "kata", "kata-qemu"] {
        assert!(
            accepted(Some(sandboxed)),
            "runtime {sandboxed:?} must be accepted"
        );
    }

    let record = workspace_record(agentsandbox::aifm::PersistentWorkspaceRuntimeKindV1::Docker);
    let args = build_docker_run_args(
        &record,
        "aig-ws-internal",
        "runsc",
        None,
        None,
        Some(TEST_UI_PROXY_ORIGIN),
    )
    .expect("docker args");
    assert!(args.contains(&"--runtime=runsc".to_owned()));
    assert!(
        build_docker_run_args(
            &record,
            "aig-ws-internal",
            "runc",
            None,
            None,
            Some(TEST_UI_PROXY_ORIGIN),
        )
        .is_err()
    );
}

/// OPUS-114: expired UI tickets and sessions carry the owner's id and display name. The next
/// ticket issuance purges those expired for more than an hour instead of keeping them forever.
#[tokio::test]
async fn opus_114_ticket_issuance_purges_expired_ui_tickets_and_sessions() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let db = rusqlite::Connection::open(gw.service.store().db_path()).unwrap();
    let ui_rows = || -> (i64, i64) {
        db.query_row(
            "SELECT (SELECT COUNT(*) FROM persistent_workspace_ui_tickets),
                    (SELECT COUNT(*) FROM persistent_workspace_ui_sessions)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    assert_eq!(ui_rows(), (1, 1));

    // The 8 h session expired more than an hour ago; Alice opens the UI again.
    gw.clock.advance(8 * 3600 + 3600 + 1);
    let issued = client
        .post(format!(
            "{base}/api/v1/installations/{}/persistent-workspaces/{ws_id}/ui-ticket",
            gw.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "alice@entreprise-a",
            "ttl_seconds": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::CREATED);
    assert_eq!(
        ui_rows(),
        (1, 0),
        "OPUS-114: expired UI tickets and sessions stay in aifm_control.sqlite"
    );
    assert!(gw.service.store().verify_audit_chain().is_ok());
}

// OPUS-033 RC2 : le proxy ne relaie que des en-têtes de réponse amont explicitement autorisés.
#[tokio::test]
async fn opus_033_proxy_drops_origin_wide_upstream_response_headers() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let resp = client
        .get(format!(
            "{base}/ui-proxy/workspaces/{ws_id}/hostile-headers"
        ))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    for name in [
        "service-worker-allowed",
        "clear-site-data",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "refresh",
    ] {
        assert!(
            resp.headers().get(name).is_none(),
            "{name} relayé depuis l'amont"
        );
    }
    let location = resp
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned());
    assert!(
        location
            .as_deref()
            .is_none_or(|l| l.starts_with(&format!("/ui-proxy/workspaces/{ws_id}/"))),
        "Location hors du workspace relayée : {location:?}"
    );
}

// OPUS-033 RC2 : l'enregistrement d'un Service Worker est refusé sous /ui-proxy.
#[tokio::test]
async fn opus_033_proxy_refuses_service_worker_script_fetches() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let resp = client
        .get(format!("{base}/ui-proxy/workspaces/{ws_id}/sw.js"))
        .header("host", "ws.aiguard.example.test")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie}"))
        .header("service-worker", "script")
        .header("sec-fetch-dest", "serviceworker")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// OPUS-033 RC4 : chaque workspace a sa propre origine ; l'origine d'un autre workspace est refusée.
#[tokio::test]
async fn opus_033_each_workspace_ui_has_its_own_origin() {
    const TEMPLATE: &str = "https://{workspace}.ws.aiguard.example.test";
    let gw = boot_test_gateway_with_origin(TEMPLATE).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_b, _, ticket_b) = provision_workspace(&gw, &client).await;
    let origin_of = |id: Uuid| format!("https://w-{}.ws.aiguard.example.test", id.simple());
    let own = origin_of(Uuid::parse_str(&ws_b).unwrap());
    let foreign = origin_of(Uuid::new_v4());
    let exchange = |origin: String| {
        client
            .post(format!("{base}/ui-proxy/workspaces/{ws_b}/_auth/exchange"))
            .header("origin", origin)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .json(&json!({ "ticket": ticket_b }))
            .send()
    };
    for refused in [foreign.clone(), TEST_UI_PROXY_ORIGIN.to_owned()] {
        assert_eq!(
            exchange(refused).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
    let accepted = exchange(own.clone()).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let cookie_b = extract_host_cookie_value(
        accepted
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap(),
        &ws_b,
    );
    let write = |origin: String| {
        client
            .post(format!("{base}/ui-proxy/workspaces/{ws_b}/api/write"))
            .header("origin", origin)
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_b}"))
            .body("written")
            .send()
    };
    assert_eq!(
        write(foreign).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(write(own).await.unwrap().status(), StatusCode::OK);
    let inst = gw.installation_id;
    let ticket = client
        .post(format!(
            "{base}/api/v1/installations/{inst}/persistent-workspaces/{ws_b}/ui-ticket"
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": "alice@entreprise-a",
            "owner_display_name": "Alice Martin",
            "ttl_seconds": 60
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        ticket["ui_origin"],
        origin_of(Uuid::parse_str(&ws_b).unwrap())
    );
}

#[tokio::test]
async fn opus_195_planted_session_cookie_does_not_hide_the_owner_session() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let get_state = |cookies: String| {
        client
            .get(format!("{base}/ui-proxy/workspaces/{ws_id}/api/state"))
            .header("host", "ws.aiguard.example.test")
            .header("cookie", cookies)
            .send()
    };

    // A sibling origin's longer-path cookie is sent first (RFC 6265bis 5.8.3).
    let planted = get_state(format!(
        "{UI_PROXY_COOKIE_NAME}=JUNK; {UI_PROXY_COOKIE_NAME}={cookie}"
    ))
    .await
    .unwrap();
    assert_eq!(planted.status(), StatusCode::OK);
    assert_eq!(
        planted.json::<Value>().await.unwrap()["owner"],
        "alice@entreprise-a"
    );

    // At most 32 candidates are validated per request; beyond that, access stays refused.
    let mut flooded: String = (0..32)
        .map(|i| format!("{UI_PROXY_COOKIE_NAME}=JUNK{i}; "))
        .collect();
    flooded.push_str(&format!("{UI_PROXY_COOKIE_NAME}={cookie}"));
    assert_eq!(
        get_state(flooded).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn opus_035_036_114_ws_traffic_storage_accounting_and_autonomous_sweep() {
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{}", gw.addr);
    let (ws_id, _, ticket) = provision_workspace(&gw, &client).await;
    let cookie = open_workspace_ui(&client, &base, &ws_id, &ticket).await;
    let workspace_id = Uuid::parse_str(&ws_id).unwrap();

    // 1. OPUS-035: active WebSocket frames advance last_active_at even without new HTTP requests.
    let (ws_status, ws_opt) = dial_proxy_websocket(
        gw.addr,
        &format!("/ui-proxy/workspaces/{ws_id}/ws/events"),
        Some(&cookie),
    )
    .await;
    assert_eq!(ws_status, 101);
    let mut ws_stream = ws_opt.expect("WS upgrade through UI proxy");
    gw.clock.advance(120);
    ws_stream
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "active-terminal-keystroke".into(),
        ))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .expect("echo frame timeout")
        .expect("echo frame present")
        .expect("echo frame ok");
    assert!(matches!(
        echoed,
        tokio_tungstenite::tungstenite::Message::Text(_)
    ));
    let active_after_ws = gw
        .service
        .store()
        .get_persistent_workspace(gw.installation_id, gw.tenant_id, workspace_id)
        .unwrap()
        .unwrap()
        .last_active_at;
    assert_eq!(
        active_after_ws,
        BASE_NOW + 120,
        "OPUS-035: active WebSocket traffic must advance last_active_at"
    );
    let _ = ws_stream.close(None).await;

    // 2. OPUS-036: storage_bytes_used reflects the exact sum of retained checkpoints and resets to 0 on kill.
    let ckpt_url = format!(
        "{base}/api/v1/installations/{}/persistent-workspaces/{ws_id}/checkpoint",
        gw.installation_id
    );
    let mut sum_bytes = 0u64;
    for i in 0..3 {
        gw.clock.advance(1);
        let resp = client
            .post(&ckpt_url)
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "checkpoint {i}");
        let body: Value = resp.json().await.unwrap();
        sum_bytes += body["size_bytes"].as_u64().unwrap();
    }
    let rec_after_ckpts = gw
        .service
        .store()
        .get_persistent_workspace(gw.installation_id, gw.tenant_id, workspace_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        rec_after_ckpts.storage_bytes_used, sum_bytes,
        "OPUS-036: storage_bytes_used must reflect total retained checkpoint bytes"
    );

    // 3. OPUS-114: autonomous sweep_expired_ui_access purges expired tickets/sessions without a new ticket call.
    gw.clock.advance(8 * 3600 + 3600 + 5);
    let (purged_tickets, purged_sessions) = gw
        .service
        .store()
        .sweep_expired_ui_access(gw.clock.now_unix())
        .unwrap();
    assert!(purged_tickets >= 1 && purged_sessions >= 1);

    // Kill resets storage_bytes_used to 0 alongside checkpoint purge.
    let kill_resp = client
        .post(format!(
            "{base}/api/v1/installations/{}/persistent-workspaces/{ws_id}/kill",
            gw.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "remove_volume": true, "reason": "m75_test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(kill_resp.status(), StatusCode::OK);
    let rec_killed = gw
        .service
        .store()
        .get_persistent_workspace(gw.installation_id, gw.tenant_id, workspace_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_killed.storage_bytes_used, 0);
}

/// CLD-094: statvfs sees the node disk under the DEV/QA `emptyDir` (`sizeLimit: 512Mi`), so the
/// checkpoint budget, not free space, must keep the archives inside the state volume.
#[tokio::test]
async fn cld_094_checkpoints_stay_within_the_512mi_state_volume() {
    const STATE_VOLUME_LIMIT: u64 = 512 * 1024 * 1024;
    let gw = boot_test_gateway().await;
    let client = reqwest::Client::new();
    let base = format!(
        "http://{}/api/v1/installations/{}/persistent-workspaces",
        gw.addr, gw.installation_id
    );
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut statuses = Vec::new();
    for round in 0..2 {
        let created: Value = client
            .post(&base)
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&create_workspace_payload(
                "alice@entreprise-a",
                "Alice Martin",
                &format!("cld094 {round}"),
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_id = created["workspace_id"].as_str().unwrap();
        let start = client
            .post(format!("{base}/{ws_id}/start"))
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::OK);
        // 56 MiB written by the user into /workspace that gzip cannot shrink.
        let blob: Vec<u8> = (0..56 * 1024 * 1024 / 8)
            .flat_map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed.to_le_bytes()
            })
            .collect();
        let volume = gw
            .backend
            .volume_dir(created["volume_name"].as_str().unwrap());
        fs::write(volume.join("blob.bin"), blob).unwrap();
        for _ in 0..5 {
            gw.clock.advance(1);
            let resp = client
                .post(format!("{base}/{ws_id}/checkpoint"))
                .bearer_auth(AIFM_OP_TOKEN)
                .send()
                .await
                .unwrap();
            statuses.push(resp.status());
        }
        let pause = client
            .post(format!("{base}/{ws_id}/pause"))
            .bearer_auth(AIFM_OP_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(pause.status(), StatusCode::OK);
    }
    let dir = gw
        ._temp
        .path()
        .join("aifm_state/persistent-workspace-checkpoints");
    let (mut archives, mut bytes) = (0, 0);
    for entry in fs::read_dir(&dir).unwrap() {
        archives += 1;
        bytes += entry.unwrap().metadata().unwrap().len();
    }
    assert!(
        bytes <= STATE_VOLUME_LIMIT,
        "CLD-094: {archives} archives hold {bytes} bytes, beyond the 512Mi state volume: {statuses:?}"
    );
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE),
        "{statuses:?}"
    );
    let accepted = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert_eq!(archives, accepted, "a refused checkpoint leaves no archive");
}

/// CLD-094: a capture in flight holds its 64 MiB maximum until it is recorded.
#[tokio::test]
async fn cld_094_a_capture_in_flight_holds_its_maximum_in_the_budget() {
    let gw = boot_test_gateway().await;
    gw.service
        .attach_checkpoint_budget(65 * 1024 * 1024)
        .unwrap();
    let client = reqwest::Client::new();
    let (ws_id, _, _) = provision_workspace(&gw, &client).await;
    let url = format!(
        "http://{}/api/v1/installations/{}/persistent-workspaces/{ws_id}/checkpoint",
        gw.addr, gw.installation_id
    );
    let checkpoint = || client.post(&url).bearer_auth(AIFM_OP_TOKEN).send();
    let (written_tx, written) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    *gw.backend.hold_checkpoint.lock().unwrap() = Some((written_tx, release_rx));
    let first = tokio::spawn(checkpoint());
    tokio::time::timeout(Duration::from_secs(5), written)
        .await
        .expect("first archive written")
        .unwrap();
    assert_eq!(
        checkpoint().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "a second capture must not start while the first may still grow to 64 MiB"
    );
    release.send(()).unwrap();
    assert_eq!(first.await.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(
        checkpoint().await.unwrap().status(),
        StatusCode::OK,
        "a recorded capture gives its reservation back"
    );
}
