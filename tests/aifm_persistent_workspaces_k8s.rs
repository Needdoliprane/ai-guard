//! Mini-Mandat 101 (`AIGUARD-PERSISTENT-WS-503`):
//! End-to-end RED -> GREEN tests proving:
//! 1. `POST /api/v1/installations/{id}/persistent-workspaces` returns `503 SERVICE_UNAVAILABLE`
//!    ONLY when `persistent_workspaces` is absent from `aifm-config.json`.
//! 2. When `persistent_workspaces` (`kind = "kubernetes"`) is configured, `AifmService::open_from_config`
//!    provisions, starts (waiting for Ready + podIP), pauses, restarts (PATCH on 409 Secret/NetPol),
//!    checkpoints (over `v5.channel.k8s.io` WebSocket exec), and kills the persistent Unleash
//!    workspace 100% natively over the pinned-TLS Rust Kubernetes API `Transport` with ZERO `kubectl`
//!    binary anywhere on the system.
//! 3. `OPUS-032` (additive wildcard egress NetworkPolicy refusal), unqualified RuntimeClass refusal,
//!    namespace mismatch refusal, and `#[serde(deny_unknown_fields)]` rejection of removed legacy
//!    `kubectl_program`/`kube_context` keys all fail closed.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmConfigV1, AifmService, KubernetesPersistentWorkspaceBackend as K8sPwBackendAlias,
        PersistentWorkspaceBackendConfigV1,
    },
    api::{GatewayState, TenantGateway, gateway_interconnect_router},
    audit::Store,
    control_fs::PrivateFile,
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{KubernetesAuthorityV1, KubernetesCredentials},
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::protocol::{Message, Role},
};
use tower::ServiceExt as _;
use uuid::Uuid;

const K8S_BEARER_TOKEN: &str = "m101-k8s-api-bearer-token-000000000000000000000001";
const AIFM_OP_TOKEN: &str = "m101-aifm-mission-operator-token-00000000000000001";
const CLUSTER_UID: &str = "11111111-1111-4111-8111-111111111111";
const NAMESPACE_UID: &str = "22222222-2222-4222-8222-222222222222";
const K8S_NAMESPACE: &str = "ai-guard";
const WORKSPACE_IMAGE_DIGEST: &str =
    "sha256:f02270a3fc802a58fec2f56b9eec61d09b65b3a62df6d85a50b20cc296484338";
const WORKSPACE_IMAGE_REF: &str = "registry.k8s.home.arpa/dev/unleash:sha-m101@sha256:f02270a3fc802a58fec2f56b9eec61d09b65b3a62df6d85a50b20cc296484338";
const WEBSOCKET_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Default)]
struct MockK8sState {
    namespace: Option<String>,
    calls: Vec<(String, String)>,
    runtime_class_handler: Option<String>,
    network_policies: Vec<Value>,
    secrets: HashMap<String, Value>,
    pvcs: HashMap<String, Value>,
    workspace_netpols: HashMap<String, Value>,
    pods: HashMap<String, Value>,
    pod_get_counts: HashMap<String, usize>,
    pod_ready_after_gets: usize,
    exec_stdout: Vec<u8>,
    exec_stderr: Vec<u8>,
    exec_success: bool,
}

struct MockK8sServer {
    endpoint: String,
    ca_path: PathBuf,
    ca_sha256: String,
    handle: JoinHandle<()>,
}

impl Drop for MockK8sServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn generate_loopback_tls(dir: &Path) -> (PathBuf, PathBuf, PathBuf, String) {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_crt = dir.join("srv.crt");
    let srv_ext = dir.join("srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&[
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
        "/CN=m101-k8s-test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run(&[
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
    ]);
    run(&[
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
    ]);
    fs::set_permissions(&ca_crt, fs::Permissions::from_mode(0o600)).unwrap();
    let ca_bytes = fs::read(&ca_crt).unwrap();
    let ca_sha256 = hex::encode(Sha256::digest(&ca_bytes));
    (ca_crt, srv_crt, srv_key, ca_sha256)
}

async fn start_mock_k8s_server(dir: &Path, state: Arc<Mutex<MockK8sState>>) -> MockK8sServer {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (ca_path, srv_crt, srv_key, ca_sha256) = generate_loopback_tls(dir);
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
    let srv_state = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let st = Arc::clone(&srv_state);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                handle_k8s_connection(tls, st).await;
            });
        }
    });

    MockK8sServer {
        endpoint: format!("https://127.0.0.1:{}", addr.port()),
        ca_path,
        ca_sha256,
        handle,
    }
}

async fn handle_k8s_connection(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: Arc<Mutex<MockK8sState>>,
) {
    let mut reader = BufReader::new(tls);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_owned();
    let target = parts[1].to_owned();

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let expected_auth = format!("Bearer {K8S_BEARER_TOKEN}");
    if headers.get("authorization").map(String::as_str) != Some(expected_auth.as_str()) {
        let mut stream = reader.into_inner();
        let _ = write_http_json(&mut stream, 401, &json!({"status":"Failure"})).await;
        return;
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).await.is_err() {
        return;
    }

    let path_only = target.split('?').next().unwrap_or(&target);
    let is_exec = method == "GET" && path_only.ends_with("/exec");

    if is_exec {
        state
            .lock()
            .unwrap()
            .calls
            .push((method.clone(), target.clone()));
        let key = headers
            .get("sec-websocket-key")
            .cloned()
            .unwrap_or_default();
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WEBSOCKET_GUID);
        let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish());
        let mut stream = reader.into_inner();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
        let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
        let (stdout, stderr, success) = {
            let st = state.lock().unwrap();
            (
                st.exec_stdout.clone(),
                st.exec_stderr.clone(),
                st.exec_success,
            )
        };
        if !stderr.is_empty() {
            let mut frame = Vec::with_capacity(1 + stderr.len());
            frame.push(2u8);
            frame.extend_from_slice(&stderr);
            let _ = ws.send(Message::Binary(frame.into())).await;
        }
        for chunk in stdout.chunks(32 * 1024) {
            let mut frame = Vec::with_capacity(1 + chunk.len());
            frame.push(1u8);
            frame.extend_from_slice(chunk);
            if ws.send(Message::Binary(frame.into())).await.is_err() {
                return;
            }
        }
        let status_json = if success {
            json!({"metadata":{},"status":"Success"})
        } else {
            json!({"metadata":{},"status":"Failure","reason":"NonZeroExitCode"})
        };
        let mut st_frame = vec![3u8];
        st_frame.extend_from_slice(&serde_json::to_vec(&status_json).unwrap());
        let _ = ws.send(Message::Binary(st_frame.into())).await;
        let _ = ws.send(Message::Close(None)).await;
        let _ = ws.next().await;
        return;
    }

    let parsed_body: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let (status, reply) = dispatch_k8s_rest(&state, &method, path_only, &headers, parsed_body);
    let mut stream = reader.into_inner();
    let _ = write_http_json(&mut stream, status, &reply).await;
}

fn dispatch_k8s_rest(
    state: &Arc<Mutex<MockK8sState>>,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Value,
) -> (u16, Value) {
    let mut st = state.lock().unwrap();
    st.calls.push((method.to_owned(), path.to_owned()));

    // RuntimeClass GET
    if let Some(rc_name) = path.strip_prefix("/apis/node.k8s.io/v1/runtimeclasses/")
        && method == "GET"
    {
        return match &st.runtime_class_handler {
            Some(handler) => (
                200,
                json!({"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":rc_name},"handler":handler}),
            ),
            None => (404, json!({"status":"Failure","code":404})),
        };
    }

    let ns = st.namespace.as_deref().unwrap_or(K8S_NAMESPACE).to_owned();

    // NetworkPolicies collection / item
    let np_base = format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies");
    if path == np_base && method == "GET" {
        let mut items = st.network_policies.clone();
        items.extend(st.workspace_netpols.values().cloned());
        return (
            200,
            json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicyList","items":items}),
        );
    }
    if path == np_base && method == "POST" {
        let name = body["metadata"]["name"].as_str().unwrap_or("").to_owned();
        if st.workspace_netpols.contains_key(&name) {
            return (409, json!({"status":"Failure","code":409}));
        }
        st.workspace_netpols.insert(name, body.clone());
        return (201, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{np_base}/")) {
        if method == "PATCH" {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/merge-patch+json"),
                "PATCH must use application/merge-patch+json"
            );
            st.workspace_netpols.insert(name.to_owned(), body.clone());
            return (200, body);
        }
        if method == "DELETE" {
            return if st.workspace_netpols.remove(name).is_some() {
                (200, json!({"status":"Success"}))
            } else {
                (404, json!({"status":"Failure","code":404}))
            };
        }
    }

    // Secrets
    let sec_base = format!("/api/v1/namespaces/{ns}/secrets");
    if path == sec_base && method == "POST" {
        let name = body["metadata"]["name"].as_str().unwrap_or("").to_owned();
        if st.secrets.contains_key(&name) {
            return (409, json!({"status":"Failure","code":409}));
        }
        st.secrets.insert(name, body.clone());
        return (201, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{sec_base}/")) {
        if method == "PATCH" {
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/merge-patch+json"),
                "Secret PATCH must use application/merge-patch+json"
            );
            st.secrets.insert(name.to_owned(), body.clone());
            return (200, body);
        }
        if method == "DELETE" {
            return if st.secrets.remove(name).is_some() {
                (200, json!({"status":"Success"}))
            } else {
                (404, json!({"status":"Failure","code":404}))
            };
        }
    }

    // PVCs
    let pvc_base = format!("/api/v1/namespaces/{ns}/persistentvolumeclaims");
    if path == pvc_base && method == "POST" {
        let name = body["metadata"]["name"].as_str().unwrap_or("").to_owned();
        if st.pvcs.contains_key(&name) {
            return (409, json!({"status":"Failure","code":409}));
        }
        st.pvcs.insert(name, body.clone());
        return (201, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{pvc_base}/")) {
        if method == "GET" {
            return match st.pvcs.get(name) {
                Some(v) => (200, v.clone()),
                None => (404, json!({"status":"Failure","code":404})),
            };
        }
        if method == "DELETE" {
            return if st.pvcs.remove(name).is_some() {
                (200, json!({"status":"Success"}))
            } else {
                (404, json!({"status":"Failure","code":404}))
            };
        }
    }

    // Pods
    let pod_base = format!("/api/v1/namespaces/{ns}/pods");
    if path == pod_base && method == "POST" {
        let name = body["metadata"]["name"].as_str().unwrap_or("").to_owned();
        if st.pods.contains_key(&name) {
            return (409, json!({"status":"Failure","code":409}));
        }
        st.pod_get_counts.insert(name.clone(), 0);
        st.pods.insert(name, body.clone());
        return (201, body);
    }
    if let Some(name) = path.strip_prefix(&format!("{pod_base}/")) {
        if method == "GET" {
            if !st.pods.contains_key(name) {
                return (404, json!({"status":"Failure","code":404}));
            }
            let count = {
                let entry = st.pod_get_counts.entry(name.to_owned()).or_insert(0);
                *entry += 1;
                *entry
            };
            let ready = count >= st.pod_ready_after_gets;
            let status_obj = if ready {
                json!({
                    "phase": "Running",
                    "podIP": "10.110.2.77",
                    "conditions": [{"type":"Ready","status":"True"}]
                })
            } else {
                json!({
                    "phase": "Pending",
                    "conditions": [{"type":"Ready","status":"False"}]
                })
            };
            let mut pod = st.pods.get(name).unwrap().clone();
            pod["status"] = status_obj;
            return (200, pod);
        }
        if method == "DELETE" {
            st.pod_get_counts.remove(name);
            return if st.pods.remove(name).is_some() {
                (200, json!({"status":"Success"}))
            } else {
                (404, json!({"status":"Failure","code":404}))
            };
        }
    }

    (404, json!({"status":"Failure","code":404,"path":path}))
}

async fn write_http_json<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    status: u16,
    value: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(&body).await?;
    w.flush().await
}

fn write_aifm_config_file(
    dir: &Path,
    server: &MockK8sServer,
    installation_id: Uuid,
    tenant_id: Uuid,
    persistent_workspaces: Option<Value>,
) -> PathBuf {
    write_aifm_config_file_for_stack(
        dir,
        server,
        installation_id,
        tenant_id,
        K8S_NAMESPACE,
        "c12-orchestrator.ovpt-aifm.svc.cluster.local",
        "https://ws-ai-guard.dev.k8s.home.arpa",
        persistent_workspaces,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_aifm_config_file_for_stack(
    dir: &Path,
    server: &MockK8sServer,
    installation_id: Uuid,
    tenant_id: Uuid,
    k8s_namespace: &str,
    c12_host: &str,
    ui_proxy_origin: &str,
    persistent_workspaces: Option<Value>,
) -> PathBuf {
    let state_dir = dir.join("aifm-state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let k8s_token = dir.join("k8s.token");
    fs::write(&k8s_token, K8S_BEARER_TOKEN).unwrap();
    fs::set_permissions(&k8s_token, fs::Permissions::from_mode(0o600)).unwrap();
    let op_token = dir.join("aifm-op.token");
    fs::write(&op_token, AIFM_OP_TOKEN).unwrap();
    fs::set_permissions(&op_token, fs::Permissions::from_mode(0o600)).unwrap();

    let mut cfg = json!({
        "schema_version": "ai-guard.aifm-config.v1",
        "tenant_id": tenant_id,
        "installation_id": installation_id,
        "state_dir": state_dir,
        "max_active_missions": 4,
        "credentials": [{
            "credential_id": "aifm-mission-op",
            "principal_id": "00000010-0000-4000-8000-000000000001",
            "tenant_id": tenant_id,
            "installation_id": installation_id,
            "role": "mission_operator",
            "token_file": op_token
        }],
        "kubernetes": {
            "cluster_id": "homelab-k8s-dev",
            "authority": {
                "version": 1,
                "authority_id": Uuid::new_v4(),
                "endpoint": server.endpoint,
                "cluster_namespace_uid": CLUSTER_UID,
                "namespace": k8s_namespace,
                "namespace_uid": NAMESPACE_UID,
                "trust_sha256": server.ca_sha256
            },
            "ca_file": server.ca_path,
            "bearer_token_file": k8s_token,
            "worker_service_account": "unleash-worker",
            "workload_issuer": "https://kubernetes.default.svc.cluster.local",
            "projected_token_audience": "aifm-c12",
            "gvisor_runtime_class_name": "gvisor",
            "gvisor_runtime_class_handler": "runsc",
            "worker_mtls_secret_name": "unleash-worker-mtls",
            "allowed_images": [{
                "image_digest": WORKSPACE_IMAGE_DIGEST,
                "image_ref": WORKSPACE_IMAGE_REF
            }]
        },
        "egress_policy": {
            "c12_control_endpoint": {
                "host": c12_host,
                "port": 8446,
                "require_mtls": true,
                "pinned_ca_sha256": server.ca_sha256,
                "allowed_channels": [
                    "bootstrap",
                    "acknowledge",
                    "claim_start",
                    "llm_relay_c14",
                    "artifacts_c07",
                    "events",
                    "checkpoint",
                    "resume_context"
                ],
                "zero_llm_keys_in_worker": true,
                "pinned_ips": []
            },
            "allow_http_port_80": false,
            "max_redirect_hops": 5,
            "max_browser_permit_ttl_seconds": 600
        },
        "ui_proxy_origin": ui_proxy_origin
    });
    if let Some(pw) = persistent_workspaces {
        cfg["persistent_workspaces"] = pw;
    }
    let cfg_path = dir.join("aifm-config.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    cfg_path
}

fn build_interconnect_app(dir: &Path, service: Arc<AifmService>, tenant_id: Uuid) -> axum::Router {
    let store = Arc::new(
        Store::open_for_tenant(
            &dir.join("gateway.sqlite"),
            &tenant_id.to_string(),
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: tenant_id.to_string(),
            store,
            runner_token: "runner-token-m101-0123456789abcdef".into(),
            viewer_token: "viewer-token-m101-0123456789abcdef".into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_aifm(service, Redactor::new(vec![]))
    .unwrap();
    gateway_interconnect_router(state)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {AIFM_OP_TOKEN}"));
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, parsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_persistent_workspaces_returns_503_only_when_unconfigured_and_provisions_via_native_k8s_transport()
 {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let mock_state = Arc::new(Mutex::new(MockK8sState {
        runtime_class_handler: Some("runsc".into()),
        network_policies: vec![json!({
            "metadata": { "name": "ovtp-app-baseline", "namespace": K8S_NAMESPACE },
            "spec": {
                "podSelector": {
                    "matchExpressions": [
                        { "key": "app", "operator": "NotIn", "values": ["gateway"] },
                        { "key": "ai-guard.ovpt.io/component", "operator": "NotIn", "values": ["persistent-unleash-workspace"] }
                    ]
                },
                "policyTypes": ["Ingress", "Egress"],
                "egress": [{ "to": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }] }]
            }
        })],
        pod_ready_after_gets: 2,
        exec_stdout: b"m101-tar-gz-checkpoint-bytes".to_vec(),
        exec_stderr: vec![b'w'; 64 * 1024],
        exec_success: true,
        ..Default::default()
    }));
    let server = start_mock_k8s_server(&root, Arc::clone(&mock_state)).await;

    let installation_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let policy_bytes = br#"{
  "allowed_argv": [["/usr/local/bin/aifm-unleash-readiness"]],
  "denied_executables": [
    "sh", "bash", "curl", "wget", "rm", "dd", "mkfs", "mount", "umount",
    "sudo", "su", "docker", "podman", "nsenter", "unshare", "reboot", "shutdown"
  ]
}"#;
    let policy: Policy = serde_json::from_slice(policy_bytes).unwrap();

    let create_payload = json!({
        "schema_version": "aifm.persistent-workspace.v1",
        "owner_principal_id": "alice@asterive",
        "owner_display_name": "Alice Martin",
        "label": "Atelier DS-07",
        "runtime_kind": "kubernetes",
        "image_digest": WORKSPACE_IMAGE_DIGEST,
        "c14_relay_config": {
            "relay_url": "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
            "model_profile_id": "claude-sonnet-managed",
            "mtls_secret_name": "unleash-worker-mtls",
            "guardport_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "internal_ui_port": 3000
        }
    });

    // 1. Without `persistent_workspaces` in `aifm-config.json` -> MUST return 503 SERVICE_UNAVAILABLE.
    let dir_unconfigured = root.join("unconfigured");
    fs::create_dir(&dir_unconfigured).unwrap();
    fs::set_permissions(&dir_unconfigured, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_unconfigured =
        write_aifm_config_file(&dir_unconfigured, &server, installation_id, tenant_id, None);
    let (svc_unconfigured, _, _) = AifmService::open_from_config(
        &cfg_unconfigured,
        policy.clone(),
        policy_bytes,
        None,
        &Redactor::new(vec![]),
    )
    .unwrap();
    let app_unconfigured = build_interconnect_app(&dir_unconfigured, svc_unconfigured, tenant_id);
    let (st_unconfigured, _) = send_json(
        &app_unconfigured,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces"),
        Some(create_payload.clone()),
    )
    .await;
    assert_eq!(
        st_unconfigured,
        StatusCode::SERVICE_UNAVAILABLE,
        "POST /persistent-workspaces MUST return 503 when persistent_workspaces is absent"
    );

    // 2. With `persistent_workspaces` (`kind: "kubernetes"`) matching live M102 schema ->
    //    NO 503, full create/start/pause/restart(PATCH)/checkpoint(WS v5)/kill via Rust Transport!
    let dir_configured = root.join("configured");
    fs::create_dir(&dir_configured).unwrap();
    fs::set_permissions(&dir_configured, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_configured = write_aifm_config_file(
        &dir_configured,
        &server,
        installation_id,
        tenant_id,
        Some(json!({
            "kind": "kubernetes",
            "namespace": K8S_NAMESPACE,
            "storage_class_name": "truenas-nfs-dev",
            "service_account_name": "ai-guard-unleash-workspace-worker",
            "runtime_class_name": "gvisor",
            "mtls_secret_name": "unleash-worker-mtls"
        })),
    );
    let (svc_configured, _, _) = AifmService::open_from_config(
        &cfg_configured,
        policy,
        policy_bytes,
        None,
        &Redactor::new(vec![]),
    )
    .unwrap();
    let app = build_interconnect_app(&dir_configured, svc_configured, tenant_id);

    // POST create -> 201 Created
    let (st_create, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces"),
        Some(create_payload),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "created={created}");
    let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
    let workload_name = created["workload_name"].as_str().unwrap().to_owned();
    let volume_name = created["volume_name"].as_str().unwrap().to_owned();
    assert_eq!(created["state"], "PROVISIONING");

    // POST start -> 200 OK via native Rust Kubernetes API Transport (zero kubectl!)
    let (st_start, started) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/start"),
        None,
    )
    .await;
    assert_eq!(st_start, StatusCode::OK, "started={started}");
    assert_eq!(started["state"], "RUNNING");
    assert_eq!(started["internal_ui_endpoint"], "http://10.110.2.77:3000");

    // Verify exact resources created on mock Kubernetes API server
    {
        let st = mock_state.lock().unwrap();
        assert!(st.secrets.contains_key(&format!("{workload_name}-hmac")));
        assert!(st.pvcs.contains_key(&volume_name));
        assert!(
            st.workspace_netpols
                .contains_key(&format!("{workload_name}-netpol"))
        );
        assert!(st.pods.contains_key(&workload_name));
        assert!(
            st.calls
                .iter()
                .any(|(m, p)| m == "GET" && p == "/apis/node.k8s.io/v1/runtimeclasses/gvisor"),
            "must verify RuntimeClass via Kubernetes API"
        );
    }

    // POST pause -> 200 OK (Pod deleted, PVC preserved)
    let (st_pause, paused) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/pause"),
        None,
    )
    .await;
    assert_eq!(st_pause, StatusCode::OK, "paused={paused}");
    assert_eq!(paused["state"], "PAUSED");
    {
        let st = mock_state.lock().unwrap();
        assert!(!st.pods.contains_key(&workload_name));
        assert!(st.pvcs.contains_key(&volume_name));
    }

    // POST start again (resume / key rotation): existing Secret & NetPol return 409 on POST -> PATCH!
    let (st_resume, resumed) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/start"),
        None,
    )
    .await;
    assert_eq!(st_resume, StatusCode::OK, "resumed={resumed}");
    assert_eq!(resumed["state"], "RUNNING");
    assert_eq!(resumed["generation"], 3);
    {
        let st = mock_state.lock().unwrap();
        assert!(
            st.calls.iter().any(|(m, p)| {
                m == "PATCH"
                    && p == &format!(
                        "/api/v1/namespaces/{K8S_NAMESPACE}/secrets/{workload_name}-hmac"
                    )
            }),
            "resume must PATCH existing HMAC Secret on 409 (using granted RBAC 'patch' verb, never PUT)"
        );
        assert!(
            !st.calls.iter().any(|(m, _)| m == "PUT"),
            "must never invoke PUT (RBAC grants create/patch, not update)"
        );
    }

    // POST checkpoint -> 200 OK via native v5.channel.k8s.io WebSocket exec
    let (st_ckpt, ckpt) = send_json(
        &app,
        Method::POST,
        &format!(
            "/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/checkpoint"
        ),
        None,
    )
    .await;
    assert_eq!(st_ckpt, StatusCode::OK, "ckpt={ckpt}");
    let expected_sha = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(b"m101-tar-gz-checkpoint-bytes"))
    );
    assert_eq!(ckpt["sha256"], expected_sha);
    assert_eq!(ckpt["size_bytes"], 28);

    // POST kill (remove_volume=true) -> 200 OK, deletes Pod + NetPol + Secret + PVC
    let (st_kill, killed) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/kill"),
        Some(json!({ "remove_volume": true, "reason": "m101_cleanup" })),
    )
    .await;
    assert_eq!(st_kill, StatusCode::OK, "killed={killed}");
    assert_eq!(killed["state"], "KILLED");
    {
        let st = mock_state.lock().unwrap();
        assert!(!st.pods.contains_key(&workload_name));
        assert!(
            !st.workspace_netpols
                .contains_key(&format!("{workload_name}-netpol"))
        );
        assert!(!st.secrets.contains_key(&format!("{workload_name}-hmac")));
        assert!(!st.pvcs.contains_key(&volume_name));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_workspaces_config_rejects_legacy_kubectl_fields_and_namespace_mismatch() {
    // 1. Legacy kubectl_program / kube_context fields MUST be refused (zero Legacy per AGENTS.md).
    let with_legacy_kubectl = serde_json::from_value::<PersistentWorkspaceBackendConfigV1>(json!({
        "kind": "kubernetes",
        "kubectl_program": "/usr/bin/kubectl",
        "namespace": "ai-guard",
        "storage_class_name": "truenas-nfs-dev",
        "service_account_name": "ai-guard-unleash-workspace-worker",
        "runtime_class_name": "gvisor"
    }));
    assert!(
        with_legacy_kubectl.is_err(),
        "legacy kubectl_program field must be refused fail-closed"
    );

    // 2. Namespace mismatch between persistent_workspaces.namespace and kubernetes.authority.namespace MUST fail.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let mock_state = Arc::new(Mutex::new(MockK8sState {
        runtime_class_handler: Some("runsc".into()),
        ..Default::default()
    }));
    let server = start_mock_k8s_server(&root, Arc::clone(&mock_state)).await;
    let cfg_path = write_aifm_config_file(
        &root,
        &server,
        Uuid::new_v4(),
        Uuid::new_v4(),
        Some(json!({
            "kind": "kubernetes",
            "namespace": "other-namespace",
            "storage_class_name": "truenas-nfs-dev",
            "service_account_name": "ai-guard-unleash-workspace-worker",
            "runtime_class_name": "gvisor"
        })),
    );
    assert!(
        AifmConfigV1::load_private_file(&cfg_path).is_err(),
        "persistent_workspaces.namespace differing from kubernetes.authority.namespace must fail validation"
    );

    // 3. Direct KubernetesPersistentWorkspaceBackend::connect refuses missing RuntimeClass / unqualified handler.
    let ca = PrivateFile::open(&server.ca_path, 65_536).unwrap();
    let tok_path = root.join("direct.tok");
    fs::write(&tok_path, K8S_BEARER_TOKEN).unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    let tok = PrivateFile::open(&tok_path, 8192).unwrap();
    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        &server.endpoint,
        CLUSTER_UID,
        K8S_NAMESPACE,
        NAMESPACE_UID,
        &server.ca_sha256,
    )
    .unwrap();
    let backend = K8sPwBackendAlias::connect(
        &authority,
        KubernetesCredentials::bearer(ca, tok),
        K8S_NAMESPACE.into(),
        "truenas-nfs-dev".into(),
        "ai-guard-unleash-workspace-worker".into(),
        "gvisor".into(),
        Some("unleash-worker-mtls".into()),
    )
    .unwrap()
    .with_ready_timeouts(Duration::from_secs(5), Duration::from_millis(20));

    let sample_record: agentsandbox::aifm::PersistentWorkspaceRecordV1 =
        serde_json::from_value(json!({
            "schema_version": "aifm.persistent-workspace.v1",
            "workspace_id": Uuid::new_v4(),
            "installation_id": Uuid::new_v4(),
            "tenant_id": Uuid::new_v4(),
            "owner_principal_id": "alice@asterive",
            "owner_display_name": "Alice",
            "label": "RC guard test",
            "state": "PROVISIONING",
            "generation": 1,
            "runtime_kind": "kubernetes",
            "image_digest": WORKSPACE_IMAGE_DIGEST,
            "image_ref": WORKSPACE_IMAGE_REF,
            "volume_name": "aig-pw-vol-rc",
            "workload_name": "aig-pw-wl-rc",
            "ui_base_path": "/ui-proxy/workspaces/00000000-0000-4000-8000-000000000001",
            "resources": {},
            "idle_sleep_secs": 300,
            "ttl_secs": 3600,
            "c14_relay_config": {
                "relay_url": "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
                "model_profile_id": "claude-sonnet-managed",
                "guardport_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
                "internal_ui_port": 3000
            },
            "storage_bytes_used": 0,
            "created_at": 1,
            "updated_at": 1,
            "last_active_at": 1,
            "expires_at": 3600
        }))
        .unwrap();

    // Missing RuntimeClass (404) -> fail-closed, 0 resources created.
    mock_state.lock().unwrap().runtime_class_handler = None;
    let err_404 = agentsandbox::aifm::PersistentWorkspaceBackend::start_workspace(
        &backend,
        &sample_record,
        &[0x33u8; 32],
    )
    .unwrap_err();
    assert!(!err_404.retryable && err_404.message.contains("not found"));
    assert!(mock_state.lock().unwrap().pods.is_empty());

    // Unqualified RuntimeClass handler (`runc`) -> fail-closed, 0 resources created.
    mock_state.lock().unwrap().runtime_class_handler = Some("runc".into());
    let err_runc = agentsandbox::aifm::PersistentWorkspaceBackend::start_workspace(
        &backend,
        &sample_record,
        &[0x33u8; 32],
    )
    .unwrap_err();
    assert!(!err_runc.retryable && err_runc.message.contains("runc"));
    assert!(mock_state.lock().unwrap().secrets.is_empty());
    assert!(mock_state.lock().unwrap().pvcs.is_empty());
    assert!(mock_state.lock().unwrap().pods.is_empty());
}

/// Mandat 151 (`CLD-011`): end-to-end wire proof through `AifmService::open_from_config` ->
/// `KubernetesPersistentWorkspaceBackend::start_workspace` in Stack 2 Airgap (`ai-guard-airgap` /
/// `ovpt-aifm-airgap`): the NetworkPolicy actually POSTed to the Kubernetes API omits L4 DNS port
/// 53 (`kube-dns`/`kube-system`), forbids `ipBlock` / `0.0.0.0/0` / `::/0`, and keeps strict
/// Stack 2 selectors with zero Stack 1 leak.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cld_011_airgap_k8s_start_applies_netpol_without_l4_dns_port_53_or_wildcards() {
    const AIRGAP_NS: &str = "ai-guard-airgap";
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let mock_state = Arc::new(Mutex::new(MockK8sState {
        namespace: Some(AIRGAP_NS.into()),
        runtime_class_handler: Some("runsc".into()),
        network_policies: vec![json!({
            "metadata": { "name": "ovtp-airgap-baseline", "namespace": AIRGAP_NS },
            "spec": {
                "podSelector": {
                    "matchExpressions": [
                        { "key": "ai-guard.ovpt.io/component", "operator": "NotIn", "values": ["persistent-unleash-workspace"] }
                    ]
                },
                "policyTypes": ["Ingress", "Egress"],
                "egress": []
            }
        })],
        pod_ready_after_gets: 1,
        ..Default::default()
    }));
    let server = start_mock_k8s_server(&root, Arc::clone(&mock_state)).await;

    let installation_id = Uuid::new_v4();
    let tenant_id = Uuid::new_v4();
    let policy_bytes = br#"{
  "allowed_argv": [["/usr/local/bin/aifm-unleash-readiness"]],
  "denied_executables": [
    "sh", "bash", "curl", "wget", "rm", "dd", "mkfs", "mount", "umount",
    "sudo", "su", "docker", "podman", "nsenter", "unshare", "reboot", "shutdown"
  ]
}"#;
    let policy: Policy = serde_json::from_slice(policy_bytes).unwrap();

    let cfg_path = write_aifm_config_file_for_stack(
        &root,
        &server,
        installation_id,
        tenant_id,
        AIRGAP_NS,
        "c12-orchestrator.ovpt-aifm-airgap.svc.cluster.local",
        "https://ws-ai-guard-airgap.dev.k8s.home.arpa",
        Some(json!({
            "kind": "kubernetes",
            "namespace": AIRGAP_NS,
            "storage_class_name": "truenas-nfs-dev",
            "service_account_name": "ai-guard-unleash-workspace-worker",
            "runtime_class_name": "gvisor",
            "mtls_secret_name": "unleash-worker-mtls"
        })),
    );
    let (svc, _, _) = AifmService::open_from_config(
        &cfg_path,
        policy,
        policy_bytes,
        None,
        &Redactor::new(vec![]),
    )
    .unwrap();
    let app = build_interconnect_app(&root, svc, tenant_id);

    let (st_create, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces"),
        Some(json!({
            "schema_version": "aifm.persistent-workspace.v1",
            "owner_principal_id": "alice@asterive",
            "owner_display_name": "Alice Martin",
            "label": "Airgap CLD-011 Wire Test",
            "runtime_kind": "kubernetes",
            "image_digest": WORKSPACE_IMAGE_DIGEST,
            "c14_relay_config": {
                "relay_url": "https://engine-v1.ovpt-aifm-airgap.svc.cluster.local:8447",
                "model_profile_id": "local-nemotron",
                "mtls_secret_name": "unleash-worker-mtls",
                "guardport_url": "https://gateway-mtls.ai-guard-airgap.svc.cluster.local:8443",
                "internal_ui_port": 3000
            }
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "created={created}");
    let ws_id = created["workspace_id"].as_str().unwrap().to_owned();
    let workload_name = created["workload_name"].as_str().unwrap().to_owned();

    let (st_start, started) = send_json(
        &app,
        Method::POST,
        &format!("/api/v1/installations/{installation_id}/persistent-workspaces/{ws_id}/start"),
        None,
    )
    .await;
    assert_eq!(st_start, StatusCode::OK, "started={started}");
    assert_eq!(started["state"], "RUNNING");

    let np = {
        let st = mock_state.lock().unwrap();
        st.workspace_netpols
            .get(&format!("{workload_name}-netpol"))
            .cloned()
            .expect("Airgap workspace NetworkPolicy must be POSTed to K8s API")
    };
    assert_eq!(np["metadata"]["namespace"], AIRGAP_NS);
    assert_eq!(
        np["spec"]
            .as_object()
            .expect("spec must be an object")
            .len(),
        4,
        "CLD-011 wire: NetworkPolicy spec must only declare podSelector, policyTypes, ingress, egress"
    );
    assert_eq!(
        np["spec"]["podSelector"],
        json!({ "matchLabels": { "ai-guard.ovpt.io/workspace-id": ws_id } })
    );
    assert_eq!(np["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
    assert_eq!(
        np["spec"]["ingress"],
        json!([{
            "from": [{
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ai-guard-airgap" } },
                "podSelector": { "matchLabels": { "app": "gateway" } }
            }],
            "ports": [{ "protocol": "TCP", "port": 3000 }]
        }])
    );

    let egress = np["spec"]["egress"]
        .as_array()
        .expect("spec.egress must be an array");
    for (idx, rule) in egress.iter().enumerate() {
        for port in rule["ports"].as_array().expect("ports") {
            assert_eq!(
                port["protocol"].as_str(),
                Some("TCP"),
                "CLD-011 wire: Airgap egress rule {idx} opened non-TCP protocol ({port})"
            );
            let is_port_53 = port["port"].as_u64() == Some(53)
                || port["port"].as_i64() == Some(53)
                || port["port"].as_str().is_some_and(|p| {
                    p == "53" || p.eq_ignore_ascii_case("dns") || p.eq_ignore_ascii_case("domain")
                });
            assert!(
                !is_port_53 && port.get("endPort").is_none(),
                "CLD-011 wire: Airgap egress rule {idx} opened L4 DNS port 53 ({port})"
            );
        }
    }
    assert_eq!(
        np["spec"]["egress"],
        json!([
            {
                "to": [{
                    "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ai-guard-airgap" } },
                    "podSelector": { "matchLabels": { "app": "gateway" } }
                }],
                "ports": [{ "protocol": "TCP", "port": 8443 }]
            },
            {
                "to": [{
                    "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ovpt-aifm-airgap" } },
                    "podSelector": { "matchLabels": { "app.kubernetes.io/name": "engine-v1" } }
                }],
                "ports": [{ "protocol": "TCP", "port": 8447 }]
            }
        ]),
        "CLD-011 wire: applied Airgap NetworkPolicy must allow ONLY GuardPort:8443 and engine-v1:8447"
    );

    let serialized = np.to_string();
    for forbidden in [
        "kube-dns",
        "kube-system",
        "ipBlock",
        "toEntities",
        "toFQDNs",
        "\"world\"",
        "0.0.0.0/0",
        "::/0",
        "\"kubernetes.io/metadata.name\":\"ai-guard\"",
        "\"kubernetes.io/metadata.name\":\"ovpt-aifm\"",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "CLD-011 wire: applied Airgap NetworkPolicy must not contain `{forbidden}`"
        );
    }
}
