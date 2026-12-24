//! Mandat 54 (ai-guard — Confinement 3/6):
//! Business Workspace Scoping (`data_workspace_id`, `ovpt.workspaces.v1`) across:
//! - Mode 2 Ephemeral Runs (`worker-v2`) & Persistent Unleash Workspaces (immutability + 403 cross-workspace)
//! - Zero-Trust UI Proxy (`/ui-proxy/workspaces/<id>/*`, cryptographic ticket binding + signed `X-AIGuard-Data-Workspace-Id`)
//! - Scoped `(tenant_id, data_workspace_id)` Kill-Switch (kills B's WS/runs immediately while D stays 100% active)
//! - K8s Job/Pod/PVC/NetPol & Docker/Podman labels/env vars (`ovpt.io/data-workspace-id`, `AIGUARD_DATA_WORKSPACE_ID`)
//! - GuardPort v1.1 (`unleash.guard.v1.1` + `approval_v1` + signed audit chain + `EventQuery` + `ovtp-logging` NDJSON)
//! - Per-workspace quotas & `require_data_workspace = true`
//! - Enterprise OIDC `workspace_claim_paths = ["groups", "affectation"]` fallback when `groups` is absent.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmMachineCredentialConfig, AifmMachineRole, AifmService,
        AifmServiceRuntimeOptions, DataWorkspacePolicyConfigV1, DataWorkspaceQuotaV1,
        MISSION_CANCEL_REQUEST_V1, MISSION_OPERATION_REQUEST_V1, MISSION_RESUME_REQUEST_V1,
        MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1, MissionAssignmentV1, MissionMutationRequestV1,
        MissionOperationRequestV1, MissionResumeRequestV1, MissionSuspendForApprovalRequestV1,
        PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceRecordV1,
        PersistentWorkspaceRuntimeKindV1, UI_PROXY_COOKIE_NAME, build_docker_run_args,
        build_kubernetes_workspace_network_policy, build_kubernetes_workspace_pod,
        build_kubernetes_workspace_pvc, build_zero_secret_worker_env,
        verify_proxy_identity_signature_scoped,
    },
    api::{GatewayState, OidcClaimsMappingV1, gateway_router},
    audit::{EventQuery, Store},
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1_1,
        approval::HEADER_MAPPING_PROFILE,
        kill_switch::KillSwitchCoordinator,
        policy::{GuardProfileMode, GuardV1Config, GuardV1PolicyRules, GuardV1TenantConfig},
    },
    identity::HumanCapabilityV1,
    observability::{HEADER_DATA_WORKSPACE_ID, LogCaptureGuard},
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, MissionResourceProfileV1,
        MissionRuntimeBackend, ObservedJob, ObservedJobPod, RuntimeClassObservation,
    },
};
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use futures_util::{SinkExt, StreamExt};
use ring::digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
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

const AIFM_OP_TOKEN: &str = "m54-aifm-operator-token-0000000000000001";
const AIFM_READ_TOKEN: &str = "m54-aifm-reader-token-0000000000000002";
const GUARD_RUNNER_TOKEN: &str = "m54-guard-runner-token-0000000000000003";
const IMAGE_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const IMAGE_REF: &str = "docker.io/dolicorp/unleash-worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WORKFLOW_SHA: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SOURCE_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const POLICY_JSON: &str = r#"{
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
}
impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct MockMissionBackend {
    jobs: Mutex<HashMap<String, (ObservedJob, JobLaunchSpec)>>,
    deleted: Mutex<Vec<String>>,
}

impl MockMissionBackend {
    fn live_jobs(&self) -> Vec<String> {
        self.jobs.lock().unwrap().keys().cloned().collect()
    }
    fn spec_for(&self, job_name: &str) -> Option<JobLaunchSpec> {
        self.jobs
            .lock()
            .unwrap()
            .get(job_name)
            .map(|(_, spec)| spec.clone())
    }
}

impl MissionRuntimeBackend for MockMissionBackend {
    fn cluster_id(&self) -> &str {
        "m54-test-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard-m54"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async {
            Ok(Some(RuntimeClassObservation {
                name: "gvisor".into(),
                handler: "runsc".into(),
            }))
        })
    }
    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        let mut jobs = self.jobs.lock().unwrap();
        let uid = Uuid::new_v4().to_string();
        let obs = ObservedJob {
            cluster_id: "m54-test-cluster".into(),
            namespace: "ai-guard-m54".into(),
            job_name: spec.job_name.clone(),
            job_uid: uid,
            resource_version: "1".into(),
            active: 1,
            succeeded: 0,
            failed: 0,
            terminal_reason: None,
        };
        jobs.insert(spec.job_name.clone(), (obs.clone(), spec.clone()));
        Box::pin(async move { Ok(obs) })
    }
    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        let obs = self
            .jobs
            .lock()
            .unwrap()
            .get(job_name)
            .map(|(j, _)| j.clone());
        Box::pin(async move { Ok(obs) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        _job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        let has = self.jobs.lock().unwrap().contains_key(job_name);
        let pods = if has {
            vec![ObservedJobPod {
                pod_name: format!("{job_name}-pod0"),
                pod_uid: Uuid::new_v4().to_string(),
                service_account: "unleash-worker".into(),
                image: IMAGE_REF.into(),
                phase: "Running".into(),
                oom_killed: false,
                evicted: false,
                exit_code: None,
                started_at: Some("2026-12-14T00:00:00Z".into()),
            }]
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(pods) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        _job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        self.jobs.lock().unwrap().remove(job_name);
        self.deleted.lock().unwrap().push(job_name.to_owned());
        Box::pin(async { Ok(DeleteJobOutcome::Deleted) })
    }
}

struct LiveUnleashServer {
    endpoint: String,
    handle: JoinHandle<()>,
}

impl Drop for LiveUnleashServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn verify_scoped_headers(
    headers: &HashMap<String, String>,
    hmac_key: &[u8],
) -> Result<(String, Option<Uuid>, Option<String>), &'static str> {
    if headers.contains_key("cookie") || headers.contains_key("authorization") {
        return Err("browser_secret_header_leaked");
    }
    let tenant_id = Uuid::parse_str(
        headers
            .get("x-aiguard-tenant-id")
            .ok_or("missing_tenant_id")?,
    )
    .map_err(|_| "bad_tenant")?;
    let owner = headers
        .get("x-aiguard-owner-principal")
        .ok_or("missing_owner")?;
    let display = headers
        .get("x-aiguard-owner-display-name")
        .ok_or("missing_display")?;
    let ws_id = Uuid::parse_str(
        headers
            .get("x-aiguard-workspace-id")
            .ok_or("missing_ws_id")?,
    )
    .map_err(|_| "bad_ws")?;
    let generation: u64 = headers
        .get("x-aiguard-generation")
        .ok_or("missing_gen")?
        .parse()
        .map_err(|_| "bad_gen")?;
    let ts: i64 = headers
        .get("x-aiguard-auth-ts")
        .ok_or("missing_ts")?
        .parse()
        .map_err(|_| "bad_ts")?;
    let sig = headers.get("x-aiguard-auth-sig").ok_or("missing_sig")?;
    let dws_id = match headers.get("x-aiguard-data-workspace-id") {
        Some(raw) => Some(Uuid::parse_str(raw).map_err(|_| "bad_dws_uuid")?),
        None => None,
    };
    let dws_slug = headers.get("x-aiguard-data-workspace-slug").cloned();
    if !verify_proxy_identity_signature_scoped(
        hmac_key, tenant_id, owner, display, ws_id, dws_id, generation, ts, sig,
    ) {
        return Err("invalid_scoped_hmac");
    }
    Ok((owner.clone(), dws_id, dws_slug))
}

fn spawn_live_unleash_server(
    hmac_key: Vec<u8>,
) -> Result<LiveUnleashServer, PersistentWorkspaceBackendError> {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| PersistentWorkspaceBackendError::new(format!("bind: {e}"), true))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| PersistentWorkspaceBackendError::new(format!("nonblocking: {e}"), true))?;
    let addr = std_listener
        .local_addr()
        .map_err(|e| PersistentWorkspaceBackendError::new(format!("local_addr: {e}"), true))?;
    let listener = TcpListener::from_std(std_listener)
        .map_err(|e| PersistentWorkspaceBackendError::new(format!("tokio listener: {e}"), true))?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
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
                let mut headers = HashMap::new();
                for h in req.headers {
                    if let Ok(v) = std::str::from_utf8(h.value) {
                        headers.insert(h.name.to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let (owner, dws_id, dws_slug) = match verify_scoped_headers(&headers, &key) {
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
                                let dws_str = dws_id.map(|u| u.to_string()).unwrap_or_default();
                                let reply = format!("echo:{txt}:owner={owner}:dws={dws_str}");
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
                let body = json!({
                    "owner": owner,
                    "data_workspace_id": dws_id,
                    "data_workspace_slug": dws_slug,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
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

struct LivePwBackend {
    servers: Mutex<HashMap<Uuid, LiveUnleashServer>>,
    removed_volumes: Mutex<Vec<Uuid>>,
}

impl LivePwBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            servers: Mutex::new(HashMap::new()),
            removed_volumes: Mutex::new(Vec::new()),
        })
    }

    fn is_running(&self, workspace_id: Uuid) -> bool {
        self.servers.lock().unwrap().contains_key(&workspace_id)
    }

    fn volume_was_removed(&self, workspace_id: Uuid) -> bool {
        self.removed_volumes.lock().unwrap().contains(&workspace_id)
    }
}

impl PersistentWorkspaceBackend for LivePwBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        let mut servers = self.servers.lock().unwrap();
        let srv = spawn_live_unleash_server(hmac_key.to_vec())?;
        let ep = srv.endpoint.clone();
        servers.insert(record.workspace_id, srv);
        Ok(ep)
    }
    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        self.servers.lock().unwrap().remove(&record.workspace_id);
        Ok(())
    }
    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        out_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        let bytes = b"m54-checkpoint-tar-gz";
        fs::write(out_path, bytes)
            .map_err(|e| PersistentWorkspaceBackendError::new(e.to_string(), false))?;
        Ok((
            format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
            bytes.len() as u64,
        ))
    }
    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        self.servers.lock().unwrap().remove(&record.workspace_id);
        if remove_volume {
            self.removed_volumes
                .lock()
                .unwrap()
                .push(record.workspace_id);
        }
        Ok(remove_volume)
    }
}

struct M54Harness {
    _dir: TempDir,
    tenant_id: Uuid,
    installation_id: Uuid,
    policy_sha: String,
    base_url: String,
    addr: SocketAddr,
    client: reqwest::Client,
    store: Arc<Store>,
    aifm: Arc<AifmService>,
    pw_backend: Arc<LivePwBackend>,
    mission_backend: Arc<MockMissionBackend>,
    server_handle: JoinHandle<()>,
}

impl Drop for M54Harness {
    fn drop(&mut self) {
        self.server_handle.abort();
    }
}

impl M54Harness {
    async fn start(policy_cfg: Option<DataWorkspacePolicyConfigV1>) -> Self {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let tenant_id = Uuid::new_v4();
        let installation_id = Uuid::new_v4();
        let redactor = Redactor::new(vec![]);
        let store = Arc::new(
            Store::open_for_tenant(
                &dir.path().join("audit.sqlite"),
                &tenant_id.to_string(),
                redactor.clone(),
                10_000,
            )
            .unwrap(),
        );
        let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
        let clock = ManualClock::new(BASE_NOW);
        let mission_backend = Arc::new(MockMissionBackend::default());
        let aifm_state_dir = dir.path().join("aifm-state");
        fs::create_dir_all(&aifm_state_dir).unwrap();
        fs::set_permissions(&aifm_state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let op_tok_path = dir.path().join("op.token");
        fs::write(&op_tok_path, AIFM_OP_TOKEN).unwrap();
        fs::set_permissions(&op_tok_path, fs::Permissions::from_mode(0o600)).unwrap();
        let read_tok_path = dir.path().join("read.token");
        fs::write(&read_tok_path, AIFM_READ_TOKEN).unwrap();
        fs::set_permissions(&read_tok_path, fs::Permissions::from_mode(0o600)).unwrap();

        let opts = AifmServiceRuntimeOptions {
            installation_id,
            tenant_id,
            max_active_missions: 8,
            policy_freshness_window_seconds: 30,
            watched_policy_file: None,
            worker_service_account: "unleash-worker".into(),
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
        let credentials = vec![
            AifmMachineCredentialConfig {
                credential_id: "m54-op".into(),
                principal_id: Uuid::new_v4(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: op_tok_path,
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "m54-read".into(),
                principal_id: Uuid::new_v4(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::Read,
                token_file: read_tok_path,
                mtls_allowed_identities: Vec::new(),
            },
        ];
        let (aifm, _policy_handle, aifm_redactor) = AifmService::new(
            &aifm_state_dir,
            opts,
            &credentials,
            policy.clone(),
            POLICY_JSON.as_bytes(),
            mission_backend.clone(),
            clock,
            &redactor,
        )
        .unwrap();
        let pw_backend = LivePwBackend::new();
        aifm.attach_persistent_workspace_backend(pw_backend.clone())
            .unwrap();
        aifm.attach_ui_proxy_origin("https://guard.local.invalid")
            .unwrap();
        if let Some(cfg) = policy_cfg {
            aifm.attach_data_workspace_policy(cfg).unwrap();
        }
        let policy_sha = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(POLICY_JSON.as_bytes()))
        );

        let mut guard_tenants = BTreeMap::new();
        guard_tenants.insert(
            tenant_id.to_string(),
            GuardV1TenantConfig {
                hmac_key: Some(vec![0x42u8; 32]),
                hmac_key_id: Some("k-m54".into()),
                hmac_previous_keys: Vec::new(),
                allow_unsigned_responses: false,
                require_local_human_approval: true,
                runner_token: Some(GUARD_RUNNER_TOKEN.into()),
                viewer_token: None,
                mtls_allowed_identities: Vec::new(),
                peer_credentials: Vec::new(),
                rules: GuardV1PolicyRules {
                    profile: GuardProfileMode::Review,
                    ..GuardV1PolicyRules::default()
                },
            },
        );
        let guard_cfg = GuardV1Config {
            tenants: guard_tenants,
            ..GuardV1Config::default()
        };

        let state = GatewayState::new(
            store.clone(),
            "runner-token-m54".into(),
            "viewer-token-m54".into(),
            policy,
            None,
            redactor,
        )
        .with_aifm(aifm.clone(), aifm_redactor)
        .unwrap()
        .with_guard_v1(guard_cfg)
        .unwrap();
        let router = gateway_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            _dir: dir,
            tenant_id,
            installation_id,
            policy_sha,
            base_url: format!("http://{addr}"),
            addr,
            client,
            store,
            aifm,
            pw_backend,
            mission_backend,
            server_handle,
        }
    }

    async fn create_pw(
        &self,
        owner: &str,
        label: &str,
        dws_id: Option<Uuid>,
        dws_slug: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": owner,
            "owner_display_name": "Utilisateur W",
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
        });
        if let Some(id) = dws_id {
            body["data_workspace_id"] = json!(id);
        }
        if let Some(slug) = dws_slug {
            body["data_workspace_slug"] = json!(slug);
        }
        let resp = self
            .client
            .post(format!(
                "{}/api/v1/installations/{}/persistent-workspaces",
                self.base_url, self.installation_id
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
        let st = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let v: Value = resp.json().await.unwrap();
        (st, v)
    }

    async fn submit_mission(
        &self,
        op_id: Uuid,
        mission_id: Uuid,
        dws_id: Option<Uuid>,
        dws_slug: Option<&str>,
    ) -> (StatusCode, Value) {
        let req = MissionOperationRequestV1 {
            schema_version: MISSION_OPERATION_REQUEST_V1.into(),
            operation_id: op_id,
            mission: MissionAssignmentV1 {
                mission_id,
                tenant_id: self.tenant_id,
                project_id: Uuid::new_v4(),
                run_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                workflow: "aifm-rh-sirh".into(),
                revision: 1,
                installation_id: self.installation_id,
                policy_digest: self.policy_sha.clone(),
                image_digest: IMAGE_DIGEST.into(),
                expires_at: BASE_NOW + 600,
                data_workspace_id: dws_id,
                data_workspace_slug: dws_slug.map(str::to_owned),
            },
            workflow_digest: WORKFLOW_SHA.into(),
            expected_policy_generation: 1,
            profile: "bootstrap-abc-v1".into(),
            source_commit: SOURCE_COMMIT.into(),
        };
        let resp = self
            .client
            .post(format!(
                "{}/api/v1/installations/{}/mission-operations",
                self.base_url, self.installation_id
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&req)
            .send()
            .await
            .unwrap();
        let st = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let v: Value = resp.json().await.unwrap();
        (st, v)
    }

    async fn open_ws_via_proxy(&self, pw_id: Uuid, cookie: &str) -> WebSocketStream<TcpStream> {
        let mut tcp = TcpStream::connect(self.addr).await.unwrap();
        let ws_key = BASE64_STANDARD.encode(Uuid::new_v4().as_bytes());
        let expected_accept = derive_ws_accept(ws_key.as_bytes());
        let req = format!(
            "GET /ui-proxy/workspaces/{pw_id}/ws HTTP/1.1\r\n\
             Host: guard.local.invalid\r\n\
             Origin: https://guard.local.invalid\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {UI_PROXY_COOKIE_NAME}={cookie}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut b = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            let n = tcp.read(&mut b).await.unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            resp_buf.push(b[0]);
        }
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 101 ") && resp_str.contains(&expected_accept),
            "expected 101 Switching Protocols, got: {resp_str}"
        );
        WebSocketStream::from_raw_socket(tcp, Role::Client, None).await
    }
}

fn extract_cookie_value(resp: &reqwest::Response) -> String {
    let raw = resp
        .headers()
        .get("set-cookie")
        .expect("missing set-cookie")
        .to_str()
        .unwrap();
    raw.split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{UI_PROXY_COOKIE_NAME}="))
        .unwrap()
        .to_owned()
}

// ============================================================================
// Proof 1: Cross-workspace 403 even for the SAME user W of the SAME tenant A
// ============================================================================
#[tokio::test]
async fn cross_workspace_commands_refused_403_even_same_user_same_tenant() {
    let h = M54Harness::start(None).await;
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let user_w = "user-w@tenant-a.example";

    // Create Persistent Workspace & Ephemeral Run bound to data_workspace_id = B
    let (st_pw, pw_b) = h
        .create_pw(
            user_w,
            "Atelier Juridique B",
            Some(ws_b),
            Some("direction-juridique"),
        )
        .await;
    assert_eq!(st_pw, StatusCode::CREATED, "pw_b={pw_b}");
    assert_eq!(pw_b["data_workspace_id"], json!(ws_b));
    assert_eq!(pw_b["data_workspace_slug"], json!("direction-juridique"));
    let pw_b_id = Uuid::parse_str(pw_b["workspace_id"].as_str().unwrap()).unwrap();

    // Start persistent workspace B with matching data_workspace_id = B
    let st_start_ok = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/start",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "data_workspace_id": ws_b }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_start_ok.as_u16(), 200);

    // Same user W, same tenant A, targeting B's atelier with data_workspace_id = D -> MUST BE 403!
    let st_get_d = h
        .client
        .get(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_READ_TOKEN)
        .header(HEADER_DATA_WORKSPACE_ID, ws_d.to_string())
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_get_d.as_u16(),
        403,
        "GET with wrong workspace D must be 403"
    );

    let st_pause_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/pause",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "data_workspace_id": ws_d, "reason": "cross_ws_attack" }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_pause_d.as_u16(),
        403,
        "pause with wrong workspace D must be 403"
    );

    let st_ckpt_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/checkpoint",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .header(HEADER_DATA_WORKSPACE_ID, ws_d.to_string())
        .json(&json!({ "data_workspace_id": ws_d }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_ckpt_d.as_u16(),
        403,
        "checkpoint with wrong workspace D must be 403"
    );

    let st_ticket_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/ui-ticket",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": user_w,
            "data_workspace_id": ws_d,
        }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_ticket_d.as_u16(),
        403,
        "ui-ticket with wrong workspace D must be 403"
    );

    let st_kill_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/kill",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "data_workspace_id": ws_d }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_kill_d.as_u16(),
        403,
        "kill with wrong workspace D must be 403"
    );

    // Issue legitimate UI ticket for B, then try exchanging it claiming workspace D -> 403!
    let ticket_resp = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/ui-ticket",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": user_w,
            "data_workspace_id": ws_b,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status().as_u16(), 201);
    let ticket_json: Value = ticket_resp.json().await.unwrap();
    assert_eq!(ticket_json["data_workspace_id"], json!(ws_b));
    let raw_ticket = ticket_json["ticket"].as_str().unwrap();

    let st_exch_d = h
        .client
        .post(format!(
            "{}/ui-proxy/workspaces/{pw_b_id}/_auth/exchange",
            h.base_url
        ))
        .header("host", "guard.local.invalid")
        .header("origin", "https://guard.local.invalid")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header(HEADER_DATA_WORKSPACE_ID, ws_d.to_string())
        .json(&json!({ "ticket": raw_ticket, "data_workspace_id": ws_d }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_exch_d.as_u16(),
        403,
        "UI ticket exchange with wrong workspace D must be 403"
    );

    // Legitimate exchange with workspace B succeeds & forwards signed X-AIGuard-Data-Workspace-Id
    let exch_ok = h
        .client
        .post(format!(
            "{}/ui-proxy/workspaces/{pw_b_id}/_auth/exchange",
            h.base_url
        ))
        .header("host", "guard.local.invalid")
        .header("origin", "https://guard.local.invalid")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .header(HEADER_DATA_WORKSPACE_ID, ws_b.to_string())
        .json(&json!({ "ticket": raw_ticket, "data_workspace_id": ws_b }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch_ok.status().as_u16(), 200);
    let cookie_b = extract_cookie_value(&exch_ok);
    let exch_body: Value = exch_ok.json().await.unwrap();
    assert_eq!(exch_body["data_workspace_id"], json!(ws_b));
    assert_eq!(
        exch_body["data_workspace_slug"],
        json!("direction-juridique")
    );

    // Proxy HTTP request reaches unleash-web with cryptographically signed X-AIGuard-Data-Workspace-Id
    let proxy_resp = h
        .client
        .get(format!(
            "{}/ui-proxy/workspaces/{pw_b_id}/whoami",
            h.base_url
        ))
        .header("host", "guard.local.invalid")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={cookie_b}"))
        .header("x-aiguard-data-workspace-id", ws_d.to_string()) // spoofed browser header MUST be stripped!
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status().as_u16(), 200);
    let upstream: Value = proxy_resp.json().await.unwrap();
    assert_eq!(upstream["data_workspace_id"], json!(ws_b));
    assert_eq!(
        upstream["data_workspace_slug"],
        json!("direction-juridique")
    );

    // Now test Ephemeral Run (worker-v2): submit for B, then attempt cancel/suspend/resume with D -> 403!
    let op_b = Uuid::new_v4();
    let mission_b = Uuid::new_v4();
    let (st_sub, obs_b) = h
        .submit_mission(op_b, mission_b, Some(ws_b), Some("direction-juridique"))
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED, "obs_b={obs_b}");
    assert_eq!(obs_b["mission"]["data_workspace_id"], json!(ws_b));

    let st_cancel_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/mission-operations/{op_b}/cancel",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&MissionMutationRequestV1 {
            schema_version: MISSION_CANCEL_REQUEST_V1.into(),
            request_id: Uuid::new_v4(),
            expected_generation: 1,
            job_uid: obs_b["job_uid"].as_str().map(str::to_owned),
            pod_uid: None,
            reason: Some("cross_ws_cancel".into()),
            data_workspace_id: Some(ws_d),
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_cancel_d.as_u16(),
        403,
        "cancel run B with workspace D must be 403"
    );

    let ckpt_sha = format!("sha256:{}", "c".repeat(64));
    let appr_digest = format!("sha256:{}", "d".repeat(64));
    let st_susp_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/mission-operations/{op_b}/suspend-for-approval",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&MissionSuspendForApprovalRequestV1 {
            schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
            request_id: Uuid::new_v4(),
            expected_generation: 1,
            job_uid: obs_b["job_uid"].as_str().map(str::to_owned),
            pod_uid: obs_b["pod_uid"].as_str().map(str::to_owned),
            approval_request_id: "appr_m54_cross".into(),
            approval_digest: appr_digest.clone(),
            checkpoint_sha256: ckpt_sha.clone(),
            checkpoint_generation: 1,
            approval_expires_at: Some(BASE_NOW + 300),
            reason: Some("cross_ws_suspend".into()),
            data_workspace_id: Some(ws_d),
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_susp_d.as_u16(),
        403,
        "suspend run B with workspace D must be 403"
    );

    // Suspend legitimately with B, then attempt resume with D -> 403!
    let st_susp_b = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/mission-operations/{op_b}/suspend-for-approval",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&MissionSuspendForApprovalRequestV1 {
            schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
            request_id: Uuid::new_v4(),
            expected_generation: 1,
            job_uid: obs_b["job_uid"].as_str().map(str::to_owned),
            pod_uid: obs_b["pod_uid"].as_str().map(str::to_owned),
            approval_request_id: "appr_m54_ok".into(),
            approval_digest: appr_digest.clone(),
            checkpoint_sha256: ckpt_sha.clone(),
            checkpoint_generation: 1,
            approval_expires_at: Some(BASE_NOW + 300),
            reason: Some("valid_suspend".into()),
            data_workspace_id: Some(ws_b),
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_susp_b.as_u16(), 200);

    let st_resume_d = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/mission-operations/{op_b}/resume",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&MissionResumeRequestV1 {
            schema_version: MISSION_RESUME_REQUEST_V1.into(),
            resume_operation_id: Uuid::new_v4(),
            resume_attempt_id: Uuid::new_v4(),
            expected_generation: 1,
            expected_policy_generation: 1,
            policy_digest: h.policy_sha.clone(),
            approval_request_id: "appr_m54_ok".into(),
            approval_digest: appr_digest,
            approval_id: "appr-1".into(),
            approver_id: "user:admin".into(),
            approved_at: BASE_NOW + 10,
            checkpoint_sha256: ckpt_sha,
            checkpoint_generation: 1,
            expires_at: BASE_NOW + 600,
            data_workspace_id: Some(ws_d),
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(
        st_resume_d.as_u16(),
        403,
        "resume run B with workspace D must be 403"
    );

    // Verify list API filtering by `?data_workspace_id=`
    let (_, _) = h
        .create_pw(user_w, "Atelier RH D", Some(ws_d), Some("rh-sirh"))
        .await;
    let list_b: Value = h
        .client
        .get(format!(
            "{}/api/v1/installations/{}/persistent-workspaces?data_workspace_id={ws_b}",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items_b = list_b["items"].as_array().unwrap();
    assert_eq!(items_b.len(), 1);
    assert_eq!(items_b[0]["data_workspace_id"], json!(ws_b));

    let ops_b: Value = h
        .client
        .get(format!(
            "{}/api/v1/installations/{}/mission-operations?data_workspace_id={ws_b}",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ops_b.as_array().unwrap().len(), 1);
    let ops_d: Value = h
        .client
        .get(format!(
            "{}/api/v1/installations/{}/mission-operations?data_workspace_id={ws_d}",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_READ_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ops_d.as_array().unwrap().len(), 0);
}

// ============================================================================
// Proof 2: Kill-Switch scoped to B immediately cuts B's WebSocket & runs
//          while leaving sibling workspace D 100% active!
// ============================================================================
#[tokio::test]
async fn kill_switch_scoped_to_workspace_b_kills_ws_and_runs_of_b_while_d_stays_active() {
    let h = M54Harness::start(None).await;
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let user_w = "user-w@tenant-a.example";

    // Create & start persistent workspaces in B and D for the SAME user W
    let (_, pw_b_val) = h
        .create_pw(user_w, "Atelier B", Some(ws_b), Some("juridique-b"))
        .await;
    let (_, pw_d_val) = h
        .create_pw(user_w, "Atelier D", Some(ws_d), Some("finance-d"))
        .await;
    let pw_b = Uuid::parse_str(pw_b_val["workspace_id"].as_str().unwrap()).unwrap();
    let pw_d = Uuid::parse_str(pw_d_val["workspace_id"].as_str().unwrap()).unwrap();

    for (pw, dws) in [(pw_b, ws_b), (pw_d, ws_d)] {
        let st = h
            .client
            .post(format!(
                "{}/api/v1/installations/{}/persistent-workspaces/{pw}/start",
                h.base_url, h.installation_id
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&json!({ "data_workspace_id": dws }))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st.as_u16(), 200);
    }

    // Submit ephemeral runs in B and D
    let op_b = Uuid::new_v4();
    let op_d = Uuid::new_v4();
    let (st_mb, obs_b) = h
        .submit_mission(op_b, Uuid::new_v4(), Some(ws_b), Some("juridique-b"))
        .await;
    let (st_md, obs_d) = h
        .submit_mission(op_d, Uuid::new_v4(), Some(ws_d), Some("finance-d"))
        .await;
    assert_eq!(st_mb, StatusCode::ACCEPTED);
    assert_eq!(st_md, StatusCode::ACCEPTED);
    let job_b = obs_b["job_name"].as_str().unwrap().to_owned();
    let job_d = obs_d["job_name"].as_str().unwrap().to_owned();

    // Open live WebSockets on BOTH B and D
    let mut cookies = Vec::new();
    for (pw, dws) in [(pw_b, ws_b), (pw_d, ws_d)] {
        let t: Value = h
            .client
            .post(format!(
                "{}/api/v1/installations/{}/persistent-workspaces/{pw}/ui-ticket",
                h.base_url, h.installation_id
            ))
            .bearer_auth(AIFM_OP_TOKEN)
            .json(&json!({
                "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                "owner_principal_id": user_w,
                "data_workspace_id": dws,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let exch = h
            .client
            .post(format!(
                "{}/ui-proxy/workspaces/{pw}/_auth/exchange",
                h.base_url
            ))
            .header("host", "guard.local.invalid")
            .header("origin", "https://guard.local.invalid")
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-mode", "cors")
            .json(&json!({ "ticket": t["ticket"], "data_workspace_id": dws }))
            .send()
            .await
            .unwrap();
        assert_eq!(exch.status().as_u16(), 200);
        cookies.push(extract_cookie_value(&exch));
    }
    let mut ws_stream_b = h.open_ws_via_proxy(pw_b, &cookies[0]).await;
    let mut ws_stream_d = h.open_ws_via_proxy(pw_d, &cookies[1]).await;

    // Verify both live WebSockets echo with exact signed `data_workspace_id`
    ws_stream_b
        .send(WsMessage::Text("ping-b".into()))
        .await
        .unwrap();
    let reply_b = ws_stream_b
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(reply_b.contains(&ws_b.to_string()), "reply_b={reply_b}");

    ws_stream_d
        .send(WsMessage::Text("ping-d".into()))
        .await
        .unwrap();
    let reply_d = ws_stream_d
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(reply_d.contains(&ws_d.to_string()), "reply_d={reply_d}");

    // Trigger Kill-Switch SCOPED STRICTLY TO WORKSPACE B!
    let ks_resp = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/data-workspaces/{ws_b}/kill-switch",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "reason": "workspace_b_compromised", "remove_volumes": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(ks_resp.status().as_u16(), 200);
    let ks_json: Value = ks_resp.json().await.unwrap();
    assert_eq!(ks_json["data_workspace_id"], json!(ws_b));
    assert_eq!(ks_json["killed_persistent_workspace_ids"], json!([pw_b]));
    assert!(
        ks_json["ui_sessions_revoked"].as_u64().unwrap() >= 1,
        "unexpected ks_json={ks_json}"
    );
    assert_eq!(ks_json["cleanup_confirmed"], json!(true));

    // 1. B's WebSocket MUST close immediately!
    let b_next = tokio::time::timeout(Duration::from_secs(2), ws_stream_b.next())
        .await
        .expect("WebSocket B must close immediately upon workspace B Kill-Switch");
    match b_next {
        None | Some(Ok(WsMessage::Close(_))) | Some(Err(_)) => {}
        other => panic!("expected WebSocket B closed, got {other:?}"),
    }

    // 2. B's ephemeral Job was deleted, while D's ephemeral Job is STILL live!
    let live_jobs = h.mission_backend.live_jobs();
    assert!(!live_jobs.contains(&job_b), "B's job must be destroyed");
    assert!(
        live_jobs.contains(&job_d),
        "D's job must remain 100% active"
    );

    // 3. D's WebSocket MUST remain 100% active and keep echoing!
    ws_stream_d
        .send(WsMessage::Text("still-alive-d".into()))
        .await
        .unwrap();
    let reply_d_after = tokio::time::timeout(Duration::from_secs(2), ws_stream_d.next())
        .await
        .expect("WebSocket D must stay responsive")
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(
        reply_d_after.contains("still-alive-d") && reply_d_after.contains(&ws_d.to_string()),
        "D WS failed after B kill-switch: {reply_d_after}"
    );

    // 4. Subsequent HTTP request to D works (200), while B is refused (403)!
    let st_d_http = h
        .client
        .get(format!("{}/ui-proxy/workspaces/{pw_d}/whoami", h.base_url))
        .header("host", "guard.local.invalid")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={}", cookies[1]))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_d_http.as_u16(), 200);

    let st_b_http = h
        .client
        .get(format!("{}/ui-proxy/workspaces/{pw_b}/whoami", h.base_url))
        .header("host", "guard.local.invalid")
        .header("cookie", format!("{UI_PROXY_COOKIE_NAME}={}", cookies[0]))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_b_http.as_u16(), 403);

    // 5. Creating a new run or atelier in revoked workspace B fails closed!
    let (st_new_b, _) = h
        .submit_mission(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Some(ws_b),
            Some("juridique-b"),
        )
        .await;
    assert_eq!(st_new_b, StatusCode::CONFLICT);
}

// ============================================================================
// Proof 3: Labels K8s/Docker/Podman, env vars, GuardPort v1.1, Signed Audit
//          Chain, EventQuery (SQLite), and `ovtp-logging` NDJSON
// ============================================================================
#[tokio::test]
async fn labels_env_guardport_v1_1_audit_chain_and_logging_carry_exact_data_workspace_id() {
    let log_capture = LogCaptureGuard::install();
    let h = M54Harness::start(None).await;
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let dws_slug = "direction-juridique";

    // A. K8s Ephemeral Job/Pod manifest labels + env vars
    let op_b = Uuid::new_v4();
    let (st_sub, obs_b) = h
        .submit_mission(op_b, Uuid::new_v4(), Some(ws_b), Some(dws_slug))
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED);
    let job_name = obs_b["job_name"].as_str().unwrap();
    let spec = h.mission_backend.spec_for(job_name).expect("spec recorded");
    assert_eq!(spec.data_workspace_id, Some(ws_b));
    assert_eq!(spec.data_workspace_slug.as_deref(), Some(dws_slug));
    let manifest = spec.render_job_manifest().unwrap();
    assert_eq!(
        manifest["metadata"]["labels"]["ovpt.io/data-workspace-id"],
        json!(ws_b.to_string())
    );
    assert_eq!(
        manifest["spec"]["template"]["metadata"]["labels"]["ovpt.io/data-workspace-id"],
        json!(ws_b.to_string())
    );
    let worker_env = manifest["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap();
    assert!(
        worker_env.iter().any(|e| {
            e["name"] == "AIGUARD_DATA_WORKSPACE_ID" && e["value"] == ws_b.to_string()
        })
    );
    assert!(
        worker_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_DATA_WORKSPACE_SLUG" && e["value"] == dws_slug })
    );

    // B. Docker/Podman args + K8s Persistent Workspace PVC/NetPol/Pod labels + zero-secret env
    let (_, pw_val) = h
        .create_pw("user-w@tenant-a", "Atelier B", Some(ws_b), Some(dws_slug))
        .await;
    let pw_rec: PersistentWorkspaceRecordV1 = serde_json::from_value(pw_val).unwrap();
    let env = build_zero_secret_worker_env(&pw_rec, None).expect("zero-secret worker env");
    assert_eq!(
        env.get("AIGUARD_DATA_WORKSPACE_ID").map(String::as_str),
        Some(ws_b.to_string().as_str())
    );
    assert_eq!(
        env.get("AIGUARD_DATA_WORKSPACE_SLUG").map(String::as_str),
        Some(dws_slug)
    );

    let docker_args = build_docker_run_args(&pw_rec, "aig-internal", "runsc", None, None, None)
        .expect("docker run args");
    let label_pair = format!("ovpt.io/data-workspace-id={ws_b}");
    assert!(
        docker_args
            .windows(2)
            .any(|w| w[0] == "--label" && w[1] == label_pair),
        "Docker/Podman args must carry --label {label_pair}"
    );

    let mut k8s_pw = pw_rec.clone();
    k8s_pw.runtime_kind = PersistentWorkspaceRuntimeKindV1::Kubernetes;
    let pvc = build_kubernetes_workspace_pvc("aifm", &k8s_pw, "standard");
    let netpol = build_kubernetes_workspace_network_policy("aifm", &k8s_pw);
    let pod = build_kubernetes_workspace_pod(
        "aifm",
        &k8s_pw,
        "unleash-worker",
        "gvisor",
        Some("unleash-mtls"),
        "hmac-secret",
        None,
    )
    .expect("k8s pod manifest");
    for obj in [&pvc, &netpol, &pod] {
        assert_eq!(
            obj["metadata"]["labels"]["ovpt.io/data-workspace-id"],
            json!(ws_b.to_string())
        );
    }

    // C. GuardPort v1.1 evaluation (`approval_v1` profile) -> signed audit chain + constraint + NDJSON
    let eval_id = format!("eval-m54-{}", Uuid::new_v4().simple());
    let deadline_ms = chrono::Utc::now().timestamp_millis() + 120_000;
    let eval_resp = h
        .client
        .post(format!("{}/v1/evaluate", h.base_url))
        .bearer_auth(GUARD_RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .header(HEADER_MAPPING_PROFILE, APPROVAL_V1_PROFILE_ID)
        .header(HEADER_DATA_WORKSPACE_ID, ws_b.to_string())
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": Uuid::new_v4().to_string(),
            "authorization_evaluation_id": eval_id,
            "action_id": "act-m54-1",
            "action_kind": "git_remote",
            "verb": "push",
            "subject": {
                "kind": "invocation",
                "canonical_key": "agent:agent-m54",
                "principal_id": "user-w@tenant-a",
                "cause_ref": "invocation:inv-1",
                "invocation_id": "inv-1",
                "agent_id": "agent-m54",
                "data_workspace_id": ws_b.to_string(),
                "data_workspace_slug": dws_slug,
            },
            "target_scope": "project:demo",
            "resources": ["origin/main"],
            "resource_count": 1,
            "policy_digest": h.policy_sha,
            "intent_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "action_deadline_ms": deadline_ms,
            "isolation_requirements": {
                "mode": "strict",
                "require_process_confinement": true,
                "required_capabilities": []
            },
            "attributes": {}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(eval_resp.status().as_u16(), 200);
    let eval_body: Value = eval_resp.json().await.unwrap();
    assert_eq!(eval_body["decision"], "require_approval");
    let constraints = eval_body["constraints"].as_array().unwrap();
    assert_eq!(
        constraints[0]["parameters"]["data_workspace_id"],
        json!(ws_b.to_string())
    );
    assert_eq!(
        constraints[0]["parameters"]["data_workspace_slug"],
        json!(dws_slug)
    );

    // Verify signed hash-chained SQLite audit store integrity + EventQuery filtering by data_workspace_id
    let integrity = h
        .store
        .integrity()
        .expect("signed audit hash chain must verify");
    assert!(
        integrity.valid,
        "signed audit chain invalid: {:?}",
        integrity.error
    );
    let evs_b = h
        .store
        .events(&EventQuery {
            data_workspace_id: Some(ws_b.to_string()),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(evs_b.len(), 1);
    assert_eq!(
        evs_b[0].event.data["data_workspace_id"],
        json!(ws_b.to_string())
    );
    assert_eq!(evs_b[0].event.data["data_workspace_slug"], json!(dws_slug));
    let evs_d = h
        .store
        .events(&EventQuery {
            data_workspace_id: Some(ws_d.to_string()),
            ..EventQuery::default()
        })
        .unwrap();
    assert!(evs_d.is_empty());

    // Verify `ovtp-logging` NDJSON captured lines include `"data_workspace_id"`
    let logs = log_capture.snapshot();
    assert!(
        logs.iter().any(|line| {
            serde_json::from_str::<Value>(line)
                .ok()
                .is_some_and(|v| v["data_workspace_id"] == json!(ws_b.to_string()))
        }),
        "ovtp-logging NDJSON must emit data_workspace_id"
    );

    // D. GuardPort v1.1 revocation scoped to `data_workspace:<ws_b>` denies B while leaving D allowed/review!
    let rev_st = h
        .client
        .post(format!("{}/v1/revocations", h.base_url))
        .bearer_auth(GUARD_RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": Uuid::new_v4().to_string(),
            "revocation_id": format!("rev-dws-{}", Uuid::new_v4().simple()),
            "subject_kind": "data_workspace",
            "subject_key": format!("data_workspace:{ws_b}"),
            "scope": "global",
            "reason": "workspace_b_revoked_guardport",
            "revision": 1,
            "actor_id": "user:secops"
        }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(rev_st.as_u16(), 200);

    let eval_b_after: Value = h
        .client
        .post(format!("{}/v1/evaluate", h.base_url))
        .bearer_auth(GUARD_RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": Uuid::new_v4().to_string(),
            "authorization_evaluation_id": format!("eval-b-after-{}", Uuid::new_v4().simple()),
            "action_id": "act-b-after",
            "action_kind": "local_write",
            "verb": "write",
            "subject": {
                "kind": "invocation",
                "canonical_key": "agent:agent-b2",
                "principal_id": "user-w@tenant-a",
                "cause_ref": "invocation:inv-2",
                "invocation_id": "inv-2",
                "agent_id": "agent-b2",
                "data_workspace_id": ws_b.to_string(),
            },
            "target_scope": "project:demo",
            "resources": ["/workspace/a.txt"],
            "resource_count": 1,
            "policy_digest": h.policy_sha,
            "intent_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "action_deadline_ms": deadline_ms,
            "isolation_requirements": { "mode": "strict", "require_process_confinement": true, "required_capabilities": [] },
            "attributes": {}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(eval_b_after["decision"], "deny");
    assert_eq!(eval_b_after["reason_code"], "SUBJECT_REVOKED");

    let eval_d_after: Value = h
        .client
        .post(format!("{}/v1/evaluate", h.base_url))
        .bearer_auth(GUARD_RUNNER_TOKEN)
        .header("x-unleash-guard-contract", CONTRACT_V1_1)
        .json(&json!({
            "schema_version": CONTRACT_V1_1,
            "request_id": Uuid::new_v4().to_string(),
            "authorization_evaluation_id": format!("eval-d-after-{}", Uuid::new_v4().simple()),
            "action_id": "act-d-after",
            "action_kind": "local_write",
            "verb": "write",
            "subject": {
                "kind": "invocation",
                "canonical_key": "agent:agent-d2",
                "principal_id": "user-w@tenant-a",
                "cause_ref": "invocation:inv-3",
                "invocation_id": "inv-3",
                "agent_id": "agent-d2",
                "data_workspace_id": ws_d.to_string(),
            },
            "target_scope": "project:demo",
            "resources": ["/workspace/a.txt"],
            "resource_count": 1,
            "policy_digest": h.policy_sha,
            "intent_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            "action_deadline_ms": deadline_ms,
            "isolation_requirements": { "mode": "strict", "require_process_confinement": true, "required_capabilities": [] },
            "attributes": {}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(eval_d_after["reason_code"], "SUBJECT_REVOKED");
}

// ============================================================================
// Proof 4: Per-workspace quotas (bounded by global tenant quota) +
//          `require_data_workspace = true`
// ============================================================================
#[tokio::test]
async fn per_data_workspace_quotas_and_require_data_workspace_enforcement() {
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let mut quotas = BTreeMap::new();
    quotas.insert(
        ws_b,
        DataWorkspaceQuotaV1 {
            max_active_missions: Some(1),
            max_persistent_workspaces: Some(1),
        },
    );
    let h = M54Harness::start(Some(DataWorkspacePolicyConfigV1 {
        require_data_workspace: true,
        max_active_missions_per_data_workspace: Some(2),
        max_persistent_workspaces_per_data_workspace: Some(2),
        data_workspace_quotas: quotas,
    }))
    .await;

    // Unscoped requests MUST be rejected (400) when `require_data_workspace = true`
    let (st_unscoped_run, _) = h
        .submit_mission(Uuid::new_v4(), Uuid::new_v4(), None, None)
        .await;
    assert_eq!(st_unscoped_run, StatusCode::BAD_REQUEST);
    let (st_unscoped_pw, _) = h.create_pw("user-w@tenant-a", "Unscoped", None, None).await;
    assert_eq!(st_unscoped_pw, StatusCode::BAD_REQUEST);

    // Workspace B quota is 1 mission + 1 persistent workspace
    let (st_b1, _) = h
        .submit_mission(Uuid::new_v4(), Uuid::new_v4(), Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_b1, StatusCode::ACCEPTED);
    let (st_b2, _) = h
        .submit_mission(Uuid::new_v4(), Uuid::new_v4(), Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_b2, StatusCode::TOO_MANY_REQUESTS);

    // Workspace D is unaffected by B's per-workspace cap!
    let (st_d1, _) = h
        .submit_mission(Uuid::new_v4(), Uuid::new_v4(), Some(ws_d), Some("ws-d"))
        .await;
    assert_eq!(st_d1, StatusCode::ACCEPTED);

    let (st_pw_b1, _) = h
        .create_pw("user-w@tenant-a", "PW B1", Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_pw_b1, StatusCode::CREATED);
    let (st_pw_b2, _) = h
        .create_pw("user-w@tenant-a", "PW B2", Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_pw_b2, StatusCode::TOO_MANY_REQUESTS);

    let (st_pw_d1, _) = h
        .create_pw("user-w@tenant-a", "PW D1", Some(ws_d), Some("ws-d"))
        .await;
    assert_eq!(st_pw_d1, StatusCode::CREATED);
}

// ============================================================================
// Proof 5: OIDC Enterprise resolver `workspace_claim_paths = ["groups", "affectation"]`
//          works when `groups` is ABSENT and only `affectation` is present!
// ============================================================================
#[test]
fn oidc_enterprise_workspace_claim_paths_resolves_affectation_when_groups_absent() {
    let ws_b = Uuid::new_v4();
    let ws_d = Uuid::new_v4();
    let mut bindings = BTreeMap::new();
    bindings.insert("direction-juridique".into(), ws_b);
    bindings.insert("rh-sirh".into(), ws_d);

    let mapping = OidcClaimsMappingV1 {
        revision: "m54-enterprise-1".into(),
        default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
        rules: vec![],
        workspace_claim_paths: Some(vec!["groups".into(), "affectation".into()]),
        workspace_value_delimiter: Some(";".into()),
        workspace_prefix_filter: None,
        workspace_deny_patterns: vec!["*-admin".into(), "vpn-*".into()],
        workspace_bindings: bindings,
        workspace_include_public: Some(true),
    };
    mapping.validate_workspace_config().unwrap();

    // Case 1: `groups` is completely ABSENT; only `affectation` is present (delimited string + :role)
    let claims_affectation_only = json!({
        "sub": "user-w",
        "affectation": "direction-juridique:editor; vpn-internal; super-admin"
    });
    let resolved = mapping
        .resolve_authorized_data_workspaces(&claims_affectation_only)
        .unwrap()
        .expect("enterprise scoping active");
    assert_eq!(resolved.matched_claim_paths, vec!["affectation"]);
    assert!(resolved.allowed_slugs.contains("direction-juridique"));
    assert!(resolved.allowed_slugs.contains("public"));
    assert!(!resolved.allowed_slugs.contains("vpn-internal"));
    assert!(!resolved.allowed_slugs.contains("super-admin"));
    assert!(resolved.allows(Some(ws_b), Some("direction-juridique")));
    assert!(!resolved.allows(Some(ws_d), Some("rh-sirh")));

    // Case 2: `affectation` as JSON array when `groups` is absent
    let claims_array = json!({
        "sub": "user-w",
        "affectation": ["rh-sirh:viewer"]
    });
    let resolved_arr = mapping
        .resolve_authorized_data_workspaces(&claims_array)
        .unwrap()
        .unwrap();
    assert!(resolved_arr.allows(Some(ws_d), Some("rh-sirh")));
    assert!(!resolved_arr.allows(Some(ws_b), Some("direction-juridique")));

    // Case 3: Local / unconfigured OIDC mapping stays None (zero overhead in local open-source mode)
    let local_mapping = OidcClaimsMappingV1 {
        revision: "local-1".into(),
        default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
        rules: vec![],
        ..Default::default()
    };
    assert!(
        local_mapping
            .resolve_authorized_data_workspaces(&claims_affectation_only)
            .unwrap()
            .is_none()
    );
}

// ============================================================================
// Proof 6 (CLD-008 / CLD-019): Human dashboard pause/kill of persistent
// workspaces (incl. remove_volume=true) and emergency kill of ephemeral
// sandboxes MUST enforce authorized OIDC data_workspace scoping BEFORE any
// pause, kill-switch activation, pod deletion, or volume removal.
// ============================================================================
#[tokio::test]
async fn human_dashboard_kill_pause_refuse_unauthorized_data_workspace() {
    let h = M54Harness::start(None).await;
    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let owner_b = "user-b@tenant-a.example";

    // 1. Provision & start a persistent workspace bound to data_workspace B.
    let (st_pw, pw_b) = h
        .create_pw(owner_b, "Atelier B", Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_pw, StatusCode::CREATED, "pw_b={pw_b}");
    let pw_b_id = Uuid::parse_str(pw_b["workspace_id"].as_str().unwrap()).unwrap();
    let st_start = h
        .client
        .post(format!(
            "{}/api/v1/installations/{}/persistent-workspaces/{pw_b_id}/start",
            h.base_url, h.installation_id
        ))
        .bearer_auth(AIFM_OP_TOKEN)
        .json(&json!({ "data_workspace_id": ws_b }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_start.as_u16(), 200);
    assert!(h.pw_backend.is_running(pw_b_id));

    // 2. Launch an ephemeral mission sandbox bound to data_workspace B.
    let op_b = Uuid::new_v4();
    let mission_b = Uuid::new_v4();
    let (st_m, m_body) = h
        .submit_mission(op_b, mission_b, Some(ws_b), Some("ws-b"))
        .await;
    assert_eq!(st_m, StatusCode::ACCEPTED, "mission_b={m_body}");
    assert_eq!(h.mission_backend.live_jobs().len(), 1);

    let ks = KillSwitchCoordinator::new();
    let mut ks_rx = ks.subscribe();
    let only_ws_a = |id: Option<Uuid>, _slug: Option<&str>| id == Some(ws_a);
    let only_ws_b = |id: Option<Uuid>, _slug: Option<&str>| id == Some(ws_b);

    // 3. Admin scoped to {ws_a} MUST get 403 on kill (remove_volume=true) of ws_b workspace,
    //    and workspace + volume + kill-switch MUST remain completely untouched.
    let err_kill = h
        .aifm
        .kill_persistent_workspace_for_human(
            h.tenant_id,
            pw_b_id,
            "admin-ws-a",
            None,
            "unauthorized_kill",
            true,
            &ks,
            &only_ws_a,
        )
        .expect_err("admin scoped to ws_a must not kill ws_b workspace");
    assert_eq!(err_kill.status_code(), StatusCode::FORBIDDEN);
    assert!(h.pw_backend.is_running(pw_b_id));
    assert!(!h.pw_backend.volume_was_removed(pw_b_id));
    assert!(
        ks_rx.try_recv().is_err(),
        "unauthorized kill must not fire any kill-switch event"
    );

    // 4. Admin scoped to {ws_a} MUST get 403 on pause of ws_b workspace; server stays running.
    let err_pause = h
        .aifm
        .pause_persistent_workspace_for_human(
            h.tenant_id,
            pw_b_id,
            "admin-ws-a",
            None,
            "unauthorized_pause",
            &only_ws_a,
        )
        .expect_err("admin scoped to ws_a must not pause ws_b workspace");
    assert_eq!(err_pause.status_code(), StatusCode::FORBIDDEN);
    assert!(h.pw_backend.is_running(pw_b_id));

    // Even the nominal owner loses control if their OIDC data_workspace scope no longer includes ws_b.
    let err_owner_pause = h
        .aifm
        .pause_persistent_workspace_for_human(
            h.tenant_id,
            pw_b_id,
            owner_b,
            Some(owner_b),
            "revoked_owner_pause",
            &only_ws_a,
        )
        .expect_err("owner revoked from ws_b must not pause ws_b workspace");
    assert_eq!(err_owner_pause.status_code(), StatusCode::FORBIDDEN);
    assert!(h.pw_backend.is_running(pw_b_id));

    // 5. Admin scoped to {ws_a} MUST get 403 on kill_ephemeral_sandbox_for_human of ws_b mission,
    //    with ZERO Mission kill-switch activation and ZERO Job deletion.
    let err_eph = h
        .aifm
        .kill_ephemeral_sandbox_for_human(
            h.tenant_id,
            op_b,
            "admin-ws-a",
            "unauthorized_eph_kill",
            &ks,
            &only_ws_a,
        )
        .await
        .expect_err("admin scoped to ws_a must not kill ws_b ephemeral sandbox");
    assert_eq!(err_eph.status_code(), StatusCode::FORBIDDEN);
    assert!(
        ks_rx.try_recv().is_err(),
        "unauthorized ephemeral kill must not activate Mission kill-switch"
    );
    assert!(h.mission_backend.deleted.lock().unwrap().is_empty());
    assert_eq!(h.mission_backend.live_jobs().len(), 1);

    // Confirm persistent workspace record is still RUNNING in durable storage.
    let listed = h
        .aifm
        .list_persistent_workspaces_for_human_scoped(h.tenant_id, None, Some(ws_b))
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(format!("{:?}", listed.items[0].state), "Running");

    // 6. Positive control: an admin authorized for ws_b CAN pause, kill (remove_volume=true),
    //    and emergency-kill the ws_b ephemeral sandbox.
    let paused = h
        .aifm
        .pause_persistent_workspace_for_human(
            h.tenant_id,
            pw_b_id,
            "admin-ws-b",
            None,
            "authorized_pause",
            &only_ws_b,
        )
        .expect("admin authorized for ws_b can pause ws_b workspace");
    assert_eq!(format!("{:?}", paused.state), "Paused");
    assert!(!h.pw_backend.is_running(pw_b_id));

    let killed = h
        .aifm
        .kill_persistent_workspace_for_human(
            h.tenant_id,
            pw_b_id,
            "admin-ws-b",
            None,
            "authorized_kill",
            true,
            &ks,
            &only_ws_b,
        )
        .expect("admin authorized for ws_b can kill ws_b workspace");
    assert!(killed.volume_removed);
    assert!(h.pw_backend.volume_was_removed(pw_b_id));

    let eph_killed = h
        .aifm
        .kill_ephemeral_sandbox_for_human(
            h.tenant_id,
            op_b,
            "admin-ws-b",
            "authorized_eph_kill",
            &ks,
            &only_ws_b,
        )
        .await
        .expect("admin authorized for ws_b can kill ws_b ephemeral sandbox");
    assert!(eph_killed.terminal);
    assert!(h.mission_backend.live_jobs().is_empty());
}
