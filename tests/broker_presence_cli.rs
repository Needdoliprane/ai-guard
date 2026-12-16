//! Real foreground broker CLI presence publication on the native V1
//! `broker_supervision_owned_v2` profile against an owned-sources gateway.
//! No worker, engine, provider or model is started here.
//! By default, independent fixtures share two live broker slots. To run all
//! four gateway installations and their five brokers together, use
//! `AIGUARD_TEST_PRESENCE_LOAD=1 cargo test --locked --offline --test broker_presence_cli -- --test-threads=5`.
//! This changes only fixture scheduling. The proxy checks and timeouts are identical.
#![cfg(unix)]

mod support;

use agentsandbox::{
    broker::service::{
        BrokerClient,
        protocol::{BrokerCommandV1, BrokerErrorCodeV1, BrokerReplyV1},
    },
    broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2,
    policy::Policy,
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Method, Request, Response, StatusCode, header},
    routing::any,
    serve,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
    sync::Semaphore,
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

const TENANT: &str = "tenant-broker-presence-cli";
const ORG: &str = "org-broker-presence-cli";
const IPC_TOKEN: &str = "broker-presence-cli-ipc-token-0000000000000000";
const GUARD_ROLE: &str = "g";
const CLI_BIN: &str = env!("CARGO_BIN_EXE_agentsandbox");

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    io::Write::write_all(&mut file, bytes).unwrap();
    file.sync_all().unwrap();
}

async fn run_cli_json(args: &[String], phase: &str) -> Result<Value> {
    let mut cmd = Command::new(CLI_BIN);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(args);
    let out = match timeout(Duration::from_secs(45), cmd.output()).await {
        Err(_) => bail!(
            "presence_diag phase=setup_cli command={phase} outcome=timeout timeout_seconds=45"
        ),
        Ok(Err(_)) => bail!("presence_diag phase=setup_cli command={phase} outcome=spawn_error"),
        Ok(Ok(out)) => out,
    };
    if !out.status.success() {
        bail!(
            "presence_diag phase=setup_cli command={phase} outcome=exit_nonzero exit_code={} stdout_bytes={} stderr_bytes={}",
            out.status.code().unwrap_or(-1),
            out.stdout.len(),
            out.stderr.len()
        );
    }
    serde_json::from_slice(&out.stdout).map_err(|_| {
        anyhow::anyhow!("presence_diag phase=setup_cli command={phase} outcome=invalid_json stdout_bytes={} stderr_bytes={}", out.stdout.len(), out.stderr.len())
    })
}

struct EnrolledBroker {
    broker_id: String,
    authority_id: String,
    installation_id: String,
    control_namespace_uuid: String,
    enrollment_file: PathBuf,
    bearer_file: PathBuf,
    bearer_secret: String,
}

struct TemporaryHeartbeatRefusals {
    remaining: Mutex<usize>,
    injected_refusals: Mutex<usize>,
    observed: Semaphore,
    heartbeat_posts: Mutex<Vec<Vec<u8>>>,
    unexpected_upstream_503s: Mutex<usize>,
}

impl TemporaryHeartbeatRefusals {
    fn new(count: usize) -> Self {
        Self {
            remaining: Mutex::new(count),
            injected_refusals: Mutex::new(0),
            observed: Semaphore::new(0),
            heartbeat_posts: Mutex::new(Vec::new()),
            unexpected_upstream_503s: Mutex::new(0),
        }
    }

    fn diagnostic_fields(&self) -> String {
        format!(
            "unexpected_upstream_503s={} injected_refusals={}",
            *self.unexpected_upstream_503s.lock().unwrap(),
            *self.injected_refusals.lock().unwrap(),
        )
    }
}

fn transport_class(error: &reqwest::Error) -> &'static str {
    if let Some(status) = error.status() {
        return match status.as_u16() {
            502 => "http_502",
            503 => "http_503",
            _ => "http_status",
        };
    }
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else {
        "other"
    }
}

fn safe_transport_class(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<reqwest::Error>()
        .map(transport_class)
        .unwrap_or("other")
}

fn safe_wait_transport(error: &anyhow::Error) -> &'static str {
    let message = error.to_string();
    for class in ["timeout", "connect", "http_502", "http_503", "none"] {
        if message.contains(&format!("last_error={class}")) {
            return class;
        }
    }
    "other"
}

#[derive(Clone)]
struct ProxyState {
    upstream: String,
    http: reqwest::Client,
    faults: Arc<TemporaryHeartbeatRefusals>,
}

async fn proxy_handler(State(state): State<ProxyState>, request: Request<Body>) -> Response<Body> {
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".into());
    let method = request.method().clone();
    let headers = request.headers().clone();
    let body = match to_bytes(request.into_body(), 262_144).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Body::empty())
                .unwrap();
        }
    };

    if method == Method::POST
        && request_path(&path_and_query) == "/control/api/v1/owned/brokers/heartbeats"
    {
        state
            .faults
            .heartbeat_posts
            .lock()
            .unwrap()
            .push(body.to_vec());
        let refuse = {
            let mut rem = state.faults.remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                true
            } else {
                false
            }
        };
        if refuse {
            *state.faults.injected_refusals.lock().unwrap() += 1;
            state.faults.observed.add_permits(1);
            let code = OwnedSupervisionErrorCodeV2::SupervisionUnavailable;
            let body = Json(code.body());
            return axum::response::IntoResponse::into_response((
                StatusCode::from_u16(code.status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                body,
            ));
        }
    }

    let url = format!("{}{}", state.upstream, path_and_query);
    let mut outbound = state.http.request(method.clone(), url).body(body);
    for (name, value) in &headers {
        if matches!(
            *name,
            header::HOST | header::CONTENT_LENGTH | header::TRANSFER_ENCODING | header::CONNECTION
        ) {
            continue;
        }
        outbound = outbound.header(name, value);
    }
    let upstream_resp = match outbound.send().await {
        Ok(resp) => resp,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap();
        }
    };
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        *state.faults.unexpected_upstream_503s.lock().unwrap() += 1;
    }
    let resp_bytes = upstream_resp.bytes().await.unwrap_or_default();
    let mut builder = Response::builder().status(status);
    for (name, value) in &resp_headers {
        if matches!(
            *name,
            header::CONTENT_LENGTH | header::TRANSFER_ENCODING | header::CONNECTION
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder.body(Body::from(resp_bytes)).unwrap()
}

fn request_path(path_and_query: &str) -> &str {
    path_and_query.split('?').next().unwrap_or(path_and_query)
}

// Limit the number of real broker and guardian pairs that unrelated test
// installations launch on the same host. The federation test takes both
// slots, then runs its two brokers concurrently against one gateway.
const LIVE_BROKER_SLOTS: u32 = 2;
static LIVE_BROKERS: Semaphore = Semaphore::const_new(LIVE_BROKER_SLOTS as usize);

struct OwnedControlHarness {
    _root: TempDir,
    root_path: PathBuf,
    operator_bearer: String,
    admin_context: String,
    proxy_origin: String,
    gateway_child: Child,
    proxy_task: JoinHandle<io::Result<()>>,
    stop_proxy: Option<tokio::sync::oneshot::Sender<()>>,
    faults: Arc<TemporaryHeartbeatRefusals>,
    brokers: Vec<EnrolledBroker>,
    http: reqwest::Client,
    _live_brokers: Option<tokio::sync::SemaphorePermit<'static>>,
}

impl OwnedControlHarness {
    async fn start(broker_count: usize, temporary_refusals: usize) -> Result<Self> {
        let slots = u32::try_from(broker_count)?;
        ensure!((1..=LIVE_BROKER_SLOTS).contains(&slots));
        let live_brokers = match std::env::var_os("AIGUARD_TEST_PRESENCE_LOAD") {
            None => Some(LIVE_BROKERS.acquire_many(slots).await?),
            Some(value) if value == "1" => None,
            Some(_) => bail!("AIGUARD_TEST_PRESENCE_LOAD must be unset or 1"),
        };
        let root = support::private_tempdir();
        let root_path = root.path().canonicalize()?;
        let install_dir = root_path.join("installation");

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_origin = format!("http://{}", proxy_listener.local_addr()?);

        let init = run_cli_json(
            &[
                "human-sources".into(),
                "initialize-native".into(),
                "--output-dir".into(),
                install_dir.display().to_string(),
                "--tenant-id".into(),
                TENANT.into(),
                "--initial-operator-name".into(),
                "Presence Operator".into(),
                "--initial-operator-organization".into(),
                ORG.into(),
            ],
            "initialize-native",
        )
        .await?;
        let tenants_file = PathBuf::from(
            init["tenants_file"]
                .as_str()
                .context("tenants_file missing")?,
        );
        let manifest_file = PathBuf::from(
            init["human_sources_manifest"]
                .as_str()
                .context("manifest missing")?,
        );
        let control_revision = init["human_control_config_revision"]
            .as_u64()
            .context("control_revision missing")?;
        let op_cred = PathBuf::from(
            init["initial_operator"]["credential_file"]
                .as_str()
                .context("operator credential_file missing")?,
        );
        let operator_bearer = fs::read_to_string(&op_cred)?.trim().to_owned();

        let not_after = (chrono::Utc::now() + chrono::Duration::days(30))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut brokers = Vec::with_capacity(broker_count);
        for index in 0..broker_count {
            let backup_dir = root_path.join(format!("backup-init-{index}"));
            let backup = run_cli_json(
                &[
                    "audit-backup".into(),
                    "create".into(),
                    "--tenant-id".into(),
                    TENANT.into(),
                    "--tenants-file".into(),
                    tenants_file.display().to_string(),
                    "--human-sources-manifest".into(),
                    manifest_file.display().to_string(),
                    "--human-control-config-revision".into(),
                    control_revision.to_string(),
                    "--backup-dir".into(),
                    backup_dir.display().to_string(),
                    "--confirm-control-stopped".into(),
                ],
                "audit-backup create",
            )
            .await?;
            let backup_sha = backup["manifest"]["database_sha256"]
                .as_str()
                .context("backup database_sha256 missing")?
                .to_owned();
            let backup_file = backup_dir.join("tenant.sqlite");

            let plan_dir = root_path.join(format!("broker-plan-{index}"));
            let authority_id = Uuid::new_v4().to_string();
            let enrolled = run_cli_json(
                &[
                    "human-sources".into(),
                    "broker-identity".into(),
                    "enroll".into(),
                    "--confirm-control-stopped".into(),
                    "--tenants-file".into(),
                    tenants_file.display().to_string(),
                    "--human-sources-manifest".into(),
                    manifest_file.display().to_string(),
                    "--human-control-config-revision".into(),
                    control_revision.to_string(),
                    "--backup-file".into(),
                    backup_file.display().to_string(),
                    "--backup-sha256".into(),
                    backup_sha,
                    "--tenant-id".into(),
                    TENANT.into(),
                    "--new-broker".into(),
                    "--authority-id".into(),
                    authority_id.clone(),
                    "--runtime-kind".into(),
                    "docker".into(),
                    "--lease-seconds".into(),
                    "60".into(),
                    "--grant-not-after".into(),
                    not_after.clone(),
                    "--gateway-origin".into(),
                    proxy_origin.clone(),
                    "--plan-dir".into(),
                    plan_dir.display().to_string(),
                ],
                "broker-identity enroll",
            )
            .await?;
            let enrollment_file = plan_dir.join("enrollment.json");
            let bearer_file = plan_dir.join("bearer");
            let enrollment_json: Value = serde_json::from_slice(&fs::read(&enrollment_file)?)?;
            let bearer_secret = fs::read_to_string(&bearer_file)?.trim().to_owned();
            brokers.push(EnrolledBroker {
                broker_id: enrolled["broker_id"]
                    .as_str()
                    .context("broker_id missing")?
                    .to_owned(),
                authority_id,
                installation_id: enrollment_json["subject"]["installation_id"]
                    .as_str()
                    .context("installation_id missing")?
                    .to_owned(),
                control_namespace_uuid: enrollment_json["subject"]["control_namespace_uuid"]
                    .as_str()
                    .context("control_namespace_uuid missing")?
                    .to_owned(),
                enrollment_file,
                bearer_file,
                bearer_secret,
            });
        }

        let policy_file = root_path.join("policy.json");
        private_write(&policy_file, &serde_json::to_vec(&Policy::default())?);

        let mut gw_cmd = Command::new(CLI_BIN);
        gw_cmd
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &root_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .args([
                "gateway",
                "--listen",
                "127.0.0.1:0",
                "--human-source-mode",
                "owned_sources",
                "--tenants-file",
            ])
            .arg(&tenants_file)
            .arg("--human-sources-manifest")
            .arg(&manifest_file)
            .args([
                "--human-control-config-revision",
                &control_revision.to_string(),
                "--policy",
            ])
            .arg(&policy_file);
        let mut gateway_child = gw_cmd.spawn().context("spawn owned gateway")?;
        let mut stdout = BufReader::new(
            gateway_child
                .stdout
                .take()
                .context("gateway stdout missing")?,
        );
        let gateway_addr: std::net::SocketAddr = timeout(Duration::from_secs(20), async {
            let mut stdout_bytes = 0usize;
            loop {
                let mut line = String::new();
                let n = stdout.read_line(&mut line).await?;
                stdout_bytes = stdout_bytes.saturating_add(n);
                ensure!(n > 0, "presence_diag phase=gateway_start outcome=early_exit stdout_bytes={stdout_bytes}");
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
                    && v.get("message").and_then(|m| m.as_str()) == Some("service.started")
                    && let Some(addr_str) = v.get("listen").and_then(|l| l.as_str())
                {
                    let addr: std::net::SocketAddr = addr_str.parse().map_err(|_| {
                        anyhow::anyhow!("presence_diag phase=gateway_start outcome=invalid_address stdout_bytes={stdout_bytes}")
                    })?;
                    return Ok::<_, anyhow::Error>(addr);
                }
                if let Some(rest) = line.strip_prefix("Gateway ") {
                    let addr: std::net::SocketAddr = rest
                        .split_whitespace()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("presence_diag phase=gateway_start outcome=missing_address stdout_bytes={stdout_bytes}"))?
                        .parse()
                        .map_err(|_| anyhow::anyhow!("presence_diag phase=gateway_start outcome=invalid_address stdout_bytes={stdout_bytes}"))?;
                    return Ok::<_, anyhow::Error>(addr);
                }
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("presence_diag phase=gateway_start outcome=timeout timeout_seconds=20 stdout_bytes=unknown"))??;
        // Drain stdout in background so gateway never blocks on pipe writes.
        tokio::spawn(async move {
            let mut sink = String::new();
            while stdout.read_line(&mut sink).await.unwrap_or(0) > 0 {
                sink.clear();
            }
        });

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?;
        let faults = Arc::new(TemporaryHeartbeatRefusals::new(temporary_refusals));
        let proxy_state = ProxyState {
            upstream: format!("http://{gateway_addr}"),
            http: http.clone(),
            faults: Arc::clone(&faults),
        };
        let app = Router::new()
            .fallback(any(proxy_handler))
            .with_state(proxy_state);
        let (stop_proxy, stopped) = tokio::sync::oneshot::channel();
        let proxy_task = tokio::spawn(async move {
            serve(proxy_listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });

        let identity: Value = http
            .get(format!("{proxy_origin}/api/v1/human/identity"))
            .bearer_auth(&operator_bearer)
            .send()
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "presence_diag phase=setup_identity transport={}",
                    transport_class(&error)
                )
            })?
            .error_for_status()
            .map_err(|error| {
                anyhow::anyhow!(
                    "presence_diag phase=setup_identity transport={}",
                    transport_class(&error)
                )
            })?
            .json()
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "presence_diag phase=setup_identity transport={}",
                    transport_class(&error)
                )
            })?;
        let admin_context = identity["contexts"]
            .as_array()
            .and_then(|ctxs| {
                ctxs.iter()
                    .find(|c| c["mode"] == "administration")
                    .and_then(|c| c["id"].as_str())
            })
            .context("administration context missing")?
            .to_owned();

        Ok(Self {
            _live_brokers: live_brokers,
            _root: root,
            root_path,
            operator_bearer,
            admin_context,
            proxy_origin,
            gateway_child,
            proxy_task,
            stop_proxy: Some(stop_proxy),
            faults,
            brokers,
            http,
        })
    }

    fn create_owned_broker_registry(&self, index: usize) -> (PathBuf, PathBuf, PathBuf) {
        let broker = &self.brokers[index];
        // Keep the full guardian socket path within Darwin & Linux RUNNER_TEMP sockaddr_un limits.
        let zone = self.root_path.join(format!("b{index}"));
        let broker_root = self.root_path.join(format!("r{index}"));
        let config_dir = zone.join("config");
        let source = zone.join("source");
        let export = zone.join("exports");
        let presence_state = self.root_path.join(format!("presence-state-{index}"));
        for path in [
            &zone,
            &broker_root,
            &config_dir,
            &source,
            &export,
            &presence_state,
        ] {
            private_dir(path);
        }

        let presence_file = config_dir.join("presence.json");
        private_write(
            &presence_file,
            &serde_json::to_vec(&json!({
                "profile": "broker_supervision_owned_v2",
                "version": 2,
                "enrollment_file": broker.enrollment_file,
                "bearer_file": broker.bearer_file,
                "interval_seconds": 5,
                "heartbeat_journal": {
                    "state_dir": presence_state,
                    "max_operations": 64,
                    "max_state_bytes": 1_048_576
                }
            }))
            .unwrap(),
        );

        let registry = config_dir.join("registry.json");
        private_write(
            &registry,
            &serde_json::to_vec(&json!({
                "version": 2,
                "installation_id": broker.installation_id,
                "root": broker_root,
                "max_enforcer_slots": 8,
                "profiles": [{
                    "id": "presence-cli",
                    "gateway": self.proxy_origin,
                    "tenant_id": TENANT,
                    "control_namespace_uuid": broker.control_namespace_uuid,
                    "config_dir": config_dir,
                    "owned_execution": true,
                    "runner_token_file": null,
                    "runtime": "docker",
                    "runtime_program": "/usr/bin/false",
                    "runtime_endpoint": "unix:///run/docker.sock",
                    "image": "worker:presence-fixture",
                    "policy_profile": "strict",
                    "network": "none",
                    "allow_rootful_runtime": false,
                    "max_timeout_seconds": 30,
                    "allow_capture_output": false,
                    "managed_clients": false,
                    "providers_file": null,
                    "manual_credential_file": null,
                    "source_roots": [source],
                    "export_roots": [export],
                    "prearmed_start_profile": {"version": 1, "mode": "docker_minimal"},
                    "presence_file": presence_file
                }],
                "additional_control_secret_files": []
            }))
            .unwrap(),
        );
        (registry, broker_root, presence_file)
    }

    async fn get_human_json_retrying(&self, path: &str) -> Result<Value> {
        let url = format!("{}{path}", self.proxy_origin);
        for attempt in 0..20 {
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&self.operator_bearer)
                .header("x-aiguard-context", &self.admin_context)
                .send()
                .await?;
            if resp.status() == StatusCode::SERVICE_UNAVAILABLE && attempt < 19 {
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            return Ok(resp.error_for_status()?.json().await?);
        }
        bail!("exhausted 503 retries for {path}")
    }

    async fn owned_brokers_items(&self) -> Result<Vec<Value>> {
        let page = self
            .get_human_json_retrying("/api/v1/human/owned/brokers")
            .await?;
        Ok(page["items"].as_array().cloned().unwrap_or_default())
    }

    async fn human_workers_items(&self) -> Result<Vec<Value>> {
        let page = self
            .get_human_json_retrying("/api/v1/human/workers")
            .await?;
        Ok(page["items"].as_array().cloned().unwrap_or_default())
    }

    async fn broker_heartbeat_revisions(&self) -> Result<std::collections::BTreeMap<String, u64>> {
        let items = self.owned_brokers_items().await?;
        let mut revisions = std::collections::BTreeMap::new();
        for item in items {
            if let (Some(id), Some(rev)) = (
                item["broker_id"].as_str(),
                item["heartbeat"]["revision"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok()),
            ) {
                revisions.insert(id.to_owned(), rev);
            }
        }
        Ok(revisions)
    }

    async fn broker_heartbeat_revision(&self, broker_id: &str) -> Result<Option<u64>> {
        Ok(self.broker_heartbeat_revisions().await?.remove(broker_id))
    }

    async fn wait_for_heartbeat(
        &self,
        broker_id: &str,
        child: &mut Child,
        limit: Duration,
    ) -> Result<u64> {
        let deadline = Instant::now() + limit;
        let mut last_error: Option<&'static str> = None;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "presence_diag phase=heartbeat_wait outcome=timeout last_error={}",
                    last_error.unwrap_or("none")
                );
            }
            match timeout(remaining, self.broker_heartbeat_revision(broker_id)).await {
                Ok(Ok(Some(rev))) if rev >= 1 => return Ok(rev),
                Ok(Ok(_)) => last_error = None,
                Ok(Err(err)) => last_error = Some(safe_transport_class(&err)),
                Err(_) => {
                    bail!(
                        "presence_diag phase=heartbeat_wait outcome=timeout last_error={}",
                        last_error.unwrap_or("none")
                    );
                }
            }
            if let Some(status) = child.try_wait()? {
                bail!("broker serve exited early before heartbeat: {status}");
            }
            let sleep_for =
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now()));
            if sleep_for.is_zero() {
                bail!(
                    "presence_diag phase=heartbeat_wait outcome=timeout last_error={}",
                    last_error.unwrap_or("none")
                );
            }
            tokio::time::sleep(sleep_for).await;
        }
    }

    async fn wait_for_two_heartbeats(
        &self,
        id_a: &str,
        child_a: &mut Child,
        id_b: &str,
        child_b: &mut Child,
        limit: Duration,
    ) -> Result<(u64, u64)> {
        let deadline = Instant::now() + limit;
        let mut last_error: Option<&'static str> = None;
        let mut last_revs = (0u64, 0u64);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "presence_diag phase=federation_heartbeat_wait outcome=timeout last_error={} broker_a_revision={} broker_b_revision={}",
                    last_error.unwrap_or("none"),
                    last_revs.0,
                    last_revs.1
                );
            }
            match timeout(remaining, self.broker_heartbeat_revisions()).await {
                Ok(Ok(revs)) => {
                    let rev_a = revs.get(id_a).copied().unwrap_or(0);
                    let rev_b = revs.get(id_b).copied().unwrap_or(0);
                    last_revs = (rev_a, rev_b);
                    last_error = None;
                    if rev_a >= 1 && rev_b >= 1 {
                        return Ok((rev_a, rev_b));
                    }
                }
                Ok(Err(err)) => last_error = Some(safe_transport_class(&err)),
                Err(_) => {
                    bail!(
                        "presence_diag phase=federation_heartbeat_wait outcome=timeout last_error={} broker_a_revision={} broker_b_revision={}",
                        last_error.unwrap_or("none"),
                        last_revs.0,
                        last_revs.1
                    );
                }
            }
            if let Some(status) = child_a.try_wait()? {
                bail!("broker A serve exited early before heartbeat: {status}");
            }
            if let Some(status) = child_b.try_wait()? {
                bail!("broker B serve exited early before heartbeat: {status}");
            }
            let sleep_for =
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now()));
            if sleep_for.is_zero() {
                bail!(
                    "presence_diag phase=federation_heartbeat_wait outcome=timeout last_error={} broker_a_revision={} broker_b_revision={}",
                    last_error.unwrap_or("none"),
                    last_revs.0,
                    last_revs.1
                );
            }
            tokio::time::sleep(sleep_for).await;
        }
    }

    /// Brokers are already stopped. Drain admitted HTTP calls while the gateway
    /// is still live, then evaluate every actual upstream response status.
    async fn finish(mut self) -> Result<()> {
        let faults = Arc::clone(&self.faults);
        if let Some(stop) = self.stop_proxy.take() {
            let _ = stop.send(());
        }
        let drained = timeout(Duration::from_secs(25), &mut self.proxy_task).await;
        self.stop().await;
        drained
            .context("presence proxy did not drain before shutdown")?
            .context("presence proxy task failed")?
            .context("presence proxy exited with an I/O error")?;
        let unexpected = *faults.unexpected_upstream_503s.lock().unwrap();
        eprintln!(
            "presence_diag phase=presence_finish unexpected_upstream_503s={} {}",
            unexpected,
            faults.diagnostic_fields()
        );
        ensure!(
            unexpected == 0,
            "presence_diag phase=presence_finish outcome=unexpected_upstream_503 {}",
            faults.diagnostic_fields()
        );
        Ok(())
    }

    async fn stop(mut self) {
        self.proxy_task.abort();
        if let Some(pid) = self.gateway_child.id() {
            // SAFETY: pid belongs to our direct child process.
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
        let _ = timeout(Duration::from_secs(10), self.gateway_child.wait()).await;
    }
}

fn serve_command(root: &Path, registry: &Path) -> Command {
    let mut command = Command::new(CLI_BIN);
    command
        .args(["broker", "serve", "--config"])
        .arg(registry)
        .args(["--enforcer-full3-new", GUARD_ROLE])
        .env_clear()
        .env("TMPDIR", root)
        .env("HOME", root)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn recovery_command(root: &Path, registry: &Path) -> Command {
    let mut command = Command::new(CLI_BIN);
    command
        .args(["broker", "serve", "--config"])
        .arg(registry)
        .args(["--recovery-only", "--enforcer-role", GUARD_ROLE])
        .env_clear()
        .env("TMPDIR", root)
        .env("HOME", root)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn recovery_helper_command(helper_root: &Path) -> Command {
    let mut command = Command::new(CLI_BIN);
    command
        .args(["__broker-enforcer", "--root"])
        .arg(helper_root)
        .args([
            "--max-slots",
            "8",
            "--max-recovery-stop-owners",
            "4",
            "--recovery-only",
        ])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}

struct DrainedOutput {
    retained: Vec<u8>,
    total_bytes: usize,
}

async fn drain_bounded<R: tokio::io::AsyncRead + Unpin>(mut stream: R) -> DrainedOutput {
    let mut retained = Vec::new();
    let mut total_bytes = 0usize;
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(n);
                let remaining = 32_768usize.saturating_sub(retained.len());
                if remaining > 0 {
                    retained.extend_from_slice(&buf[..n.min(remaining)]);
                }
            }
        }
    }
    DrainedOutput {
        retained,
        total_bytes,
    }
}

fn effective_uid() -> u32 {
    // SAFETY: read-only query of the test process credentials.
    unsafe { libc::geteuid() }
}

fn role_lease_available(root: &Path) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let path = root.join(".owner.lock");
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > 8192
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private helper lease has unexpected metadata",
        ));
    }
    // SAFETY: shared nonblocking flock observes the lease; released immediately below.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
    if result == 0 {
        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

async fn wait_for_role_lease_release(root: &Path, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if role_lease_available(root).unwrap_or(false) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn announcement_names(root: &Path) -> io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(root.join("announcements"))? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with("e-")
            && name.ends_with(".json")
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

async fn wait_for_recovery_helper(
    helper_root: &Path,
    previous: &BTreeSet<String>,
    child: &mut Child,
    limit: Duration,
) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(now) = announcement_names(helper_root)
            && now.difference(previous).next().is_some()
        {
            return true;
        }
        if child.try_wait().ok().flatten().is_some() || Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn shutdown_child(child: &mut Child, broker_root: &Path) -> Result<()> {
    if let Some(pid) = child.id() {
        // SAFETY: pid belongs to our direct child process.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
        ensure!(rc == 0, "failed to send SIGINT to broker serve");
    }
    let status = timeout(Duration::from_secs(60), child.wait())
        .await
        .context("broker serve shutdown exceeded 60s")??;
    ensure!(
        status.success(),
        "broker serve did not exit cleanly on SIGINT: {status}"
    );
    let guard_root = broker_root.join(GUARD_ROLE);
    ensure!(
        wait_for_role_lease_release(&guard_root, Duration::from_secs(10)).await,
        "enforcer helper lease was not released after shutdown"
    );
    Ok(())
}

async fn wait_for_ipc_list(registry: &Path, limit: Duration) -> Result<()> {
    let client = BrokerClient::open_from_config(registry, "presence-cli".into())?;
    let deadline = Instant::now() + limit;
    loop {
        let last_err = match timeout(
            Duration::from_secs(2),
            client.request(BrokerCommandV1::List {
                after: None,
                limit: 1,
            }),
        )
        .await
        {
            Ok(Ok(BrokerReplyV1::Page {
                entries,
                next_after: None,
            })) if entries.is_empty() => return Ok(()),
            Ok(Ok(BrokerReplyV1::Error { code, .. })) => format!("BrokerReplyV1::Error({code:?})"),
            Ok(Ok(_)) => "unexpected BrokerReplyV1 variant".into(),
            Ok(Err(e)) => format!("{e:#}"),
            Err(_) => "request timed out".into(),
        };
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for broker IPC readiness: last_err={last_err}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_recovery_reply(
    registry: &Path,
    child: &mut Child,
    limit: Duration,
) -> Option<BrokerReplyV1> {
    let client = BrokerClient::open_from_config(registry, "presence-cli".into()).ok()?;
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(Ok(reply)) = timeout(
            Duration::from_secs(2),
            client.request(BrokerCommandV1::List {
                after: None,
                limit: 1,
            }),
        )
        .await
        {
            return Some(reply);
        }
        if child.try_wait().ok().flatten().is_some() || Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn legacy_presence_v1_config_is_refused_by_broker_serve() -> Result<()> {
    let root = support::private_tempdir();
    let root_path = root.path().canonicalize()?;
    let broker_root = root_path.join("broker-state");
    let config_dir = root_path.join("config");
    let source = root_path.join("source");
    let export = root_path.join("exports");
    let state_dir = root_path.join("presence-state");
    let creds = root_path.join("creds");
    for path in [
        &broker_root,
        &config_dir,
        &source,
        &export,
        &state_dir,
        &creds,
    ] {
        private_dir(path);
    }
    let broker_token = creds.join("broker-token");
    let ipc_token = creds.join("ipc-token");
    private_write(
        &broker_token,
        b"legacy-broker-token-refused-000000000000000000",
    );
    private_write(&ipc_token, IPC_TOKEN.as_bytes());
    let presence = config_dir.join("presence.json");
    private_write(
        &presence,
        &serde_json::to_vec(&json!({
            "version": 1,
            "broker_id": "22222222-2222-4222-8222-222222222222",
            "credential_id": "44444444-4444-4444-8444-444444444444",
            "incarnation_id": "33333333-3333-4333-8333-333333333333",
            "authority_id": "legacy-authority",
            "broker_token_file": broker_token,
            "ca_bundle_file": null,
            "state_dir": state_dir,
            "interval_seconds": 5,
            "max_operations": 16,
            "max_state_bytes": 1_048_576
        }))?,
    );
    let registry = config_dir.join("registry.json");
    private_write(
        &registry,
        &serde_json::to_vec(&json!({
            "version": 2,
            "installation_id": "11111111-1111-4111-8111-111111111111",
            "root": broker_root,
            "max_enforcer_slots": 8,
            "profiles": [{
                "id": "presence-cli",
                "gateway": "http://127.0.0.1:9",
                "tenant_id": TENANT,
                "control_namespace_uuid": "55555555-5555-4555-8555-555555555555",
                "config_dir": config_dir,
                "runner_token_file": ipc_token,
                "runtime": "docker",
                "runtime_program": "/usr/bin/false",
                "runtime_endpoint": "unix:///run/docker.sock",
                "image": "worker:presence-fixture",
                "policy_profile": "strict",
                "network": "none",
                "allow_rootful_runtime": false,
                "max_timeout_seconds": 30,
                "allow_capture_output": false,
                "managed_clients": false,
                "providers_file": null,
                "manual_credential_file": null,
                "source_roots": [source],
                "export_roots": [export],
                "prearmed_start_profile": {"version": 1, "mode": "legacy"},
                "presence_file": presence
            }],
            "additional_control_secret_files": []
        }))?,
    );

    let out = timeout(
        Duration::from_secs(15),
        serve_command(&root_path, &registry).output(),
    )
    .await
    .context("legacy broker serve refusal timed out")??;
    ensure!(
        !out.status.success(),
        "legacy v1 presence config must be refused by shipped broker serve"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(
        !combined.contains("legacy-broker-token-refused"),
        "broker secret leaked in refusal output"
    );
    Ok(())
}

#[tokio::test]
async fn real_broker_serve_publishes_durable_presence_and_stops_after_shutdown() -> Result<()> {
    exercise_real_owned_broker_presence(0).await
}

#[tokio::test]
async fn real_broker_serve_recovers_presence_after_temporary_gateway_refusals() -> Result<()> {
    exercise_real_owned_broker_presence(2).await
}

async fn exercise_real_owned_broker_presence(temporary_refusals: usize) -> Result<()> {
    let harness = OwnedControlHarness::start(1, temporary_refusals).await?;
    let (registry, broker_root, _presence) = harness.create_owned_broker_registry(0);
    let broker_id = harness.brokers[0].broker_id.clone();
    let bearer_secret = harness.brokers[0].bearer_secret.clone();

    let mut child = serve_command(&harness.root_path, &registry)
        .spawn()
        .context("spawn owned broker serve")?;
    let stdout = tokio::spawn(drain_bounded(child.stdout.take().unwrap()));
    let stderr = tokio::spawn(drain_bounded(child.stderr.take().unwrap()));

    if temporary_refusals > 0 {
        let _ = timeout(
            Duration::from_secs(30),
            harness
                .faults
                .observed
                .acquire_many(temporary_refusals as u32),
        )
        .await
        .context("temporary heartbeat refusals were not observed")??;
    }

    let rev = match harness
        .wait_for_heartbeat(&broker_id, &mut child, Duration::from_secs(45))
        .await
    {
        Ok(rev) => rev,
        Err(error) => {
            let exit = match child.try_wait() {
                Ok(None) => "running",
                Ok(Some(status)) if status.success() => "success",
                Ok(Some(_)) => "nonzero",
                Err(_) => "unknown",
            };
            let _ = child.start_kill();
            let _ = child.wait().await;
            let out = stdout.await.ok().map_or(0, |d| d.total_bytes);
            let err = stderr.await.ok().map_or(0, |d| d.total_bytes);
            let posts = harness.faults.heartbeat_posts.lock().unwrap().len();
            bail!(
                "presence_diag phase=heartbeat_wait outcome=failed last_transport={} broker_exit={exit} stdout_bytes={out} stderr_bytes={err} heartbeat_posts={posts} {}",
                safe_wait_transport(&error),
                harness.faults.diagnostic_fields()
            );
        }
    };
    ensure!(rev >= 1, "expected heartbeat_revision >= 1, got {rev}");

    if temporary_refusals > 0 {
        let posts = harness.faults.heartbeat_posts.lock().unwrap();
        ensure!(
            posts.len() > temporary_refusals,
            "expected at least {} heartbeat POSTs, saw {}",
            temporary_refusals + 1,
            posts.len()
        );
        let first_op: Value = serde_json::from_slice(&posts[0])?;
        for post in posts.iter().take(temporary_refusals + 1) {
            let parsed: Value = serde_json::from_slice(post)?;
            ensure!(
                parsed["operation_id"] == first_op["operation_id"],
                "retry must preserve exact same pending operation_id"
            );
        }
    }

    ensure!(
        harness.human_workers_items().await?.is_empty(),
        "presence publication must not create any worker"
    );

    shutdown_child(&mut child, &broker_root).await?;
    let rev_after_stop = harness
        .broker_heartbeat_revision(&broker_id)
        .await?
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let rev_stable = harness
        .broker_heartbeat_revision(&broker_id)
        .await?
        .unwrap_or(0);
    ensure!(
        rev_stable == rev_after_stop,
        "heartbeat_revision advanced after shutdown: {rev_after_stop} -> {rev_stable}"
    );

    let out = stdout.await?;
    let err = stderr.await?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.retained),
        String::from_utf8_lossy(&err.retained)
    );
    ensure!(
        !combined.contains(&bearer_secret) && !combined.contains(IPC_TOKEN),
        "broker credential leaked into stdout/stderr"
    );

    harness.finish().await
}

#[tokio::test]
async fn human_federation_reads_two_live_broker_presences_without_workers() -> Result<()> {
    let harness = OwnedControlHarness::start(2, 0).await?;
    let (reg_a, root_a, _) = harness.create_owned_broker_registry(0);
    let (reg_b, root_b, _) = harness.create_owned_broker_registry(1);
    let id_a = harness.brokers[0].broker_id.clone();
    let id_b = harness.brokers[1].broker_id.clone();
    let auth_a = harness.brokers[0].authority_id.clone();
    let auth_b = harness.brokers[1].authority_id.clone();

    let mut child_a = serve_command(&harness.root_path, &reg_a).spawn()?;
    let mut child_b = serve_command(&harness.root_path, &reg_b).spawn()?;
    let out_a = tokio::spawn(drain_bounded(child_a.stdout.take().unwrap()));
    let err_a = tokio::spawn(drain_bounded(child_a.stderr.take().unwrap()));
    let out_b = tokio::spawn(drain_bounded(child_b.stdout.take().unwrap()));
    let err_b = tokio::spawn(drain_bounded(child_b.stderr.take().unwrap()));

    let (rev_a, rev_b) = match harness
        .wait_for_two_heartbeats(
            &id_a,
            &mut child_a,
            &id_b,
            &mut child_b,
            Duration::from_secs(45),
        )
        .await
    {
        Ok(revs) => revs,
        Err(error) => {
            let exit_a = match child_a.try_wait() {
                Ok(None) => "running",
                Ok(Some(status)) if status.success() => "success",
                Ok(Some(_)) => "nonzero",
                Err(_) => "unknown",
            };
            let exit_b = match child_b.try_wait() {
                Ok(None) => "running",
                Ok(Some(status)) if status.success() => "success",
                Ok(Some(_)) => "nonzero",
                Err(_) => "unknown",
            };
            if shutdown_child(&mut child_a, &root_a).await.is_err() {
                let _ = child_a.start_kill();
                let _ = child_a.wait().await;
            }
            if shutdown_child(&mut child_b, &root_b).await.is_err() {
                let _ = child_b.start_kill();
                let _ = child_b.wait().await;
            }
            let stdout_bytes = out_a.await.ok().map_or(0, |d| d.total_bytes)
                + out_b.await.ok().map_or(0, |d| d.total_bytes);
            let stderr_bytes = err_a.await.ok().map_or(0, |d| d.total_bytes)
                + err_b.await.ok().map_or(0, |d| d.total_bytes);
            let upstream_503s = *harness.faults.unexpected_upstream_503s.lock().unwrap();
            let diagnostic_fields = harness.faults.diagnostic_fields();
            harness.stop().await;
            bail!(
                "presence_diag phase=federation_heartbeat_wait outcome=failed last_transport={} broker_a_exit={exit_a} broker_b_exit={exit_b} stdout_bytes={stdout_bytes} stderr_bytes={stderr_bytes} unexpected_upstream_503s={upstream_503s} {}",
                safe_wait_transport(&error),
                diagnostic_fields
            );
        }
    };
    ensure!(rev_a >= 1 && rev_b >= 1);
    let unexpected_503s = *harness.faults.unexpected_upstream_503s.lock().unwrap();
    ensure!(
        unexpected_503s == 0,
        "presence_diag phase=federation_ready outcome=unexpected_upstream_503 {}",
        harness.faults.diagnostic_fields()
    );

    let items = harness.owned_brokers_items().await?;
    ensure!(
        items.len() == 2,
        "expected 2 live owned brokers, got {}",
        items.len()
    );
    let seen_ids: BTreeSet<&str> = items
        .iter()
        .filter_map(|item| item["broker_id"].as_str())
        .collect();
    ensure!(seen_ids.contains(id_a.as_str()) && seen_ids.contains(id_b.as_str()));
    let seen_authorities: BTreeSet<&str> = items
        .iter()
        .flat_map(|item| {
            item["grant"]["authorities"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(|auth| auth["authority_id"].as_str())
        .collect();
    ensure!(
        seen_authorities.contains(auth_a.as_str()) && seen_authorities.contains(auth_b.as_str())
    );
    ensure!(harness.human_workers_items().await?.is_empty());

    shutdown_child(&mut child_a, &root_a).await?;
    shutdown_child(&mut child_b, &root_b).await?;
    let _ = (out_a.await, err_a.await, out_b.await, err_b.await);
    harness.finish().await
}

#[tokio::test]
async fn recovery_serve_answers_authenticated_rpc_without_opening_missing_presence() -> Result<()> {
    let harness = OwnedControlHarness::start(1, 0).await?;
    let (registry, broker_root, presence_file) = harness.create_owned_broker_registry(0);
    let broker_id = harness.brokers[0].broker_id.clone();
    let preserved_presence = presence_file.with_extension("json.retained");

    let mut full = serve_command(&harness.root_path, &registry).spawn()?;
    let full_out = tokio::spawn(drain_bounded(full.stdout.take().unwrap()));
    let full_err = tokio::spawn(drain_bounded(full.stderr.take().unwrap()));

    let rev = harness
        .wait_for_heartbeat(&broker_id, &mut full, Duration::from_secs(45))
        .await?;
    ensure!(rev >= 1);
    wait_for_ipc_list(&registry, Duration::from_secs(15)).await?;
    shutdown_child(&mut full, &broker_root).await?;
    let _ = (full_out.await, full_err.await);

    let rev_before = harness
        .broker_heartbeat_revision(&broker_id)
        .await?
        .unwrap_or(0);
    fs::rename(&presence_file, &preserved_presence)?;
    ensure!(!presence_file.exists() && preserved_presence.is_file());

    let enforcer_root = broker_root.join(GUARD_ROLE);
    let prev_announcements = announcement_names(&enforcer_root)?;
    let mut recovery_helper = recovery_helper_command(&enforcer_root).spawn()?;
    ensure!(
        wait_for_recovery_helper(
            &enforcer_root,
            &prev_announcements,
            &mut recovery_helper,
            Duration::from_secs(10),
        )
        .await,
        "recovery helper failed to announce readiness"
    );

    let mut recovery = recovery_command(&harness.root_path, &registry).spawn()?;
    let rec_out = tokio::spawn(drain_bounded(recovery.stdout.take().unwrap()));
    let rec_err = tokio::spawn(drain_bounded(recovery.stderr.take().unwrap()));

    let reply = wait_for_recovery_reply(&registry, &mut recovery, Duration::from_secs(45))
        .await
        .context("recovery serve did not answer authenticated owned IPC RPC")?;
    ensure!(
        matches!(
            reply,
            BrokerReplyV1::Error {
                code: BrokerErrorCodeV1::NeedsReconciliation,
                ..
            }
        ),
        "expected NeedsReconciliation from owned recovery-only serve"
    );

    // Shutdown recovery serve and recovery helper cleanly.
    if let Some(pid) = recovery.id() {
        // SAFETY: direct child process.
        let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
    }
    let rec_status = timeout(Duration::from_secs(30), recovery.wait()).await??;
    ensure!(
        rec_status.success(),
        "recovery serve exited with {rec_status}"
    );
    let _ = recovery_helper.start_kill();
    let _ = timeout(Duration::from_secs(5), recovery_helper.wait()).await;
    let _ = (rec_out.await, rec_err.await);

    ensure!(
        !presence_file.exists(),
        "recovery mode recreated missing presence.json"
    );
    let rev_after = harness
        .broker_heartbeat_revision(&broker_id)
        .await?
        .unwrap_or(0);
    ensure!(
        rev_after == rev_before,
        "recovery mode advanced heartbeat_revision: {rev_before} -> {rev_after}"
    );

    harness.finish().await
}
