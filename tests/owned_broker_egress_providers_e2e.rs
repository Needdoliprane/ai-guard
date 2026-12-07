//! Real end-to-end qualification of native `agentsandbox broker serve`
//! (`owned_execution: true` + `managed_clients` + `providers_file` + mediated
//! P1/G05 egress `broker_proxy_v1` with `network: none` + Full3 enforcer) on
//! both Docker and Podman rootless, covering:
//! - Fail-closed refusal of `network: bridge`, `manual_credential_file`, and `relay`
//! - Zero-cost mediated egress DENY + `--network none` confinement on Docker & Podman
//! - Live Codex API (`gpt-6-luna`) over mediated egress on Docker & Podman
//! - Live Claude Code API (`claude-haiku-5-5` exact) over mediated egress on Docker & Podman
//! - Observed provider activity hooks, audited `broker export`, quota release,
//!   zero secret leakage, and `verify-audit`.
#![cfg(unix)]

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::timeout,
};
use uuid::Uuid;

const CLI: &str = env!("CARGO_BIN_EXE_agentsandbox");
const WORKER_IMAGE: &str = "agentsandbox-worker:local";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Engine {
    Docker,
    Podman,
}

impl Engine {
    fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProviderKind {
    Codex,
    Claude,
}

struct EngineHandle {
    kind: Engine,
    program: PathBuf,
    endpoint: String,
    allow_rootful: bool,
    image_id: String,
}

impl EngineHandle {
    async fn discover(kind: Engine) -> Result<Self> {
        let (program, endpoint, allow_rootful) = match kind {
            Engine::Docker => {
                let prog = if Path::new("/Applications/Docker.app/Contents/Resources/bin/docker")
                    .exists()
                {
                    PathBuf::from("/Applications/Docker.app/Contents/Resources/bin/docker")
                } else {
                    PathBuf::from("/usr/local/bin/docker")
                };
                let ep = std::env::var("AI_GUARD_TEST_DOCKER_ENDPOINT").unwrap_or_else(|_| {
                    let home = std::env::var("HOME").unwrap_or_default();
                    let desktop = format!("{home}/.docker/run/docker.sock");
                    if Path::new(&desktop).exists() {
                        format!("unix://{desktop}")
                    } else {
                        "unix:///var/run/docker.sock".into()
                    }
                });
                (prog, ep, true)
            }
            Engine::Podman => {
                let prog = if let Ok(custom) = std::env::var("AI_GUARD_TEST_PODMAN_PROGRAM") {
                    PathBuf::from(custom)
                } else if Path::new("/opt/podman/bin/podman").exists() {
                    PathBuf::from("/opt/podman/bin/podman")
                } else {
                    PathBuf::from("/opt/homebrew/bin/podman")
                };
                let ep = if let Ok(custom) = std::env::var("AI_GUARD_TEST_PODMAN_ENDPOINT") {
                    custom
                } else {
                    let out = Command::new(&prog)
                        .args([
                            "machine",
                            "inspect",
                            "--format",
                            "{{.ConnectionInfo.PodmanSocket.Path}}",
                        ])
                        .output()
                        .await
                        .context("podman machine inspect failed")?;
                    let raw = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let home = std::env::var("HOME").unwrap_or_default();
                    let fallback =
                        format!("{home}/.local/share/containers/podman/machine/podman.sock");
                    let sock = if !raw.is_empty() && Path::new(&raw).exists() {
                        raw
                    } else {
                        fallback
                    };
                    format!("unix://{sock}")
                };
                (prog, ep, false)
            }
        };
        let mut cmd = Command::new(&program);
        match kind {
            Engine::Docker => {
                cmd.args(["--host", &endpoint]);
            }
            Engine::Podman => {
                cmd.args(["--remote", "--url", &endpoint]);
            }
        }
        let inspect = cmd
            .args(["image", "inspect", "--format", "{{.Id}}", WORKER_IMAGE])
            .output()
            .await
            .with_context(|| format!("inspect {WORKER_IMAGE} on {}", kind.as_str()))?;
        ensure!(
            inspect.status.success(),
            "worker image {WORKER_IMAGE} unavailable on {}: {}",
            kind.as_str(),
            String::from_utf8_lossy(&inspect.stderr)
        );
        let raw_id = String::from_utf8(inspect.stdout)?.trim().to_owned();
        let image_id = if raw_id.starts_with("sha256:") {
            raw_id
        } else {
            format!("sha256:{raw_id}")
        };
        Ok(Self {
            kind,
            program,
            endpoint,
            allow_rootful,
            image_id,
        })
    }

    async fn list_volumes(&self) -> Result<BTreeSet<String>> {
        let mut cmd = Command::new(&self.program);
        match self.kind {
            Engine::Docker => {
                cmd.args(["--host", &self.endpoint]);
            }
            Engine::Podman => {
                cmd.args(["--remote", "--url", &self.endpoint]);
            }
        }
        let out = cmd.args(["volume", "ls", "-q"]).output().await?;
        ensure!(
            out.status.success(),
            "volume ls failed on {}",
            self.kind.as_str()
        );
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }

    async fn remove_volume(&self, name: &str) {
        let mut cmd = Command::new(&self.program);
        match self.kind {
            Engine::Docker => {
                cmd.args(["--host", &self.endpoint]);
            }
            Engine::Podman => {
                cmd.args(["--remote", "--url", &self.endpoint]);
            }
        }
        let _ = cmd.args(["volume", "rm", name]).output().await;
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

async fn run_cli(root: &Path, args: &[String], phase: &str) -> Result<Output> {
    let mut cmd = Command::new(CLI);
    cmd.env_clear()
        .env("PATH", "/opt/podman/bin:/usr/local/bin:/usr/bin:/bin")
        .env("HOME", root)
        .env("TMPDIR", root)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .args(args);
    let out = timeout(Duration::from_secs(360), cmd.output())
        .await
        .with_context(|| format!("{phase} timed out"))?
        .with_context(|| format!("spawn {phase}"))?;
    Ok(out)
}

async fn run_cli_ok(root: &Path, args: &[String], phase: &str) -> Result<Value> {
    let out = run_cli(root, args, phase).await?;
    ensure!(
        out.status.success(),
        "{phase} failed ({}): stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "{phase} returned non-JSON stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45))
        .build()?)
}

fn snapshot_tree(dir: &Path) -> Result<Vec<(String, u32, String)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".env" {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_file() {
            let bytes = fs::read(entry.path())?;
            entries.push((
                name,
                meta.permissions().mode() & 0o7777,
                hex::encode(Sha256::digest(&bytes)),
            ));
        }
    }
    entries.sort();
    Ok(entries)
}

fn extract_env_secret_value(env_path: &Path, key: &str) -> Result<Option<String>> {
    let text = fs::read_to_string(env_path)?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            let value = v.trim();
            if !value.is_empty() {
                return Ok(Some(value.to_owned()));
            }
        }
    }
    Ok(None)
}

struct RunningGateway {
    child: Child,
    origin: String,
}

impl RunningGateway {
    async fn start(
        root: &Path,
        listen_addr: &str,
        tenants_file: &Path,
        manifest_file: &Path,
        control_revision: u64,
    ) -> Result<Self> {
        let policy_file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policies/default.json");
        let mut cmd = Command::new(CLI);
        cmd.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", root)
            .env("TMPDIR", root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .args([
                "gateway",
                "--listen",
                listen_addr,
                "--human-source-mode",
                "owned_sources",
                "--tenants-file",
            ])
            .arg(tenants_file)
            .arg("--human-sources-manifest")
            .arg(manifest_file)
            .args([
                "--human-control-config-revision",
                &control_revision.to_string(),
                "--policy",
            ])
            .arg(&policy_file)
            .args(["--jev-backend", "rust-rules"]);
        let mut child = cmd.spawn().context("spawn owned gateway")?;
        let mut stderr = BufReader::new(child.stderr.take().context("gateway stderr")?);
        let addr: std::net::SocketAddr = timeout(Duration::from_secs(20), async {
            let mut seen = Vec::new();
            loop {
                let mut line = String::new();
                let n = stderr.read_line(&mut line).await?;
                ensure!(n > 0, "gateway exited early: {seen:?}");
                if let Some(rest) = line.strip_prefix("Gateway ") {
                    let parsed: std::net::SocketAddr = rest
                        .split_whitespace()
                        .next()
                        .context("missing gateway addr")?
                        .parse()?;
                    return Ok::<_, anyhow::Error>(parsed);
                }
                seen.push(line.trim().to_owned());
            }
        })
        .await??;
        let gw_log_path = root.join("gateway-runtime.log");
        tokio::spawn(async move {
            let mut line = String::new();
            let mut log = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&gw_log_path)
                .ok();
            while stderr.read_line(&mut line).await.unwrap_or(0) > 0 {
                if let Some(file) = log.as_mut() {
                    let _ = file.write_all(line.as_bytes());
                }
                line.clear();
            }
        });
        Ok(Self {
            child,
            origin: format!("http://{addr}"),
        })
    }

    async fn stop(mut self) -> Result<()> {
        if let Some(pid) = self.child.id() {
            // SAFETY: direct child process.
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
        let _ = timeout(Duration::from_secs(10), self.child.wait()).await;
        Ok(())
    }
}

struct ScenarioSpec<'a> {
    engine: Engine,
    provider: ProviderKind,
    env_file: PathBuf,
    allowed_destination: &'a str,
    expect_allowed: bool,
    prompt: &'a str,
    expected_export_file: Option<(&'a str, &'a str)>,
}

async fn run_mediated_egress_scenario(spec: ScenarioSpec<'_>) -> Result<()> {
    let engine = EngineHandle::discover(spec.engine).await?;
    let pre_volumes = engine.list_volumes().await?;

    // Short `/tmp` path keeps macOS Full3 Unix socket paths safely under 104 bytes.
    let tmp = tempfile::Builder::new()
        .prefix("ag-eg-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = tmp.path().canonicalize()?;
    let install_root = root.join("local");

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let gw_addr = probe.local_addr()?;
    drop(probe);
    let gw_origin = format!("http://{gw_addr}");

    // 1. Initialize turnkey owned broker installation via real `agentsandbox broker init-local`.
    let mut init_args = vec![
        "broker".into(),
        "init-local".into(),
        "--dir".into(),
        install_root.display().to_string(),
        "--runtime".into(),
        engine.kind.as_str().into(),
        "--runtime-program".into(),
        engine.program.display().to_string(),
        "--runtime-endpoint".into(),
        engine.endpoint.clone(),
        "--image".into(),
        WORKER_IMAGE.into(),
        "--image-id".into(),
        engine.image_id.clone(),
        "--gateway".into(),
        gw_origin.clone(),
        "--tenant-id".into(),
        "tenant-a".into(),
        "--operator-name".into(),
        "Egress E2E Admin".into(),
        "--operator-organization".into(),
        "org-a".into(),
        "--env-file".into(),
        spec.env_file.display().to_string(),
        "--proxy-port".into(),
        "3128".into(),
        "--codex-model".into(),
        "gpt-6-luna".into(),
        "--claude-model".into(),
        "claude-haiku-5-5".into(),
        "--codex-prompt".into(),
        spec.prompt.into(),
        "--claude-prompt".into(),
        spec.prompt.into(),
        "--timeout-seconds".into(),
        if spec.expect_allowed { "180" } else { "30" }.into(),
    ];
    if engine.allow_rootful {
        init_args.push("--allow-rootful-runtime".into());
    }
    let summary = run_cli_ok(&root, &init_args, "broker init-local").await?;
    ensure!(summary["state"] == "initialized");

    let tenants_file = PathBuf::from(summary["tenants_file"].as_str().context("tenants_file")?);
    let manifest_file = PathBuf::from(
        summary["human_sources_manifest"]
            .as_str()
            .context("manifest")?,
    );
    let control_revision = summary["human_control_config_revision"]
        .as_u64()
        .context("control_revision")?;
    let cred_file = PathBuf::from(
        summary["operator_credential_file"]
            .as_str()
            .context("operator_credential_file")?,
    );
    let registry_file = PathBuf::from(summary["registry_file"].as_str().context("registry_file")?);
    let source_dir = PathBuf::from(summary["source_dir"].as_str().context("source_dir")?);
    let exports_dir = PathBuf::from(summary["exports_dir"].as_str().context("exports_dir")?);
    let broker_id = summary["broker_id"]
        .as_str()
        .context("broker_id")?
        .to_owned();
    let control_ns = Uuid::parse_str(
        summary["control_namespace_uuid"]
            .as_str()
            .context("control_namespace_uuid")?,
    )?;
    let target_id = match spec.provider {
        ProviderKind::Codex => summary["codex_target_id"]
            .as_str()
            .context("codex_target_id")?
            .to_owned(),
        ProviderKind::Claude => summary["claude_target_id"]
            .as_str()
            .context("claude_target_id")?
            .to_owned(),
    };
    let operator_bearer = fs::read_to_string(&cred_file)?.trim().to_owned();
    let broker_bearer = fs::read_to_string(install_root.join("broker-plan/bearer"))?
        .trim()
        .to_owned();
    let api_secret_key = match spec.provider {
        ProviderKind::Codex => "OPENAI_API_KEY",
        ProviderKind::Claude => "ANTHROPIC_API_KEY",
    };
    let api_secret = extract_env_secret_value(&spec.env_file, api_secret_key)?
        .with_context(|| format!("{api_secret_key} missing from env file"))?;
    let original_snapshot = snapshot_tree(&source_dir)?;

    // 2. Start real owned gateway + install tenant E1 egress policy.
    let gw = RunningGateway::start(
        &root,
        &gw_addr.to_string(),
        &tenants_file,
        &manifest_file,
        control_revision,
    )
    .await?;

    let tenant_policy = run_cli_ok(
        &root,
        &[
            "broker".into(),
            "allow-egress".into(),
            "--gateway".into(),
            gw.origin.clone(),
            "--token-file".into(),
            cred_file.display().to_string(),
            "--allow".into(),
            spec.allowed_destination.into(),
        ],
        "broker allow-egress (tenant)",
    )
    .await?;
    ensure!(
        tenant_policy["revision"].as_u64() == Some(1),
        "unexpected tenant egress policy receipt: {tenant_policy}"
    );

    // 3. Start real owned `broker serve` with Full3 enforcer.
    let broker_log_path = root.join("broker-serve.log");
    let broker_log = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&broker_log_path)?;
    let broker_log_err = broker_log.try_clone()?;
    let mut broker_child = Command::new(CLI)
        .args(["broker", "serve", "--config"])
        .arg(&registry_file)
        .args(["--enforcer-full3-new", "guard"])
        .env_clear()
        .env("PATH", "/opt/podman/bin:/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &root)
        .env("TMPDIR", &root)
        .current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(broker_log))
        .stderr(Stdio::from(broker_log_err))
        .kill_on_drop(true)
        .spawn()
        .context("spawn broker serve")?;

    let test_result: Result<()> = async {
        let client = http_client()?;
        let id_val: Value = client
            .get(format!("{}/api/v1/human/identity", gw.origin))
            .bearer_auth(&operator_bearer)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let contexts = id_val["contexts"].as_array().context("contexts")?;
        let personal_ctx = contexts
            .iter()
            .find(|c| c["mode"] == "personal")
            .and_then(|c| c["id"].as_str())
            .context("personal context")?
            .to_owned();
        let admin_ctx = contexts
            .iter()
            .find(|c| c["mode"] == "administration")
            .and_then(|c| c["id"].as_str())
            .context("admin context")?
            .to_owned();

        // Wait for broker presence heartbeat revision >= 1.
        let hb_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let resp = client
                .get(format!("{}/api/v1/human/owned/brokers", gw.origin))
                .bearer_auth(&operator_bearer)
                .header("x-aiguard-context", &admin_ctx)
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            if status.is_success() {
                let page: Value = serde_json::from_str(&text)?;
                let ready = page["items"].as_array().is_some_and(|items| {
                    items.iter().any(|item| {
                        item["broker_id"].as_str() == Some(broker_id.as_str())
                            && item["heartbeat"]["revision"]
                                .as_str()
                                .and_then(|s| s.parse::<u64>().ok())
                                .is_some_and(|r| r >= 1)
                    })
                });
                if ready {
                    break;
                }
            }
            if let Some(code) = broker_child.try_wait()? {
                let blog = fs::read_to_string(&broker_log_path).unwrap_or_default();
                let glog = fs::read_to_string(root.join("gateway-runtime.log")).unwrap_or_default();
                bail!(
                    "broker serve exited before heartbeat: {code} ({status} {text})\nbroker.log:\n{blog}\ngateway.log:\n{glog}"
                );
            }
            ensure!(
                tokio::time::Instant::now() < hb_deadline,
                "timed out waiting for broker heartbeat (expected broker_id={broker_id}, last={status} {text})\nbroker.log:\n{}\ngateway.log:\n{}",
                fs::read_to_string(&broker_log_path).unwrap_or_default(),
                fs::read_to_string(root.join("gateway-runtime.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        // 4. Prepare & launch session via real human dashboard API.
        let prepare_op = Uuid::new_v4();
        let expires_at = (chrono::Utc::now() + chrono::Duration::minutes(10))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let prep: Value = client
            .post(format!("{}/api/v1/human/owned/sessions/prepare", gw.origin))
            .bearer_auth(&operator_bearer)
            .header("x-aiguard-context", &personal_ctx)
            .json(&json!({
                "version": 1,
                "operation_id": prepare_op,
                "launch_target_id": target_id,
                "expected_target_revision": 1,
                "expires_at": expires_at,
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let launch_op = Uuid::new_v4();
        let launch_receipt: Value = client
            .post(format!("{}/api/v1/human/owned/sessions/launch", gw.origin))
            .bearer_auth(&operator_bearer)
            .header("x-aiguard-context", &personal_ctx)
            .json(&json!({
                "version": 1,
                "operation_id": launch_op,
                "launch_target_id": target_id,
                "expected_target_revision": 1,
                "preparation_operation_id": prepare_op,
                "preparation_input_hash": prep["input_hash"],
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let session_id = launch_receipt["session_id"]
            .as_str()
            .context("session_id missing from launch receipt")?
            .to_owned();

        // Wait 2.5s so owned_poller discovers the launch FIRST and waits cleanly
        // in `admit_owned_egress` until the operator approves the session egress policy!
        tokio::time::sleep(Duration::from_millis(2500)).await;

        let session_policy = run_cli_ok(
            &root,
            &[
                "broker".into(),
                "allow-egress".into(),
                "--gateway".into(),
                gw.origin.clone(),
                "--token-file".into(),
                cred_file.display().to_string(),
                "--session".into(),
                session_id.clone(),
                "--allow".into(),
                spec.allowed_destination.into(),
            ],
            "broker allow-egress (session)",
        )
        .await?;
        ensure!(
            session_policy["revision"].as_u64() == Some(1),
            "unexpected session egress policy receipt: {session_policy}"
        );

        // 5. Discover auto-polled broker job ID via `broker list`, then wait for terminal.
        let list_deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let job_op = loop {
            let list = run_cli_ok(
                &root,
                &[
                    "broker".into(),
                    "list".into(),
                    "--broker-config".into(),
                    registry_file.display().to_string(),
                    "--profile".into(),
                    "local".into(),
                ],
                "broker list",
            )
            .await?;
            if let Some(op) = list
                .pointer("/page/entries/0/operation_id")
                .and_then(Value::as_str)
            {
                break op.to_owned();
            }
            ensure!(
                tokio::time::Instant::now() < list_deadline,
                "owned_poller did not accept the launched job: {list}"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        };

        let job_deadline = tokio::time::Instant::now()
            + Duration::from_secs(if spec.expect_allowed { 480 } else { 360 });
        let mut last_state = String::new();
        loop {
            let st = run_cli_ok(
                &root,
                &[
                    "broker".into(),
                    "status".into(),
                    "--broker-config".into(),
                    registry_file.display().to_string(),
                    "--profile".into(),
                    "local".into(),
                    "--operation-id".into(),
                    job_op.clone(),
                ],
                "broker status",
            )
            .await?;
            let st_obj = &st["status"]["status"];
            let ws = st_obj["worker_state"].as_str().unwrap_or("none").to_owned();
            let running = st_obj["executor_task_running"].as_bool().unwrap_or(false);
            let failures = st_obj["failure_count"].as_u64().unwrap_or(0);
            let tag = format!("{ws}/{running}/{failures}");
            if tag != last_state {
                eprintln!(
                    "owned_broker_egress({}/{}) worker_state={ws} running={running} failures={failures}",
                    engine.kind.as_str(),
                    if spec.provider == ProviderKind::Codex {
                        "codex"
                    } else {
                        "claude"
                    }
                );
                last_state = tag;
            }
            if !st_obj["executor_error"].is_null() && !running {
                let blog = fs::read_to_string(&broker_log_path).unwrap_or_default();
                bail!("broker executor failed: {st}\nbroker.log:\n{blog}");
            }
            if ws == "terminal" && !running {
                break;
            }
            if tokio::time::Instant::now() >= job_deadline {
                let blog = fs::read_to_string(&broker_log_path).unwrap_or_default();
                let glog = fs::read_to_string(root.join("gateway-runtime.log")).unwrap_or_default();
                let ev_summary = rusqlite::Connection::open_with_flags(
                    install_root.join("native/events.sqlite"),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )
                .and_then(|conn| {
                    let mut s = conn.prepare("SELECT seq, kind, payload FROM events ORDER BY seq ASC")?;
                    let rows = s
                        .query_map([], |r| {
                            let seq: i64 = r.get(0)?;
                            let kind: String = r.get(1)?;
                            let payload: String = r.get(2)?;
                            let extra = if kind == "egress.channel.closed" || kind == "egress.closed" {
                                serde_json::from_str::<Value>(&payload)
                                    .ok()
                                    .and_then(|v| {
                                        v.pointer("/data/observation/reason")
                                            .or_else(|| v.pointer("/data/reason"))
                                            .and_then(Value::as_str)
                                            .map(|r| format!("({r})"))
                                    })
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            Ok(format!("{seq}:{kind}{extra}"))
                        })?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    Ok(rows.join(", "))
                })
                .unwrap_or_else(|e| format!("sqlite err: {e}"));
                bail!(
                    "timed out waiting for terminal job {job_op}: {st}\nevents=[{ev_summary}]\nbroker.log:\n{blog}\ngateway.log:\n{glog}"
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }

        // 6. Inspect broker result + SQLite audit events + quota + secret redaction.
        let result_body = run_cli_ok(
            &root,
            &[
                "broker".into(),
                "result".into(),
                "--broker-config".into(),
                registry_file.display().to_string(),
                "--profile".into(),
                "local".into(),
                "--operation-id".into(),
                job_op.clone(),
            ],
            "broker result",
        )
        .await?;
        let outcome = &result_body["result"]["result"]["outcome"];
        ensure!(
            outcome["state"] == "terminal",
            "expected terminal job outcome: {result_body}"
        );
        let exit_code = outcome["result"]["exit_code"]
            .as_i64()
            .context("exit_code missing")?;
        if spec.expect_allowed {
            ensure!(
                exit_code == 0,
                "expected exit_code 0 for allowed live provider call, got {exit_code}: {result_body}"
            );
        } else {
            ensure!(
                exit_code != 0,
                "expected non-zero exit_code when provider domain is denied by E1 egress policy: {result_body}"
            );
        }

        let db_path = install_root.join("native/events.sqlite");
        let conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut stmt = conn.prepare("SELECT seq, kind, payload FROM events ORDER BY seq ASC")?;
        let rows: Vec<(i64, String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;

        let mut opened_count = 0usize;
        let mut allow_decisions = 0usize;
        let mut deny_decisions = 0usize;
        let mut connect_permits = 0usize;
        let mut connection_obs = 0usize;
        let mut provider_activity_events = 0usize;
        for (seq, kind, payload) in &rows {
            // Secret redaction check: ZERO secrets in any audit event!
            ensure!(
                !payload.contains(&api_secret),
                "SECRET LEAK: provider API key found in audit event seq={seq} kind={kind}"
            );
            ensure!(
                !payload.contains(&operator_bearer),
                "SECRET LEAK: operator bearer found in audit event seq={seq} kind={kind}"
            );
            ensure!(
                !payload.contains(&broker_bearer),
                "SECRET LEAK: broker bearer found in audit event seq={seq} kind={kind}"
            );
            match kind.as_str() {
                "egress.channel.opened" => opened_count += 1,
                "egress.decision" => {
                    let parsed: Value = serde_json::from_str(payload)?;
                    let dec = parsed
                        .pointer("/data/decision/outcome")
                        .and_then(Value::as_str);
                    if dec == Some("allow") {
                        allow_decisions += 1;
                    } else if dec == Some("deny") {
                        deny_decisions += 1;
                    }
                }
                "egress.connect.permit" => connect_permits += 1,
                "egress.connection" | "egress.closed" => connection_obs += 1,
                "activity.channel"
                | "activity.coverage"
                | "session.declared"
                | "agent.declared"
                | "delegation.declared"
                | "message.declared"
                | "reasoning.declared"
                | "plan.declared"
                | "file.declared"
                | "tool.requested"
                | "tool.result"
                | "usage.reported" => provider_activity_events += 1,
                _ => {}
            }
        }

        ensure!(
            opened_count >= 1,
            "missing durable egress.channel.opened event in audit"
        );
        if spec.expect_allowed {
            ensure!(
                allow_decisions >= 1,
                "expected >=1 egress.decision allow event for {}, got allow={allow_decisions} deny={deny_decisions}",
                spec.allowed_destination
            );
            ensure!(
                connect_permits >= 1,
                "expected >=1 egress.connect_permit event, got {connect_permits}"
            );
            ensure!(
                connection_obs >= 1,
                "expected >=1 egress.connection.* observation, got {connection_obs}"
            );
            ensure!(
                provider_activity_events >= 1,
                "expected >=1 observed provider.activity.* event, got {provider_activity_events}"
            );
        } else {
            ensure!(
                deny_decisions >= 1,
                "expected >=1 egress.decision deny event for unapproved provider host, got deny={deny_decisions} allow={allow_decisions}"
            );
            ensure!(
                allow_decisions == 0 && connect_permits == 0,
                "unapproved domain scenario must commit zero allows/permits: allow={allow_decisions} permits={connect_permits}"
            );
            ensure!(
                provider_activity_events >= 1,
                "expected >=1 observed provider activity event (DeliveryGate must deliver cleanly after StartClaim), got {provider_activity_events}"
            );
        }
        let broker_log_text = fs::read_to_string(&broker_log_path).unwrap_or_default();
        ensure!(
            !broker_log_text.contains("state=blocked"),
            "provider_activity delivery was blocked during run:\n{broker_log_text}"
        );

        // Confirm quota is released (0 active workers holding quota).
        // Refresh the administration context ID first because CONTEXT_TTL is 300s
        // and container + scan phases can legitimately exceed 300s on debug builds.
        let fresh_id: Value = client
            .get(format!("{}/api/v1/human/identity", gw.origin))
            .bearer_auth(&operator_bearer)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let fresh_admin_ctx = fresh_id["contexts"]
            .as_array()
            .context("refreshed contexts")?
            .iter()
            .find(|c| c["mode"] == "administration")
            .and_then(|c| c["id"].as_str())
            .context("refreshed admin context")?
            .to_owned();
        let workers_page: Value = client
            .get(format!("{}/api/v1/human/workers", gw.origin))
            .bearer_auth(&operator_bearer)
            .header("x-aiguard-context", &fresh_admin_ctx)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let held = workers_page["items"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter(|w| w["quota_held"].as_bool() == Some(true))
                    .count()
            })
            .unwrap_or(0);
        ensure!(held == 0, "expected 0 workers holding quota after terminal: {workers_page}");

        // 7. Audited export check for allowed live scenarios.
        let mut export_digest = String::from("none");
        if let Some((file_name, expected_marker)) = spec.expected_export_file {
            let export_dest = exports_dir.join("verified-export");
            let export_reply = run_cli_ok(
                &root,
                &[
                    "broker".into(),
                    "export".into(),
                    "--broker-config".into(),
                    registry_file.display().to_string(),
                    "--profile".into(),
                    "local".into(),
                    "--operation-id".into(),
                    job_op.clone(),
                    "--command-id".into(),
                    Uuid::new_v4().to_string(),
                    "--destination".into(),
                    export_dest.display().to_string(),
                ],
                "broker export",
            )
            .await?;
            let digest = export_reply["export_acknowledged"]["manifest_digest"]
                .as_str()
                .with_context(|| format!("unexpected export ack: {export_reply}"))?;
            export_digest = digest.to_owned();
            let exported_path = export_dest.join(file_name);
            let exported_content = fs::read_to_string(&exported_path)
                .with_context(|| format!("expected exported file {}", exported_path.display()))?;
            ensure!(
                exported_content.contains(expected_marker),
                "exported file {} did not contain {expected_marker:?}; got {exported_content:?}",
                exported_path.display()
            );
            ensure!(
                !exported_content.contains(&api_secret),
                "SECRET LEAK: exported content contains provider API key"
            );
        }

        // Original source directory MUST be untouched byte-for-byte.
        ensure!(
            snapshot_tree(&source_dir)? == original_snapshot,
            "original source tree changed during execution/export"
        );

        // 8. Verify full cryptographic audit chain via `agentsandbox verify-audit`.
        let verify_out = run_cli(
            &root,
            &[
                "verify-audit".into(),
                "--gateway".into(),
                gw.origin.clone(),
                "--credential-file".into(),
                cred_file.display().to_string(),
            ],
            "verify-audit",
        )
        .await?;
        ensure!(
            verify_out.status.success(),
            "verify-audit failed: stdout={} stderr={}",
            String::from_utf8_lossy(&verify_out.stdout),
            String::from_utf8_lossy(&verify_out.stderr)
        );

        println!(
            "PASS owned_broker_egress engine={} provider={} allowed={} exit_code={} opened={} allow={} deny={} permits={} conn_obs={} activity={} export_digest={}",
            engine.kind.as_str(),
            if spec.provider == ProviderKind::Codex {
                "codex"
            } else {
                "claude"
            },
            spec.expect_allowed,
            exit_code,
            opened_count,
            allow_decisions,
            deny_decisions,
            connect_permits,
            connection_obs,
            provider_activity_events,
            export_digest
        );
        Ok(())
    }
    .await;

    if let Some(pid) = broker_child.id() {
        // SAFETY: direct child process.
        let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT) };
    }
    let _ = timeout(Duration::from_secs(15), broker_child.wait()).await;
    let _ = gw.stop().await;

    // Clean up ONLY volumes created under this test's fresh control namespace.
    let prefix = format!("aig-{}-", control_ns.simple());
    if let Ok(post_volumes) = engine.list_volumes().await {
        for vol in post_volumes.difference(&pre_volumes) {
            if vol.starts_with(&prefix) && vol.ends_with("-work") {
                engine.remove_volume(vol).await;
            }
        }
    }
    test_result
}

/// Non-ignored CLI regression: `owned_execution: true` explicitly refuses
/// `network: bridge`, `manual_credential_file`, and `relay` via the real CLI.
#[tokio::test]
async fn owned_broker_cli_refuses_bridge_manual_credential_and_relay() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("ag-ref-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = tmp.path().canonicalize()?;
    let sources_root = root.join("sources");
    let source_dir = sources_root.join("project");
    fs::create_dir_all(&source_dir)?;
    fs::set_permissions(&sources_root, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&source_dir, fs::Permissions::from_mode(0o700))?;
    let target = Uuid::new_v4();
    let base = json!({
        "version": 2,
        "installation_id": "11111111-1111-4111-8111-111111111111",
        "root": root.join("broker-state"),
        "max_enforcer_slots": 8,
        "egress_resolver": {
            "version": 1,
            "host_resolver_approved": true,
            "control_ip_exclusions": ["127.0.0.1", "::1"]
        },
        "profiles": [{
            "id": "local",
            "gateway": "http://127.0.0.1:18787",
            "tenant_id": "tenant-a",
            "control_namespace_uuid": "22222222-2222-4222-8222-222222222222",
            "config_dir": root.join("config"),
            "owned_execution": true,
            "runner_token_file": null,
            "launch_sources": [{
                "launch_target_id": target,
                "source": source_dir
            }],
            "runtime": "docker",
            "runtime_program": "/usr/bin/false",
            "runtime_endpoint": "unix:///never-opened/docker.sock",
            "image": WORKER_IMAGE,
            "policy_profile": "observe",
            "network": "none",
            "allow_rootful_runtime": false,
            "max_timeout_seconds": 60,
            "allow_capture_output": false,
            "managed_clients": true,
            "providers_file": root.join("providers.json"),
            "manual_credential_file": null,
            "source_roots": [sources_root],
            "export_roots": [root.join("exports")],
            "prearmed_start_profile": {"version": 1, "mode": "docker_minimal"},
            "presence_file": root.join("presence.json"),
            "egress": {"version": 1, "profile": "broker_proxy_v1", "proxy_port": 3128}
        }],
        "additional_control_secret_files": []
    });

    // Baseline valid owned managed-provider + mediated-egress registry MUST succeed first.
    let valid_path = root.join("registry-valid.json");
    write_private_file(&valid_path, &serde_json::to_vec(&base)?)?;
    let valid_reply = run_cli_ok(
        &root,
        &[
            "broker".into(),
            "source-identity".into(),
            "--broker-config".into(),
            valid_path.display().to_string(),
            "--profile".into(),
            "local".into(),
            "--launch-target-id".into(),
            target.to_string(),
        ],
        "valid-owned-managed-egress-baseline",
    )
    .await?;
    ensure!(
        valid_reply["source_identity_hash"]
            .as_str()
            .is_some_and(|h| h.len() == 64),
        "baseline valid registry must return 64-hex source_identity_hash: {valid_reply}"
    );

    for (name, mutate) in [
        (
            "bridge",
            Box::new(|v: &mut Value| v["profiles"][0]["network"] = json!("bridge"))
                as Box<dyn Fn(&mut Value)>,
        ),
        (
            "manual_credential_file",
            Box::new(|v: &mut Value| {
                v["profiles"][0]["manual_credential_file"] = json!(root.join("manual.env"));
            }),
        ),
        (
            "relay",
            Box::new(|v: &mut Value| {
                v["profiles"][0]["relay"] = json!({
                    "version": 1,
                    "workload_operations": [root.join("relay/op.json")]
                });
            }),
        ),
    ] {
        let mut cfg = base.clone();
        mutate(&mut cfg);
        let path = root.join(format!("registry-{name}.json"));
        write_private_file(&path, &serde_json::to_vec(&cfg)?)?;
        let out = run_cli(
            &root,
            &[
                "broker".into(),
                "source-identity".into(),
                "--broker-config".into(),
                path.display().to_string(),
                "--profile".into(),
                "local".into(),
                "--launch-target-id".into(),
                target.to_string(),
            ],
            name,
        )
        .await?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        ensure!(
            !out.status.success() && !stderr.contains("invalid private broker configuration"),
            "owned_execution must refuse {name} at policy check (not JSON deserialization): status={} stderr={stderr}",
            out.status
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires local Docker daemon and agentsandbox-worker:local; zero API cost"]
async fn owned_broker_mediated_egress_denies_unapproved_domain_docker_e2e() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("ag-syn-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let env_file = tmp.path().join("synthetic.env");
    write_private_file(
        &env_file,
        b"OPENAI_API_KEY=sk-synthetic-deny-canary-0123456789abcdef\nANTHROPIC_API_KEY=sk-ant-synthetic-deny-canary-0123456789abcdef\n",
    )?;
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Docker,
        provider: ProviderKind::Codex,
        env_file,
        allowed_destination: "example.invalid:443",
        expect_allowed: false,
        prompt: "Reply with OK.",
        expected_export_file: None,
    })
    .await
}

#[tokio::test]
#[ignore = "requires local Podman rootless and agentsandbox-worker:local; zero API cost"]
async fn owned_broker_mediated_egress_denies_unapproved_domain_podman_e2e() -> Result<()> {
    let tmp = tempfile::Builder::new()
        .prefix("ag-syn-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let env_file = tmp.path().join("synthetic.env");
    write_private_file(
        &env_file,
        b"OPENAI_API_KEY=sk-synthetic-deny-canary-0123456789abcdef\nANTHROPIC_API_KEY=sk-ant-synthetic-deny-canary-0123456789abcdef\n",
    )?;
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Podman,
        provider: ProviderKind::Codex,
        env_file,
        allowed_destination: "example.invalid:443",
        expect_allowed: false,
        prompt: "Reply with OK.",
        expected_export_file: None,
    })
    .await
}

fn live_env_file() -> PathBuf {
    std::env::var_os("AI_GUARD_TEST_ENV_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".env"))
}

#[tokio::test]
#[ignore = "requires local Docker daemon, agentsandbox-worker:local, and live OPENAI_API_KEY in .env"]
async fn owned_broker_codex_api_mediated_egress_docker_e2e() -> Result<()> {
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Docker,
        provider: ProviderKind::Codex,
        env_file: live_env_file(),
        allowed_destination: "api.openai.com:443",
        expect_allowed: true,
        prompt: "Create a file /workspace/codex-egress-proof.txt containing exactly CODEX-DOCKER-EGRESS-OK followed by a newline, then reply DONE.",
        expected_export_file: Some(("codex-egress-proof.txt", "CODEX-DOCKER-EGRESS-OK")),
    })
    .await
}

#[tokio::test]
#[ignore = "requires local Docker daemon, agentsandbox-worker:local, and live ANTHROPIC_API_KEY in .env (claude-haiku-5-5 exact)"]
async fn owned_broker_claude_api_mediated_egress_docker_e2e() -> Result<()> {
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Docker,
        provider: ProviderKind::Claude,
        env_file: live_env_file(),
        allowed_destination: "api.anthropic.com:443",
        expect_allowed: true,
        prompt: "Use the Write tool to create /workspace/claude-egress-proof.txt with exact content CLAUDE-DOCKER-EGRESS-OK followed by a newline, then reply DONE.",
        expected_export_file: Some(("claude-egress-proof.txt", "CLAUDE-DOCKER-EGRESS-OK")),
    })
    .await
}

#[tokio::test]
#[ignore = "requires local Podman rootless, agentsandbox-worker:local, and live OPENAI_API_KEY in .env"]
async fn owned_broker_codex_api_mediated_egress_podman_e2e() -> Result<()> {
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Podman,
        provider: ProviderKind::Codex,
        env_file: live_env_file(),
        allowed_destination: "api.openai.com:443",
        expect_allowed: true,
        prompt: "Create a file /workspace/codex-egress-proof.txt containing exactly CODEX-PODMAN-EGRESS-OK followed by a newline, then reply DONE.",
        expected_export_file: Some(("codex-egress-proof.txt", "CODEX-PODMAN-EGRESS-OK")),
    })
    .await
}

#[tokio::test]
#[ignore = "requires local Podman rootless, agentsandbox-worker:local, and live ANTHROPIC_API_KEY in .env (claude-haiku-5-5 exact)"]
async fn owned_broker_claude_api_mediated_egress_podman_e2e() -> Result<()> {
    run_mediated_egress_scenario(ScenarioSpec {
        engine: Engine::Podman,
        provider: ProviderKind::Claude,
        env_file: live_env_file(),
        allowed_destination: "api.anthropic.com:443",
        expect_allowed: true,
        prompt: "Use the Write tool to create /workspace/claude-egress-proof.txt with exact content CLAUDE-PODMAN-EGRESS-OK followed by a newline, then reply DONE.",
        expected_export_file: Some(("claude-egress-proof.txt", "CLAUDE-PODMAN-EGRESS-OK")),
    })
    .await
}
