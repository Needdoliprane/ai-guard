#![cfg(unix)]

mod support;

use serde_json::Value;
use std::{
    net::SocketAddr, os::unix::fs::PermissionsExt as _, path::Path, process::Stdio, time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    task::JoinHandle,
};

struct Service {
    child: Child,
    _drain: JoinHandle<std::io::Result<u64>>,
    address: SocketAddr,
}

async fn readiness(http: &reqwest::Client, address: SocketAddr) -> Result<(), String> {
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        http.get(format!("http://{address}/healthz")).send(),
    )
    .await
    .map_err(|_| "health request timed out".to_owned())?
    .map_err(|error| format!("health request failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("health returned {}", response.status()));
    }
    Ok(())
}

fn child_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    // Keep these child services independent from any developer shell credentials.
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn parse_started_listen_addr(line: &str, legacy_prefix: &str) -> Option<SocketAddr> {
    if let Ok(v) = serde_json::from_str::<Value>(line)
        && v.get("message").and_then(Value::as_str) == Some("service.started")
        && let Some(addr) = v.get("listen").and_then(Value::as_str)
    {
        return addr.parse::<SocketAddr>().ok();
    }
    line.strip_prefix(legacy_prefix)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
}

async fn start_gateway(dir: &tempfile::TempDir) -> (Service, String) {
    let installation_dir = dir.path().canonicalize().unwrap().join("installation");
    let init = tokio::time::timeout(
        Duration::from_secs(30),
        Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args([
                "human-sources",
                "initialize-native",
                "--tenant-id",
                "local",
                "--initial-operator-name",
                "Fixture Operator",
                "--initial-operator-organization",
                "fixture",
                "--output-dir",
            ])
            .arg(&installation_dir)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("native initialization timed out")
    .expect("spawn native initialization");
    assert!(
        init.status.success(),
        "native initialization failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let installation: Value = serde_json::from_slice(&init.stdout).unwrap();
    let tenants_file = installation["tenants_file"].as_str().unwrap();
    let manifest = installation["human_sources_manifest"].as_str().unwrap();
    let revision = installation["human_control_config_revision"]
        .as_u64()
        .unwrap()
        .to_string();
    let credential_file = installation["initial_operator"]["credential_file"]
        .as_str()
        .unwrap();
    let token = std::fs::read_to_string(credential_file)
        .unwrap()
        .trim()
        .to_owned();
    let policy = dir.path().join("default-policy.json");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.json"),
        &policy,
    )
    .expect("copy default policy into local tempdir");
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600))
        .expect("set private permissions on local policy");
    let mut child = child_command();
    child
        .args([
            "gateway",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "owned_sources",
            "--jev-backend",
            "rust-rules",
            "--tenants-file",
            tenants_file,
            "--human-sources-manifest",
            manifest,
            "--human-control-config-revision",
            &revision,
        ])
        .arg("--policy")
        .arg(policy);
    let mut child = child.spawn().expect("spawn gateway child");
    let mut stdout = BufReader::new(child.stdout.take().expect("gateway stdout"));
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await
        .expect("gateway startup timed out")
        .expect("read gateway startup");
    assert!(read > 0, "gateway exited before readiness: {line:?}");
    let address =
        parse_started_listen_addr(&line, "Gateway ").expect("gateway did not report its address");
    assert!(address.ip().is_loopback());
    let drain =
        tokio::spawn(async move { tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await });
    (
        Service {
            child,
            _drain: drain,
            address,
        },
        token,
    )
}

async fn start_dashboard(dir: &tempfile::TempDir, gateway: SocketAddr) -> Service {
    let front = dir.path().join("front");
    std::fs::create_dir(&front).unwrap();
    std::fs::write(
        front.join("index.html"),
        b"<!doctype html><title>test</title>",
    )
    .unwrap();
    let mut child = child_command();
    child
        .args([
            "dashboard",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "owned_sources",
            "--shared-tenants",
            "--upstream",
        ])
        .arg(format!("http://{gateway}"))
        .arg("--front-dir")
        .arg(front);
    let mut child = child.spawn().expect("spawn dashboard child");
    let mut stdout = BufReader::new(child.stdout.take().expect("dashboard stdout"));
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(8), stdout.read_line(&mut line))
        .await
        .expect("dashboard startup timed out")
        .expect("read dashboard startup");
    assert!(read > 0, "dashboard exited before readiness: {line:?}");
    let address = parse_started_listen_addr(&line, "Dashboard ")
        .expect("dashboard did not report its address");
    assert!(address.ip().is_loopback());
    let drain =
        tokio::spawn(async move { tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await });
    Service {
        child,
        _drain: drain,
        address,
    }
}

/// Retry transient HTTP 503 caused by zero-wait owned Store contention when
/// an already-open SSE stream poll briefly holds the tenant SQLite lock.
async fn send_owned_retry(
    label: &str,
    mut build: impl FnMut() -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let response = tokio::time::timeout(Duration::from_secs(4), build().send())
            .await
            .map_err(|_| format!("{label} timed out"))?
            .map_err(|error| format!("{label} failed: {error}"))?;
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(40)).await;
            continue;
        }
        return Ok(response);
    }
}

async fn resolve_admin_context(http: &reqwest::Client, address: SocketAddr, token: &str) -> String {
    let url = format!("http://{address}/api/v1/human/identity");
    let response = send_owned_retry("human identity request", || {
        http.get(&url).bearer_auth(token)
    })
    .await
    .expect("human identity request");
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        let body = response.text().await.unwrap_or_default();
        panic!("human identity on {address} returned {status}: {body}");
    }
    let identity: Value = response.json().await.expect("human identity JSON");
    identity["contexts"]
        .as_array()
        .expect("identity contexts array")
        .iter()
        .find(|context| context["mode"] == "administration")
        .and_then(|context| context["id"].as_str())
        .expect("administration context id")
        .to_owned()
}

async fn open_sse(
    http: &reqwest::Client,
    address: SocketAddr,
    token: &str,
) -> (reqwest::Response, String) {
    let context = resolve_admin_context(http, address, token).await;
    let recent_url = format!("http://{address}/api/v1/human/events/recent?view=metadata&limit=10");
    let recent = send_owned_retry("recent events request", || {
        http.get(&recent_url)
            .bearer_auth(token)
            .header("x-aiguard-context", &context)
    })
    .await
    .expect("recent events request");
    let status = recent.status();
    if status != reqwest::StatusCode::OK {
        let body = recent.text().await.unwrap_or_default();
        panic!("recent events on {address} returned {status}: {body}");
    }
    let page: Value = recent.json().await.expect("recent events JSON");
    let live_cursor = page["live_cursor"]
        .as_str()
        .expect("recent events live_cursor")
        .to_owned();

    let stream_url =
        format!("http://{address}/api/v1/human/stream?view=metadata&limit=10&cursor={live_cursor}");
    let response = send_owned_retry("SSE request", || {
        http.get(&stream_url)
            .bearer_auth(token)
            .header("x-aiguard-context", &context)
    })
    .await
    .expect("SSE request");
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        let body = response.text().await.unwrap_or_default();
        panic!("SSE stream on {address} returned {status}: {body}");
    }
    assert!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"))
    );
    (response, context)
}

/// Owned metadata streams emit no initial replay event when quiet; verify the
/// connection remains open rather than closing prematurely or failing.
async fn assert_sse_live(response: &mut reqwest::Response, label: &str) -> Result<(), String> {
    match tokio::time::timeout(Duration::from_millis(300), response.chunk()).await {
        Err(_) => Ok(()),
        Ok(Ok(Some(chunk))) => {
            let text = String::from_utf8_lossy(&chunk);
            if text.contains("event: error") {
                Err(format!("{label} SSE emitted an error event: {text:?}"))
            } else {
                Ok(())
            }
        }
        Ok(Ok(None)) => Err(format!("{label} SSE stream closed prematurely")),
        Ok(Err(error)) => Err(format!("{label} SSE stream errored: {error}")),
    }
}

/// Trigger a real audited owned integrity read on the gateway, advancing the
/// durable Store15 event chain and returning the new event count.
async fn append_event(
    http: &reqwest::Client,
    address: SocketAddr,
    token: &str,
    context: &str,
) -> Result<u64, String> {
    let url = format!("http://{address}/api/v1/human/admin/integrity");
    let response = send_owned_retry("integrity audit call", || {
        http.get(&url)
            .bearer_auth(token)
            .header("x-aiguard-context", context)
    })
    .await?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(format!("integrity audit call returned {status}: {body}"));
    }
    let body: Value = response
        .json()
        .await
        .map_err(|error| format!("integrity JSON failed: {error}"))?;
    if body["valid"] != true {
        return Err(format!("integrity reported invalid chain: {body}"));
    }
    body["event_count"]
        .as_u64()
        .ok_or_else(|| format!("integrity missing event_count: {body}"))
}

fn signal_child(child: &Child, signal: libc::c_int) -> Result<(), String> {
    let pid = child.id().ok_or_else(|| "child has no pid".to_owned())?;
    let pid = i32::try_from(pid).map_err(|_| "child pid is out of range".to_owned())?;
    // SAFETY: the child handle owns this live process and is reaped before it is dropped.
    let result = unsafe { libc::kill(pid, signal) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

async fn await_bounded(
    service: &mut Service,
    label: &str,
    signal_at: tokio::time::Instant,
    max: Duration,
) -> Result<(), String> {
    let deadline = signal_at + max;
    match tokio::time::timeout_at(deadline, service.child.wait()).await {
        Ok(Ok(status)) if status.success() => {
            let elapsed = signal_at.elapsed();
            println!("{label} signal-to-exit: {} ms", elapsed.as_millis());
            if elapsed <= max {
                Ok(())
            } else {
                Err(format!(
                    "{label} exited after {elapsed:?}, beyond the {max:?} signal-to-exit limit"
                ))
            }
        }
        Ok(Ok(status)) => Err(format!("{label} exited with {status}")),
        Ok(Err(error)) => Err(format!("{label} wait failed: {error}")),
        Err(_) => {
            let cleanup = async {
                service.child.start_kill().map_err(|e| e.to_string())?;
                tokio::time::timeout(Duration::from_secs(2), service.child.wait())
                    .await
                    .map_err(|_| "forced child cleanup timed out".to_owned())?
                    .map_err(|e| e.to_string())?;
                Ok::<(), String>(())
            }
            .await;
            Err(format!(
                "{label} did not exit within {max:?} from SIGTERM; elapsed={} ms; targeted kill cleanup: {cleanup:?}",
                signal_at.elapsed().as_millis()
            ))
        }
    }
}

#[tokio::test]
async fn gateway_and_dashboard_drain_open_sse_then_exit_within_eight_seconds() {
    let dir = support::private_tempdir();
    let http = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let (mut gateway, token) = start_gateway(&dir).await;
    let mut dashboard = start_dashboard(&dir, gateway.address).await;
    readiness(&http, gateway.address)
        .await
        .expect("gateway readiness");
    readiness(&http, dashboard.address)
        .await
        .expect("dashboard readiness");

    let (mut gateway_stream, gateway_context) = open_sse(&http, gateway.address, &token).await;
    let (mut dashboard_stream, _dashboard_context) =
        open_sse(&http, dashboard.address, &token).await;
    // Owned streams emit no initial replay event when quiet; verify both stay open.
    for (label, response) in [
        ("gateway", &mut gateway_stream),
        ("dashboard", &mut dashboard_stream),
    ] {
        assert_sse_live(response, label)
            .await
            .unwrap_or_else(|error| panic!("{error}"));
    }

    let mut failures = Vec::new();
    let initial_count = match append_event(&http, gateway.address, &token, &gateway_context).await {
        Ok(count) => count,
        Err(error) => {
            failures.push(format!("initial audited call: {error}"));
            0
        }
    };
    tokio::time::sleep(Duration::from_secs(6)).await;
    for (label, service) in [("gateway", &mut gateway), ("dashboard", &mut dashboard)] {
        if let Err(error) = readiness(&http, service.address).await {
            failures.push(format!("{label} was not healthy before SIGTERM: {error}"));
        }
        match service.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => failures.push(format!(
                "{label} exited before SIGTERM after the 6s pre-signal phase: {status}"
            )),
            Err(error) => failures.push(format!("{label} liveness check failed: {error}")),
        }
    }
    match append_event(&http, gateway.address, &token, &gateway_context).await {
        Ok(after) if after > initial_count => {}
        Ok(after) => failures.push(format!(
            "audited integrity call did not advance Store15 chain: {initial_count} -> {after}"
        )),
        Err(error) => failures.push(format!("prepare dashboard drain event: {error}")),
    }
    if let Err(error) = assert_sse_live(&mut gateway_stream, "direct gateway").await {
        failures.push(error);
    }
    if let Err(error) = assert_sse_live(&mut dashboard_stream, "dashboard").await {
        failures.push(error);
    }
    let dashboard_signal_at = tokio::time::Instant::now();
    if let Err(error) = signal_child(&dashboard.child, libc::SIGTERM) {
        failures.push(format!("dashboard SIGTERM: {error}"));
    }
    if let Err(error) = await_bounded(
        &mut dashboard,
        "dashboard",
        dashboard_signal_at,
        Duration::from_secs(8),
    )
    .await
    {
        failures.push(error);
    }

    let (mut final_stream, final_context) = open_sse(&http, gateway.address, &token).await;
    if let Err(error) = append_event(&http, gateway.address, &token, &final_context).await {
        failures.push(format!("prepare gateway drain event: {error}"));
    }
    if let Err(error) = assert_sse_live(&mut final_stream, "final gateway").await {
        failures.push(error);
    }
    let gateway_signal_at = tokio::time::Instant::now();
    if let Err(error) = signal_child(&gateway.child, libc::SIGTERM) {
        failures.push(format!("gateway SIGTERM: {error}"));
    }
    if let Err(error) = await_bounded(
        &mut gateway,
        "gateway",
        gateway_signal_at,
        Duration::from_secs(8),
    )
    .await
    {
        failures.push(error);
    }
    drop((gateway_stream, dashboard_stream, final_stream));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn gateway_and_dashboard_without_streams_exit_promptly_after_sigterm() {
    let dir = support::private_tempdir();
    let http = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let (mut gateway, _token) = start_gateway(&dir).await;
    let mut dashboard = start_dashboard(&dir, gateway.address).await;
    readiness(&http, gateway.address)
        .await
        .expect("gateway readiness");
    readiness(&http, dashboard.address)
        .await
        .expect("dashboard readiness");

    let mut failures = Vec::new();
    let dashboard_signal_at = tokio::time::Instant::now();
    if let Err(error) = signal_child(&dashboard.child, libc::SIGTERM) {
        failures.push(format!("dashboard SIGTERM: {error}"));
    }
    let gateway_signal_at = tokio::time::Instant::now();
    if let Err(error) = signal_child(&gateway.child, libc::SIGINT) {
        failures.push(format!("gateway SIGINT: {error}"));
    }
    for (label, service, signal_at) in [
        ("dashboard", &mut dashboard, dashboard_signal_at),
        ("gateway", &mut gateway, gateway_signal_at),
    ] {
        if let Err(error) = await_bounded(service, label, signal_at, Duration::from_secs(3)).await {
            failures.push(error);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
