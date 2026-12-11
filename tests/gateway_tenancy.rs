//! Real HTTP and process-restart evidence for the V1 native owned gateway.
//! Exercises `agentsandbox human-sources initialize-native`, `agentsandbox gateway
//! --human-source-mode owned_sources`, nominative operator isolation, header
//! spoofing resistance, and real SIGKILL + restart WAL durability.
mod support;

use reqwest::StatusCode;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{Child, ChildStdout, Command},
};

struct NativeInstallation {
    tenants_file: PathBuf,
    manifest: PathBuf,
    revision: String,
    operator_token: String,
}

struct Gateway {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    base: String,
}

async fn init_native(root: &Path, dir_name: &str, tenant_id: &str) -> NativeInstallation {
    let output_dir = root.join(dir_name);
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", root)
            .args([
                "human-sources",
                "initialize-native",
                "--tenant-id",
                tenant_id,
                "--initial-operator-name",
                &format!("Operator {tenant_id}"),
                "--initial-operator-organization",
                &format!("org-{tenant_id}"),
                "--output-dir",
            ])
            .arg(&output_dir)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("initialize-native timed out")
    .expect("spawn initialize-native");
    assert!(
        output.status.success(),
        "initialize-native failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    let credential_file = doc["initial_operator"]["credential_file"].as_str().unwrap();
    let operator_token = std::fs::read_to_string(credential_file)
        .unwrap()
        .trim()
        .to_owned();
    NativeInstallation {
        tenants_file: PathBuf::from(doc["tenants_file"].as_str().unwrap()),
        manifest: PathBuf::from(doc["human_sources_manifest"].as_str().unwrap()),
        revision: doc["human_control_config_revision"]
            .as_u64()
            .unwrap()
            .to_string(),
        operator_token,
    }
}

async fn start_owned(installation: &NativeInstallation, root: &Path) -> Gateway {
    let policy_copy = root.join("default-policy.json");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.json"),
        &policy_copy,
    )
    .expect("copy default policy to local private dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&policy_copy, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 copied policy");
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .env_clear()
        .env("TMPDIR", root)
        .current_dir(root)
        .args([
            "gateway",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "owned_sources",
            "--tenants-file",
        ])
        .arg(&installation.tenants_file)
        .arg("--human-sources-manifest")
        .arg(&installation.manifest)
        .args(["--human-control-config-revision", &installation.revision])
        .arg("--policy")
        .arg(&policy_copy)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let received = tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(received > 0, "gateway did not report readiness");
    let address = serde_json::from_str::<serde_json::Value>(&line)
        .ok()
        .filter(|v| v.get("message").and_then(|m| m.as_str()) == Some("service.started"))
        .and_then(|v| v.get("listen").and_then(|l| l.as_str()).map(str::to_owned))
        .or_else(|| {
            line.strip_prefix("Gateway ")
                .and_then(|line| line.split_whitespace().next())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("gateway did not start successfully: {line}"));
    let address: std::net::SocketAddr = address.parse().unwrap();
    assert!(address.ip().is_loopback());
    Gateway {
        child,
        _stdout: stdout,
        base: format!("http://{address}"),
    }
}

#[tokio::test]
async fn owned_gateway_refuses_legacy_mode_and_isolates_tenant_across_sigkill_restart() {
    let dir = support::private_tempdir();
    let root = dir.path().canonicalize().unwrap();

    // 1. Legacy mode is explicitly refused by the V1 binary before touching files.
    let mut legacy = Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .env_clear()
        .env("TMPDIR", &root)
        .current_dir(&root)
        .args([
            "gateway",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "legacy",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut legacy_err = Vec::new();
    legacy
        .stderr
        .take()
        .unwrap()
        .take(32 * 1024)
        .read_to_end(&mut legacy_err)
        .await
        .unwrap();
    let legacy_status = tokio::time::timeout(Duration::from_secs(10), legacy.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(!legacy_status.success());
    let legacy_text = String::from_utf8_lossy(&legacy_err);
    assert!(
        legacy_text.contains("--human-source-mode legacy is removed"),
        "expected explicit legacy refusal, got: {legacy_text}"
    );

    // 2. Two independent native owned installations have disjoint credentials and chains.
    let tenant_a = init_native(&root, "tenant-a", "tenant-a").await;
    let tenant_b = init_native(&root, "tenant-b", "tenant-b").await;
    let mut gw_a = start_owned(&tenant_a, &root).await;
    let mut gw_b = start_owned(&tenant_b, &root).await;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .unwrap();

    // Identity resolves strictly from the authenticated nominative credential;
    // forbidden tenant/role override headers are rejected fail-closed with 400.
    let spoofed_header_resp = http
        .get(format!("{}/api/v1/human/identity", gw_a.base))
        .header("x-tenant-id", "tenant-b")
        .bearer_auth(&tenant_a.operator_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoofed_header_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "x-tenant-id header must be rejected fail-closed 400"
    );
    // RT-02: Unexpected query-string tenant override parameters are rejected fail-closed 400.
    let spoofed_query_resp = http
        .get(format!(
            "{}/api/v1/human/identity?tenant_id=tenant-b",
            gw_a.base
        ))
        .bearer_auth(&tenant_a.operator_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoofed_query_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "unexpected ?tenant_id query parameter must be rejected fail-closed 400"
    );
    let id_a: Value = http
        .get(format!("{}/api/v1/human/identity", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_ctx_a = id_a["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ctx| ctx["mode"] == "administration")
        .expect("admin context for tenant-a")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(id_a["contexts"][0]["tenant_id"], "tenant-a");

    let id_b: Value = http
        .get(format!("{}/api/v1/human/identity", gw_b.base))
        .bearer_auth(&tenant_b.operator_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(id_b["contexts"][0]["tenant_id"], "tenant-b");

    // Cross-tenant and unauthenticated credentials are refused with 401.
    for (base, bad_token) in [
        (&gw_a.base, tenant_b.operator_token.as_str()),
        (&gw_b.base, tenant_a.operator_token.as_str()),
        (
            &gw_a.base,
            "unregistered-operator-credential-0000000000000000",
        ),
    ] {
        let res = http
            .get(format!("{base}/api/v1/human/identity"))
            .bearer_auth(bad_token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // Legacy shared-token routes are closed on the V1 owned gateway.
    let legacy_route = http
        .get(format!("{}/api/v1/events", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .send()
        .await
        .unwrap();
    assert!(
        matches!(
            legacy_route.status(),
            StatusCode::UNAUTHORIZED
                | StatusCode::FORBIDDEN
                | StatusCode::NOT_FOUND
                | StatusCode::SERVICE_UNAVAILABLE
        ),
        "legacy /api/v1/events must not serve owned credentials: {}",
        legacy_route.status()
    );

    // Perform an audited owned resource read on tenant-a, then check integrity.
    let resources_before: Value = http
        .get(format!("{}/api/v1/human/resources", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .header("x-aiguard-context", &admin_ctx_a)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resources_before["context_id"], admin_ctx_a);
    assert!(
        resources_before["read_receipt"]["audit_event_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    let integrity_before: Value = http
        .get(format!("{}/api/v1/human/admin/integrity", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .header("x-aiguard-context", &admin_ctx_a)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(integrity_before["tenant_id"], "tenant-a");
    assert_eq!(integrity_before["valid"], true);
    let before_count = integrity_before["event_count"].as_u64().unwrap();
    assert!(before_count >= 2);

    // 3. SIGKILL gw_a and reopen cold on the same native closure to verify WAL durability.
    gw_a.child.kill().await.unwrap();
    drop(gw_a);
    let mut gw_a = start_owned(&tenant_a, &root).await;

    let id_a_reopened: Value = http
        .get(format!("{}/api/v1/human/identity", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let reopened_admin_ctx = id_a_reopened["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ctx| ctx["mode"] == "administration")
        .expect("admin context after restart")["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let resources_after: Value = http
        .get(format!("{}/api/v1/human/resources", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .header("x-aiguard-context", &reopened_admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resources_after["context_id"], reopened_admin_ctx);

    let integrity_after: Value = http
        .get(format!("{}/api/v1/human/admin/integrity", gw_a.base))
        .bearer_auth(&tenant_a.operator_token)
        .header("x-aiguard-context", &reopened_admin_ctx)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(integrity_after["tenant_id"], "tenant-a");
    assert_eq!(integrity_after["valid"], true);
    assert!(
        integrity_after["event_count"].as_u64().unwrap() > before_count,
        "reopened owned gateway must preserve pre-crash chain and advance monotonically"
    );

    gw_a.child.kill().await.unwrap();
    gw_b.child.kill().await.unwrap();
}
