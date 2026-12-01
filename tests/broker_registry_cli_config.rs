//! Real CLI/configuration boundaries. No worker, provider or container runtime.
mod support;
use agentsandbox::{
    audit::{AuditCapacityV1, WorkloadAuditPolicyV1},
    policy::Policy,
};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
};

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn workload() -> WorkloadAuditPolicyV1 {
    WorkloadAuditPolicyV1 {
        version: 1,
        tenant: AuditCapacityV1 {
            events: 16,
            bytes: 67108864,
        },
        principal: AuditCapacityV1 {
            events: 4,
            bytes: 16777216,
        },
    }
}
fn command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command
        .env_clear()
        .env("TMPDIR", root)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}
async fn finish(mut child: Child) -> std::process::Output {
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let drain = async move {
        let mut out = Vec::new();
        let mut err = Vec::new();
        tokio::join!(
            async {
                stdout.take(65536).read_to_end(&mut out).await.unwrap();
            },
            async {
                stderr.take(65536).read_to_end(&mut err).await.unwrap();
            }
        );
        (out, err)
    };
    match tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(child.wait(), drain)
    })
    .await
    {
        Ok((status, (stdout, stderr))) => std::process::Output {
            status: status.unwrap(),
            stdout,
            stderr,
        },
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            panic!("owned CLI fixture exceeded its wall guard");
        }
    }
}

#[tokio::test]
async fn invalid_later_workload_policy_creates_no_database_or_backup_directory() {
    let directory = support::private_tempdir();
    let root = directory.path();
    let credentials = root.join("credentials");
    std::fs::create_dir(&credentials).unwrap();
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, token) in [
        ("runner-a", "a"),
        ("viewer-a", "b"),
        ("runner-b", "c"),
        ("viewer-b", "d"),
    ] {
        write(&credentials.join(name), token.repeat(48));
    }
    let good = workload();
    let mut bad = good.clone();
    bad.tenant.events = 41;
    let a = root.join("a.sqlite");
    let b = root.join("b.sqlite");
    let backups = root.join("backups");
    let registry = root.join("tenants.json");
    let decisions = root.join("decisions.json");
    write(&registry,serde_json::to_vec(&json!({"version":1,"tenants":[
        {"tenant_id":"tenant-a","data":a,"runner_token_file":credentials.join("runner-a"),"viewer_token_file":credentials.join("viewer-a"),"workload_audit_policy":good},
        {"tenant_id":"tenant-b","data":b,"runner_token_file":credentials.join("runner-b"),"viewer_token_file":credentials.join("viewer-b"),"workload_audit_policy":bad}
    ]})).unwrap());
    write(&decisions, serde_json::to_vec(&Policy::default()).unwrap());
    let mut gateway = command(root);
    gateway
        .args([
            "gateway",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "legacy",
            "--max-events",
            "64",
            "--tenants-file",
        ])
        .arg(&registry)
        .arg("--initialize-supervised-stores")
        .arg(&backups)
        .arg("--policy")
        .arg(&decisions);
    let output = finish(gateway.spawn().unwrap()).await;
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(
        stderr.contains("workload audit policy must preserve"),
        "{stderr}"
    );
    assert!(!a.exists() && !b.exists() && !backups.exists());
    for token in ["a", "b", "c", "d"] {
        assert!(!stderr.contains(&token.repeat(48)));
    }
}

#[tokio::test]
async fn invalid_local_worker_configuration_is_refused_before_preparing_backups() {
    let directory = support::private_tempdir();
    let root = directory.path().canonicalize().unwrap();
    let decisions = root.join("decisions.json");
    let data = root.join("local.sqlite");
    let manifest = root.join("missing-manifest.json");
    let registry = root.join("tenants.json");
    let mut quota = serde_json::to_value(agentsandbox::control::QuotaPolicyV1::default()).unwrap();
    quota["max_active_workers"] = json!(101);
    write(
        &registry,
        serde_json::to_vec(&json!({
            "version": 1,
            "tenants": [
                {
                    "tenant_id": "local",
                    "data": data,
                    "worker_quota": quota
                }
            ]
        }))
        .unwrap(),
    );
    write(&decisions, serde_json::to_vec(&Policy::default()).unwrap());
    let mut gateway = command(&root);
    gateway
        .args([
            "gateway",
            "--listen",
            "127.0.0.1:0",
            "--human-source-mode",
            "owned_sources",
            "--tenants-file",
        ])
        .arg(&registry)
        .arg("--human-sources-manifest")
        .arg(&manifest)
        .args(["--human-control-config-revision", "1"])
        .arg("--policy")
        .arg(&decisions);
    let output = finish(gateway.spawn().unwrap()).await;
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(stderr.contains("Quota workers invalide"), "{stderr}");
    assert!(!data.exists() && !manifest.exists());
}
