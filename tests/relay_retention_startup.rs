//! Operator configuration of relay retention through the real V1 owned gateway
//! binary: registry field, validation, refusal before touching any store, and
//! rejection of removed legacy flags.
mod support;

use agentsandbox::relay::{RelayCapacityV1, RelayRetentionPolicyV1};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};

const EVENTS: u64 = 20_000;

fn private_write(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn tightened() -> RelayRetentionPolicyV1 {
    let policy = RelayRetentionPolicyV1 {
        sender: RelayCapacityV1 {
            messages: 10,
            bytes: 1_048_576,
        },
        grant: RelayCapacityV1 {
            messages: 5,
            bytes: 524_288,
        },
        automatic_prune_batch: 4,
        ..RelayRetentionPolicyV1::default()
    };
    policy.validate().unwrap();
    policy
}

/// Empty child environment: no inherited provider or decision-engine setting.
fn gateway(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command
        .env_clear()
        .env("TMPDIR", root)
        .current_dir(root)
        .args(["gateway", "--listen", "127.0.0.1:0", "--max-events"])
        .arg(EVENTS.to_string())
        .arg("--policy")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.json"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn exit_of(mut command: Command) -> (std::process::ExitStatus, String) {
    let mut child = command.spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let drain = async move {
        let mut bytes = Vec::new();
        stderr
            .take(64 * 1024)
            .read_to_end(&mut bytes)
            .await
            .unwrap();
        bytes
    };
    match tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(child.wait(), drain)
    })
    .await
    {
        Ok((status, stderr)) => (status.unwrap(), String::from_utf8(stderr).unwrap()),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            panic!("the gateway kept running although its configuration had to be refused");
        }
    }
}

#[tokio::test]
async fn refused_retention_configuration_stops_the_gateway_before_any_store_exists() {
    let files = support::private_tempdir();
    let root = files.path().canonicalize().unwrap();
    let data = root.join("never-created.sqlite");
    let missing_manifest = root.join("missing-manifest.json");
    let owned = |registry_file: &Path| {
        let mut command = gateway(&root);
        command
            .args(["--human-source-mode", "owned_sources", "--tenants-file"])
            .arg(registry_file)
            .arg("--human-sources-manifest")
            .arg(&missing_manifest)
            .args(["--human-control-config-revision", "1"]);
        command
    };

    // One sender able to exhaust the tenant: refused by the prevalidation.
    let mut unfair = tightened();
    unfair.sender.messages = 513;
    assert!(unfair.validate().is_err());
    let unfair_registry = root.join("unfair-tenants.json");
    private_write(
        &unfair_registry,
        json!({
            "version": 1,
            "tenants": [{
                "tenant_id": "local",
                "data": data,
                "relay_retention_policy": unfair,
            }]
        })
        .to_string(),
    );
    let (status, stderr) = exit_of(owned(&unfair_registry)).await;
    assert!(!status.success(), "an unfair policy started the gateway");
    assert!(
        stderr.contains("two full sender shares"),
        "the refusal does not name the violated bound: {stderr}"
    );
    assert!(!data.exists(), "an invalid policy created the database");

    // A tenant registry file readable by others is not a private operator file.
    let exposed_registry = root.join("exposed-tenants.json");
    std::fs::write(
        &exposed_registry,
        json!({
            "version": 1,
            "tenants": [{
                "tenant_id": "local",
                "data": data,
                "relay_retention_policy": tightened(),
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&exposed_registry, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (status, stderr) = exit_of(owned(&exposed_registry)).await;
    assert!(
        !status.success(),
        "a registry file readable by others was accepted"
    );
    assert!(
        stderr.contains("Owned human tenant configuration invalid")
            && !stderr.contains("Owned human startup refused"),
        "expected refusal in load_owned_tenants before manifest open, got: {stderr}"
    );
    assert!(!data.exists());

    // A closed contract: an unknown field is refused, not ignored.
    let mut unknown = serde_json::to_value(tightened()).unwrap();
    unknown["burst"] = json!(1);
    let unknown_registry = root.join("unknown-tenants.json");
    private_write(
        &unknown_registry,
        json!({
            "version": 1,
            "tenants": [{
                "tenant_id": "local",
                "data": data,
                "relay_retention_policy": unknown,
            }]
        })
        .to_string(),
    );
    let (status, stderr) = exit_of(owned(&unknown_registry)).await;
    assert!(!status.success(), "an unknown retention field was ignored");
    assert!(
        stderr.contains("Owned human tenant configuration invalid")
            && !stderr.contains("Owned human startup refused"),
        "expected refusal in load_owned_tenants before manifest open, got: {stderr}"
    );
    assert!(!data.exists());

    // Legacy local option `--relay-retention-file` is removed in V1.
    let valid_file = root.join("valid.json");
    private_write(&valid_file, serde_json::to_vec(&tightened()).unwrap());
    let mut command = gateway(&root);
    command.arg("--relay-retention-file").arg(&valid_file);
    let (status, stderr) = exit_of(command).await;
    assert!(!status.success());
    assert!(
        stderr.contains("--relay-retention-file"),
        "removed flag must be rejected by the parser: {stderr}"
    );

    // In an owned registry, an invalid policy of a later tenant leaves no earlier
    // tenant database behind.
    let registry = root.join("tenants.json");
    let tenants = vec![
        json!({
            "tenant_id": "tenant-a",
            "data": root.join("tenant-a.sqlite"),
            "relay_retention_policy": tightened(),
        }),
        json!({
            "tenant_id": "tenant-b",
            "data": root.join("tenant-b.sqlite"),
            "relay_retention_policy": unfair,
        }),
    ];
    private_write(
        &registry,
        json!({"version": 1, "tenants": tenants}).to_string(),
    );
    let (status, stderr) = exit_of(owned(&registry)).await;
    assert!(
        !status.success(),
        "an invalid policy of tenant B started the gateway"
    );
    assert!(
        stderr.contains("two full sender shares"),
        "startup did not reach tenant B's policy validation: {stderr}"
    );
    for tenant in ["tenant-a", "tenant-b"] {
        assert!(
            !root.join(format!("{tenant}.sqlite")).exists(),
            "an invalid policy of tenant B created the database of {tenant}"
        );
    }
}
