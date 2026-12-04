//! Operator commands `agentsandbox audit-retention` and `agentsandbox audit-backup`,
//! driven through the real binary on a native V1 owned Store15 installation prepared
//! by `agentsandbox setup prepare`.
mod support;

use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

const TENANT: &str = "tenant-a";
const ISSUER: &str = "http://keycloak.ai-guard.test:18080/realms/ai-guard-demo";

fn native_v2_manifest() -> Value {
    json!({
        "version": 2,
        "gateway": {
            "version": 1,
            "provider_label": "Explicit demo",
            "web_origin": "http://127.0.0.1:18100",
            "provider": {
                "version": 1,
                "issuer": ISSUER,
                "web_client_id": "web-public",
                "cli_client_id": "cli-public",
                "api_audience": "api-resource",
                "authorization_endpoint": format!("{ISSUER}/protocol/openid-connect/auth"),
                "token_endpoint": format!("{ISSUER}/protocol/openid-connect/token"),
                "jwks_uri": format!("{ISSUER}/protocol/openid-connect/certs"),
                "web_redirect_uri": "http://127.0.0.1:18100/auth/oidc/callback",
                "cli_callback_path": "/oidc/callback",
                "transport": {"kind": "isolated_demo_http", "exact_issuer": ISSUER}
            },
            "mapping": {"revision": "demo-1", "default_capabilities": ["read_metadata"], "rules": []}
        },
        "authentication_policy": {
            "max_records": 1000,
            "max_serialized_bytes": 1_048_576,
            "approved_clients": [
                {"issuer": ISSUER, "client_id": "web-public"},
                {"issuer": ISSUER, "client_id": "cli-public"}
            ]
        },
        "capacity_plan": {
            "version": 1,
            "unscoped": {"max_records": 20, "max_serialized_bytes": 65_536},
            "tenants": [
                {"tenant_id": TENANT, "capacity": {"max_records": 400, "max_serialized_bytes": 393_216}}
            ]
        },
        "tenants": [
            {
                "tenant_id": TENANT,
                "organization_id": "organization-a",
                "identities": [
                    {
                        "principal": {"kind": "human_oidc", "issuer": ISSUER, "subject": "stable-a"},
                        "display_name": "admin",
                        "capabilities": ["read_metadata", "read_content"]
                    }
                ]
            }
        ]
    })
}

fn prepare_native_installation(root: &Path) -> PathBuf {
    let dest = root.join("native-install");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_agentsandbox"))
        .args(["setup", "prepare", "--input", "-", "--output-dir"])
        .arg(&dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("setup prepare starts");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&native_v2_manifest()).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "setup prepare failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    dest
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

async fn run_cli(subcommand: &str, args: &[&OsStr]) -> Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command.arg(subcommand).args(args).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(120), command.output())
        .await
        .expect("cli command finishes")
        .expect("cli command starts")
}

fn document(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "one JSON document expected ({error}); stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn os(value: &str) -> &OsStr {
    OsStr::new(value)
}

fn audit_positions(install: &Path) -> Vec<(i64, String, String)> {
    let database = install.join("tenants").join(TENANT).join("audit.sqlite");
    let connection = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let mut statement = connection
        .prepare("SELECT seq, kind, hash FROM events ORDER BY seq")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn check_documented_opening(install: &Path, before: &[(i64, String, String)], instruction: &str) {
    let after = audit_positions(install);
    let suffix = after
        .strip_prefix(before)
        .expect("existing events are preserved");
    let [(_, kind, _)] = suffix else {
        panic!("one new audit event per native opening, found {suffix:?}");
    };
    assert_eq!(kind, "control.review_authority.incarnation");
    for guide in [
        include_str!("../docs/setup/audit-retention/README.md"),
        include_str!("../docs/setup/audit-retention/README.fr.md"),
    ] {
        let line = guide
            .lines()
            .find(|line| line.starts_with(instruction))
            .expect(instruction);
        assert!(
            line.contains(kind.as_str()),
            "the operator instruction must identify the event written on opening: {line}"
        );
    }
}

#[tokio::test]
async fn native_owned_backup_export_verify_and_plan_through_the_binary() {
    let dir = support::private_tempdir();
    let install = prepare_native_installation(dir.path());
    let manifest = install.join("closure").join("manifest.json");
    let tenants = install.join("tenants.json");
    let oidc = install.join("oidc.json");

    let backup_dir = dir.path().join("backup-1");
    let unattested = run_cli(
        "audit-backup",
        &[
            os("create"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--backup-dir"),
            backup_dir.as_os_str(),
        ],
    )
    .await;
    assert_eq!(unattested.status.code(), Some(2));
    assert_eq!(
        document(&unattested)["code"],
        "control_stop_attestation_required"
    );
    assert!(
        !backup_dir.exists(),
        "a refused backup creates no directory"
    );

    let created = run_cli(
        "audit-backup",
        &[
            os("create"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--backup-dir"),
            backup_dir.as_os_str(),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let created = document(&created);
    assert_eq!(created["format"], "ai-guard.audit.backup-command.v1");
    assert_eq!(created["manifest"]["store_format"], 15);
    assert_eq!(created["manifest"]["tenant_id"], TENANT);

    let verified_backup = run_cli(
        "audit-backup",
        &[
            os("verify"),
            os("--tenant-id"),
            os(TENANT),
            os("--backup-dir"),
            backup_dir.as_os_str(),
        ],
    )
    .await;
    assert_eq!(
        verified_backup.status.code(),
        Some(0),
        "{verified_backup:?}"
    );
    assert_eq!(document(&verified_backup)["verdict"], "verified");

    let wrong_tenant_backup = run_cli(
        "audit-backup",
        &[
            os("verify"),
            os("--tenant-id"),
            os("tenant-b"),
            os("--backup-dir"),
            backup_dir.as_os_str(),
        ],
    )
    .await;
    assert_eq!(wrong_tenant_backup.status.code(), Some(2));
    assert_eq!(
        document(&wrong_tenant_backup)["failure"]["code"],
        "backup_tenant_mismatch"
    );

    let export_dir = dir.path().join("export-1");
    let exported = run_cli(
        "audit-retention",
        &[
            os("export"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--archive-dir"),
            export_dir.as_os_str(),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert_eq!(exported.status.code(), Some(0), "{exported:?}");
    assert_eq!(document(&exported)["archive"]["purpose"], "export");

    let before_verify = audit_positions(&install);
    let verified_export = run_cli(
        "audit-retention",
        &[
            os("verify"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--archive-dir"),
            export_dir.as_os_str(),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert_eq!(
        verified_export.status.code(),
        Some(0),
        "{verified_export:?}"
    );
    let verified_export = document(&verified_export);
    assert_eq!(verified_export["verdict"], "verified");
    assert_eq!(verified_export["exports_verified"], 1);
    check_documented_opening(&install, &before_verify, "`verify` ");

    // Tampering with the exported events fails verification with exit code 2.
    let records = export_dir.join("events.jsonl");
    let mut tampered = fs::read(&records).unwrap();
    tampered.push(b' ');
    fs::write(&records, tampered).unwrap();
    let tampered_verify = run_cli(
        "audit-retention",
        &[
            os("verify"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--archive-dir"),
            export_dir.as_os_str(),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert_eq!(tampered_verify.status.code(), Some(2));
    assert_eq!(document(&tampered_verify)["verdict"], "refused");

    let policy = dir.path().join("policy.json");
    private_file(
        &policy,
        br#"{"version":1,"min_age_seconds":86400,"keep_recent_events":1,"max_segment_events":1000,"classes":["ordinary","human_read"]}"#,
    );
    let before_plan = audit_positions(&install);
    let planned = run_cli(
        "audit-retention",
        &[
            os("plan"),
            os("--tenant-id"),
            os(TENANT),
            os("--human-sources-manifest"),
            manifest.as_os_str(),
            os("--tenants-file"),
            tenants.as_os_str(),
            os("--human-control-config-revision"),
            os("1"),
            os("--oidc-config"),
            oidc.as_os_str(),
            os("--human-oidc-mapping-revision"),
            os("1"),
            os("--policy"),
            policy.as_os_str(),
            os("--without-signed-checkpoints"),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert_eq!(planned.status.code(), Some(2), "{planned:?}");
    assert_eq!(document(&planned)["code"], "nothing_to_reclaim");
    check_documented_opening(&install, &before_plan, "2. **Plan");
}

#[tokio::test]
async fn legacy_retention_install_and_data_flag_are_rejected_by_the_binary() {
    let install = run_cli(
        "audit-retention",
        &[
            os("install"),
            os("--tenant-id"),
            os(TENANT),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert!(!install.status.success());

    let legacy_data = run_cli(
        "audit-retention",
        &[
            os("verify"),
            os("--data"),
            os("/tmp/nonexistent.sqlite"),
            os("--tenant-id"),
            os(TENANT),
            os("--confirm-control-stopped"),
        ],
    )
    .await;
    assert!(!legacy_data.status.success());
}
