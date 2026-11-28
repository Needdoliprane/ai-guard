#![cfg(unix)]

use agentsandbox::{audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG, policy::Policy};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{self, AsyncBufReadExt, BufReader},
    process::{Child, Command},
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

const TENANT: &str = "tenant-a";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    version: u32,
    state: String,
    tenant_id: String,
    tenants_file: PathBuf,
    human_sources_manifest: PathBuf,
    human_credentials_envelope: PathBuf,
    human_control_config_revision: u64,
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command.env_clear().stdin(Stdio::null()).kill_on_drop(true);
    command
}

async fn run(command: &mut Command, step: &str) -> Result<Vec<u8>> {
    let output = timeout(Duration::from_secs(40), command.output())
        .await
        .with_context(|| format!("{step} timed out"))?
        .with_context(|| format!("start {step}"))?;
    ensure!(
        output.status.success(),
        "{step} exited with {}",
        output.status
    );
    Ok(output.stdout)
}

fn private_json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    Ok(())
}

struct Gateway {
    child: Child,
    drain: JoinHandle<std::io::Result<u64>>,
    origin: String,
}

impl Gateway {
    async fn start(installation: &Installation, policy: &Path) -> Result<Self> {
        let mut child = cli()
            .args([
                "gateway",
                "--listen",
                "127.0.0.1:0",
                "--human-source-mode",
                "owned_sources",
                "--jev-backend",
                "rust-rules",
                "--max-events",
                DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG,
            ])
            .arg("--tenants-file")
            .arg(&installation.tenants_file)
            .arg("--human-sources-manifest")
            .arg(&installation.human_sources_manifest)
            .arg("--human-credentials-envelope")
            .arg(&installation.human_credentials_envelope)
            .arg("--human-control-config-revision")
            .arg(installation.human_control_config_revision.to_string())
            .arg("--policy")
            .arg(policy)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn owned gateway")?;
        let mut lines =
            BufReader::new(child.stderr.take().context("gateway stderr absent")?).lines();
        let address = timeout(Duration::from_secs(30), async {
            while let Some(line) = lines.next_line().await? {
                if let Some(address) = line
                    .strip_prefix("Gateway ")
                    .and_then(|tail| tail.split_whitespace().next())
                {
                    return Ok::<_, anyhow::Error>(address.parse::<SocketAddr>()?);
                }
            }
            anyhow::bail!("gateway exited before reporting its listener");
        })
        .await
        .context("wait for owned gateway listener")??;
        ensure!(address.ip().is_loopback() && address.port() != 0);
        let origin = format!("http://{address}");
        let drain =
            tokio::spawn(async move { io::copy(&mut lines.into_inner(), &mut io::sink()).await });
        let health = format!("{origin}/healthz");
        run(
            cli().args(["healthcheck", "--url", &health]),
            "gateway health check",
        )
        .await?;
        Ok(Self {
            child,
            drain,
            origin,
        })
    }

    async fn stop(mut self) -> Result<()> {
        let pid = libc::pid_t::try_from(self.child.id().context("missing gateway PID")?)?;
        // SAFETY: The live unreaped child handle owns the positive PID we send to.
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            return Err(std::io::Error::last_os_error()).context("signal gateway child");
        }
        let status = timeout(Duration::from_secs(30), self.child.wait())
            .await
            .context("gateway did not stop")??;
        ensure!(status.success(), "gateway exited with {status}");
        timeout(Duration::from_secs(3), self.drain)
            .await
            .context("gateway diagnostics did not close")???;
        Ok(())
    }
}

fn readonly(database: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        database,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

#[derive(Debug, PartialEq, Eq)]
struct AuditedReceipt {
    canonical: String,
    sequence: i64,
    hash: String,
}

fn durable_receipt(database: &Path, operation: Uuid) -> Result<AuditedReceipt> {
    let db = readonly(database)?;
    let integrity: String = db.pragma_query_value(None, "quick_check", |row| row.get(0))?;
    ensure!(integrity == "ok", "SQLite integrity check failed");
    let count: i64 = db.query_row("SELECT COUNT(*) FROM egress_policy_operations", [], |row| {
        row.get(0)
    })?;
    ensure!(count == 1, "replay changed the number of policy operations");
    Ok(db.query_row(
        "SELECT o.receipt_json,e.seq,e.hash
         FROM egress_policy_operations o JOIN events e ON e.seq=o.event_seq
         WHERE o.operation_id=?1 AND o.action='replace' AND e.kind='control.egress_policy.replaced'",
        [operation.to_string()],
        |row| {
            Ok(AuditedReceipt {
                canonical: row.get(0)?,
                sequence: row.get(1)?,
                hash: row.get(2)?,
            })
        },
    )?)
}

async fn apply_policy(
    gateway: &Gateway,
    input: &Path,
    preparation: &Path,
    runner: &Path,
) -> Result<Vec<u8>> {
    run(
        cli()
            .args([
                "broker",
                "policy",
                "prepare",
                "--gateway",
                &gateway.origin,
                "--input",
            ])
            .arg(input)
            .arg("--output-dir")
            .arg(preparation),
        "prepare policy operation",
    )
    .await?;
    let output = run(
        cli()
            .args(["broker", "policy", "apply", "--operation-dir"])
            .arg(preparation)
            .arg("--token-file")
            .arg(runner),
        "apply policy operation",
    )
    .await?;
    let result: Value = serde_json::from_slice(&output)?;
    ensure!(
        result["phase"] == "receipt_recorded" && result["receipt_present"] == true,
        "gateway operation lacks a recorded receipt"
    );
    Ok(fs::read(preparation.join("receipt.json"))?)
}

#[tokio::test]
async fn fresh_owned_gateway_preserves_the_first_audited_operation_on_restart() -> Result<()> {
    let fixture = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let directory = fixture.path().join("installation");
    let raw = run(
        cli()
            .args([
                "human-sources",
                "initialize-native",
                "--tenant-id",
                TENANT,
                "--output-dir",
            ])
            .arg(&directory),
        "initialize a fresh owned installation",
    )
    .await?;
    let installation: Installation = serde_json::from_slice(&raw)?;
    ensure!(installation.version == 1 && installation.state == "initialized");
    ensure!(installation.tenant_id == TENANT && installation.human_control_config_revision == 1);
    ensure!(installation.tenants_file == directory.join("tenants.json"));
    ensure!(
        installation.human_credentials_envelope == directory.join("technical-credentials.json")
    );
    ensure!(installation.human_sources_manifest == directory.join("closure/manifest.json"));

    let database = directory.join("events.sqlite");
    let runner = directory.join("runner.token");
    let namespace: Uuid = {
        let db = readonly(&database)?;
        let schema: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let tenant: String =
            db.query_row("SELECT tenant_id FROM tenant_binding", [], |row| row.get(0))?;
        ensure!(
            schema == 15 && tenant == TENANT,
            "fresh database has the wrong schema or tenant"
        );
        let namespace: String =
            db.query_row("SELECT namespace_uuid FROM control_meta", [], |row| {
                row.get(0)
            })?;
        Uuid::parse_str(&namespace)?
    };
    ensure!(!namespace.is_nil());
    let physical = fs::metadata(&database)?;

    let policy = fixture.path().join("gateway-policy.json");
    private_json(&policy, &Policy::default())?;
    let operation = Uuid::new_v4();
    let at = u64::try_from(chrono::Utc::now().timestamp_millis())?;
    let input = fixture.path().join("policy-input.json");
    private_json(
        &input,
        &json!({"version":1,"action":"replace","request":{
            "version":1,"expected_scope":{"tenant_id":TENANT,"control_namespace_uuid":namespace},
            "operation_id":operation,"selector":{"kind":"tenant"},"expected_revision":0,"expected_epoch":0,
            "policy":{"not_before_ms":at.saturating_sub(60_000),"expires_at_ms":at + 600_000,
                      "destinations":[{"name":"example.com","port":443,"transport":"connect_tcp_opaque"}],
                      "max_destinations":1,"max_resolution_ips":1},"tenant_ceiling":null
        }}),
    )?;

    let gateway = Gateway::start(&installation, &policy).await?;
    let first = apply_policy(&gateway, &input, &fixture.path().join("first"), &runner).await?;
    gateway.stop().await?;
    let audited = durable_receipt(&database, operation)?;
    ensure!(
        audited.canonical.as_bytes() == first,
        "CLI receipt differs from SQLite"
    );
    let receipt: Value = serde_json::from_slice(&first)?;
    ensure!(
        receipt["operation_id"] == json!(operation)
            && receipt["action"] == "replace"
            && receipt["event_seq"] == audited.sequence
            && receipt["event_hash"] == audited.hash
            && receipt["after_epoch"] == 1,
        "receipt does not identify the committed operation and audit event"
    );

    // Use a new CLI operation directory so the same request reaches the reopened gateway.
    let gateway = Gateway::start(&installation, &policy).await?;
    let replay = apply_policy(&gateway, &input, &fixture.path().join("replay"), &runner).await?;
    gateway.stop().await?;
    ensure!(replay == first, "gateway restart changed the receipt");
    ensure!(
        durable_receipt(&database, operation)? == audited,
        "gateway restart changed the audit event"
    );
    let reopened = fs::metadata(&database)?;
    ensure!((reopened.dev(), reopened.ino()) == (physical.dev(), physical.ino()));
    Ok(())
}
