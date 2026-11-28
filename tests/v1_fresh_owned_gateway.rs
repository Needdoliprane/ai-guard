#![cfg(unix)]

use agentsandbox::{
    audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG,
    identity::{
        HumanCapabilityV1, HumanIdentityV1, IdentityChangeV1, IdentityReceiptV1,
        LocalHumanProvisionV1,
    },
    policy::Policy,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use std::{
    fs::{self, Permissions},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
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
const OPERATOR: &str = "V1 local operator";
const ORGANIZATION: &str = "fixture";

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
    initial_operator: InitialOperator,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialOperator {
    credential_file: PathBuf,
    receipt_file: PathBuf,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u32,
    installation_id: Uuid,
    closure_id: Uuid,
    source_id: Uuid,
    tenant_id: String,
    receipts: Vec<IdentityReceiptV1>,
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

fn durable_enrollment(
    database: &Path,
    path: &Path,
    provision: &LocalHumanProvisionV1,
) -> Result<Enrollment> {
    let enrollment: Enrollment = serde_json::from_slice(&fs::read(path)?)?;
    ensure!(enrollment.version == 1 && enrollment.tenant_id == TENANT);
    ensure!(enrollment.receipts.len() == 3);
    let db = readonly(database)?;
    let integrity: String = db.pragma_query_value(None, "quick_check", |row| row.get(0))?;
    ensure!(integrity == "ok", "SQLite integrity check failed");
    let count: i64 = db.query_row("SELECT COUNT(*) FROM identity_operations", [], |row| {
        row.get(0)
    })?;
    ensure!(count == 3, "expected exactly three enrollment operations");
    for (receipt, mutation) in enrollment.receipts.iter().zip(&provision.mutations) {
        let (input_hash, sequence, hash): (String, i64, String) = db.query_row(
            "SELECT o.input_hash,e.seq,e.hash
             FROM identity_operations o JOIN events e ON e.seq=o.event_seq
             WHERE o.operation_id=?1",
            [&receipt.operation_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        ensure!(
            receipt.operation_id == mutation.operation_id
                && input_hash == mutation.input_hash()?
                && input_hash == receipt.input_hash
                && sequence == receipt.audit_seq
                && hash == receipt.audit_hash,
            "enrollment receipt differs from the committed audit event"
        );
    }
    Ok(enrollment)
}

async fn operator_identity(gateway: &Gateway, credential: &Path) -> Result<HumanIdentityV1> {
    let output = run(
        cli()
            .args(["human", "identity", "--gateway", &gateway.origin])
            .arg("--credential-file")
            .arg(credential),
        "read the authenticated operator identity",
    )
    .await?;
    let identity: HumanIdentityV1 = serde_json::from_slice(&output)?;
    let [context] = identity.contexts.as_slice() else {
        anyhow::bail!("expected one tenant context for the initial operator");
    };
    ensure!(
        identity.version == 1
            && identity.display_name == OPERATOR
            && identity.authentication.method == "local_credential"
            && identity.contexts_complete
            && context.tenant_id == TENANT
            && context.organization_scope == ORGANIZATION
            && context.capabilities == [HumanCapabilityV1::ReadMetadata],
        "initial operator lacks the expected local identity or exact read scope"
    );
    Ok(identity)
}

#[tokio::test]
async fn fresh_owned_gateway_reopens_the_audited_local_operator() -> Result<()> {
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
                "--initial-operator-name",
                OPERATOR,
                "--initial-operator-organization",
                ORGANIZATION,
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
    let operator = &installation.initial_operator;
    let operator_dir = directory.join("closure/initial-operator");
    ensure!(operator.credential_file == operator_dir.join("credential"));
    ensure!(operator.receipt_file == operator_dir.join("receipt.json"));
    for path in [&operator.credential_file, &operator.receipt_file] {
        let facts = fs::symlink_metadata(path)?;
        ensure!(facts.is_file() && facts.mode() & 0o7777 == 0o600 && facts.nlink() == 1);
    }
    let provision: LocalHumanProvisionV1 =
        serde_json::from_slice(&fs::read(operator_dir.join("provision.json"))?)?;
    let IdentityChangeV1::Credential { binding, .. } = &provision.mutations[1].change else {
        anyhow::bail!("expected the second mutation to enroll the local credential");
    };

    let database = directory.join("events.sqlite");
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
    let enrollment = durable_enrollment(&database, &operator.receipt_file, &provision)?;

    let policy = fixture.path().join("gateway-policy.json");
    fs::write(&policy, serde_json::to_vec(&Policy::default())?)?;

    let gateway = Gateway::start(&installation, &policy).await?;
    let first = operator_identity(&gateway, &operator.credential_file).await?;
    ensure!(
        first.principal == binding.principal
            && first.authentication.credential_id == binding.credential_id,
        "gateway identity does not come from the audited enrollment"
    );
    gateway.stop().await?;
    let gateway = Gateway::start(&installation, &policy).await?;
    let reopened = operator_identity(&gateway, &operator.credential_file).await?;
    gateway.stop().await?;
    ensure!(
        reopened.principal == first.principal
            && reopened.authentication.credential_id == first.authentication.credential_id,
        "gateway restart changed the durable local identity"
    );
    ensure!(
        durable_enrollment(&database, &operator.receipt_file, &provision)? == enrollment,
        "gateway restart changed the enrollment or its audit events"
    );
    let reopened = fs::metadata(&database)?;
    ensure!((reopened.dev(), reopened.ino()) == (physical.dev(), physical.ino()));
    Ok(())
}
