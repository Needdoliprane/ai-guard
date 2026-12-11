#![cfg(unix)]

use agentsandbox::{
    audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG,
    identity::{
        ContextModeV1, HumanCapabilityV1, HumanContextV1, HumanIdentityV1, HumanPageV1,
        HumanReadReceiptV1, HumanResourceItemV1, IdentityChangeV1, IdentityReceiptV1,
        LocalHumanProvisionV1, MembershipV1, PrincipalRefV1, TrustedControlComponentV1,
    },
    model::Event,
    policy::Policy,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{self, AsyncBufReadExt, BufReader},
    process::{Child, Command},
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

#[path = "v1_fresh_owned_gateway/compose_snapshot.rs"]
mod compose_snapshot;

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
    human_control_config_revision: u64,
    initial_operator: InitialOperator,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialOperator {
    credential_file: PathBuf,
    receipt_file: PathBuf,
    capabilities: Vec<HumanCapabilityV1>,
}

/// The default initial operator's exact membership (decisions of 29 November
/// 2026), in wire order: the tenant administrator with the complete 360°
/// administration reads, the personal product capabilities (StopSession
/// included), and execution settlement.
const ADMINISTRATOR: [HumanCapabilityV1; 13] = [
    HumanCapabilityV1::ReadMetadata,
    HumanCapabilityV1::ReadContent,
    HumanCapabilityV1::ReadTenantMetadata,
    HumanCapabilityV1::ManageMemberships,
    HumanCapabilityV1::ManageGrants,
    HumanCapabilityV1::ReadBrokerRegistry,
    HumanCapabilityV1::ReadWorkerRegistry,
    HumanCapabilityV1::ReadMemberships,
    HumanCapabilityV1::ReadConfiguration,
    HumanCapabilityV1::LaunchSession,
    HumanCapabilityV1::SendSessionMessage,
    HumanCapabilityV1::StopSession,
    HumanCapabilityV1::SettleExecution,
];

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    version: u32,
    installation_id: Uuid,
    closure_id: Uuid,
    source_id: Uuid,
    tenant_id: String,
    capabilities: Vec<HumanCapabilityV1>,
    receipts: Vec<IdentityReceiptV1>,
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentsandbox"));
    command.env_clear().stdin(Stdio::null()).kill_on_drop(true);
    command
}

// Match the complete messages from identity_cli::http. Only the parsed status
// and labels selected from constants may reach the test log.
fn http_refusal_class(stderr: &[u8]) -> Option<String> {
    let message = std::str::from_utf8(stderr)
        .ok()?
        .strip_prefix("Error: human access refused: HTTP ")?
        .strip_suffix('\n')?;
    let (digits, detail) = message.split_once(", ")?;
    let status = digits.parse::<u16>().ok()?;
    if digits.len() != 3 || !(400..=599).contains(&status) {
        return None;
    }
    let (code, advice) = detail.split_once(", retry_action=")?;
    let code = [
        "authentication_required",
        "credential_invalid",
        "credential_expired",
        "identity_revoked",
        "context_required",
        "context_invalid",
        "context_expired",
        "context_revoked",
        "permission_denied",
        "not_found",
        "invalid_request",
        "invalid_cursor",
        "capacity_exhausted",
        "identity_unavailable",
        "audit_unavailable",
        "migration_required",
        "session_conflict",
        "provider_unavailable",
        "oidc_not_configured",
        "protocol_error",
        "audit_read_budget_exhausted",
    ]
    .into_iter()
    .find(|&known| known == code)?;
    let action = match code {
        "audit_read_budget_exhausted"
            if status == 429
                && advice
                    == "contact_operator; preserve the existing audit and contact the operator to review the durable read budget" =>
        {
            "contact_operator"
        }
        "migration_required"
            if advice
                == "contact_operator; contact the operator to stop the controls and run the explicit schema4 to schema5 migration with a new verified backup" =>
        {
            "contact_operator"
        }
        "audit_read_budget_exhausted" | "migration_required" => return None,
        _ => match advice {
            "authenticate; check the private human credential with the operator" => "authenticate",
            "select_context; run human identity, then explicitly select a currently offered context" => {
                "select_context"
            }
            "review_permissions; review the selected context and resource permissions with the operator" => {
                "review_permissions"
            }
            "reduce_page; reduce the page size or review the explicit selection" => "reduce_page",
            "retry; retry explicitly after control availability is restored" => "retry",
            "contact_operator; contact the operator; preserve existing credentials and data" => {
                "contact_operator"
            }
            _ => return None,
        },
    };
    Some(format!("HTTP {status}, {code}, retry_action={action}"))
}

fn cli_failure_class(stderr: &[u8]) -> String {
    match stderr {
        b"Error: human request failed: connection, TLS or timeout; retain the selected context and retry explicitly\n" => "transport_or_timeout".into(),
        b"Error: human response was interrupted; retry explicitly\n" => "interrupted_response".into(),
        _ => http_refusal_class(stderr).unwrap_or_else(|| "unclassified".into()),
    }
}

#[test]
fn cli_failure_class_only_reports_recognized_diagnostics() {
    let refusal = "Error: human access refused: HTTP 503, identity_unavailable, retry_action=retry; retry explicitly after control availability is restored\n";
    let budget = "Error: human access refused: HTTP 429, audit_read_budget_exhausted, retry_action=contact_operator; preserve the existing audit and contact the operator to review the durable read budget\n";
    let transport = b"Error: human request failed: connection, TLS or timeout; retain the selected context and retry explicitly\n";
    assert_eq!(
        cli_failure_class(refusal.as_bytes()),
        "HTTP 503, identity_unavailable, retry_action=retry"
    );
    assert_eq!(
        cli_failure_class(budget.as_bytes()),
        "HTTP 429, audit_read_budget_exhausted, retry_action=contact_operator"
    );
    assert_eq!(cli_failure_class(transport), "transport_or_timeout");
    for unexpected in [
        refusal.replace("503", "200"),
        refusal.replace("503", "0503"),
        refusal.replace("identity_unavailable", "private-value"),
        refusal.replace("retry_action=retry", "retry_action=private-value"),
        refusal.replace("control availability is restored", "private-value"),
        format!("{refusal}private-value\n"),
        budget.replace("429", "503"),
    ] {
        assert_eq!(cli_failure_class(unexpected.as_bytes()), "unclassified");
    }
}

async fn run(command: &mut Command, step: &str) -> Result<Vec<u8>> {
    let started = Instant::now();
    let result = timeout(Duration::from_secs(40), command.output()).await;
    let elapsed_ms = started.elapsed().as_millis();
    let output = result
        .with_context(|| format!("{step} timed out after {elapsed_ms} ms"))?
        .with_context(|| format!("start {step} failed after {elapsed_ms} ms"))?;
    ensure!(
        output.status.success(),
        "{step} exited with {} after {elapsed_ms} ms ({})",
        output.status,
        cli_failure_class(&output.stderr)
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
            .arg("--human-control-config-revision")
            .arg(installation.human_control_config_revision.to_string())
            .arg("--policy")
            .arg(policy)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawn owned gateway")?;
        let mut lines =
            BufReader::new(child.stdout.take().context("gateway stdout absent")?).lines();
        let address = timeout(Duration::from_secs(30), async {
            while let Some(line) = lines.next_line().await? {
                if let Some(address) = line
                    .strip_prefix("Gateway ")
                    .and_then(|tail| tail.split_whitespace().next())
                {
                    return Ok::<_, anyhow::Error>(address.parse::<SocketAddr>()?);
                }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line)
                    && v.get("message").and_then(|m| m.as_str()) == Some("service.started")
                    && let Some(address) = v.get("listen").and_then(|l| l.as_str())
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
    ensure!(enrollment.capabilities == ADMINISTRATOR);
    let [account, credential, membership] = provision.mutations.as_slice() else {
        anyhow::bail!("expected exactly three enrollment mutations");
    };
    let IdentityChangeV1::Membership {
        membership: member, ..
    } = &membership.change
    else {
        anyhow::bail!("expected the third mutation to enroll the local membership");
    };
    ensure!(member.capabilities.iter().copied().eq(ADMINISTRATOR));
    // The bootstrap is attributed to the declared installer of this exact
    // installation, never to a technical credential.
    let installer = PrincipalRefV1::trusted_control(
        enrollment.installation_id,
        TrustedControlComponentV1::Installer,
    );
    ensure!(
        [account, credential, membership]
            .iter()
            .all(|mutation| mutation.actor == installer),
        "enrollment is not attributed to the native installer"
    );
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
    checked_identity(&output, TENANT, OPERATOR, ORGANIZATION)
}

fn checked_identity(
    output: &[u8],
    tenant: &str,
    operator: &str,
    organization: &str,
) -> Result<HumanIdentityV1> {
    use HumanCapabilityV1 as C;
    let identity: HumanIdentityV1 = serde_json::from_slice(output)?;
    // The default initial operator is the tenant administrator: a personal
    // context and an administration context over the same exact membership.
    let [personal, administration] = identity.contexts.as_slice() else {
        anyhow::bail!("expected personal and administration contexts for the initial operator");
    };
    ensure!(
        identity.version == 1
            && identity.display_name == operator
            && identity.authentication.method == "local_credential"
            && identity.contexts_complete
            && [personal, administration].iter().all(|context| {
                context.tenant_id == tenant && context.organization_scope == organization
            })
            && personal.mode == ContextModeV1::Personal
            && personal.capabilities
                == [
                    C::ReadMetadata,
                    C::ReadContent,
                    C::LaunchSession,
                    C::SendSessionMessage,
                    C::StopSession,
                ]
            && administration.mode == ContextModeV1::Administration
            && administration.capabilities == ADMINISTRATOR,
        "initial operator lacks the expected local identity or exact administrator scope"
    );
    Ok(identity)
}

async fn operator_resources(
    gateway: &Gateway,
    credential: &Path,
    context: &HumanContextV1,
) -> Result<HumanReadReceiptV1> {
    let output = run(
        cli()
            .args([
                "human",
                "resources",
                "--gateway",
                &gateway.origin,
                "--context",
                &context.id,
            ])
            .arg("--credential-file")
            .arg(credential),
        "read the local operator's authorized resources",
    )
    .await?;
    checked_resources_receipt(&output, context)
}

fn checked_resources_receipt(
    output: &[u8],
    context: &HumanContextV1,
) -> Result<HumanReadReceiptV1> {
    let page: HumanPageV1<HumanResourceItemV1> = serde_json::from_slice(output)?;
    ensure!(
        page.version == 1
            && page.context_id == context.id
            && page.authorization_version == context.authorization_version
            && page.coverage == "authorized_selection"
            && page.items.is_empty()
            && !page.has_more
            && page.next_cursor.is_none(),
        "expected the empty authorized resource page for the fresh enrollment"
    );
    Ok(page.read_receipt)
}

#[derive(PartialEq, Eq, Serialize)]
struct CommittedRead {
    seq: i64,
    hash: String,
}

fn durable_resources_read(
    database: &Connection,
    receipt: &HumanReadReceiptV1,
    membership: &MembershipV1,
    context: &HumanContextV1,
) -> Result<CommittedRead> {
    let (sequence, hash, received, previous, payload): (i64, String, String, String, String) = database
        .query_row(
            "SELECT seq,hash,received_at,prev_hash,payload FROM events WHERE id=?1 AND kind='control.identity.access'",
            [&receipt.audit_event_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )?;
    let mut digest = Sha256::new();
    digest.update(agentsandbox::audit::signed_checkpoint::CHAIN_ALGORITHM.as_bytes());
    digest.update([0]);
    digest.update(sequence.to_be_bytes());
    for field in [&received, &previous, &payload] {
        digest.update(field.as_bytes());
        digest.update([0]);
    }
    let event: Event = serde_json::from_str(&payload)?;
    ensure!(
        sequence > 0
            && hash == hex::encode(digest.finalize())
            && !Uuid::parse_str(&receipt.audit_event_id)?.is_nil()
            && !Uuid::parse_str(&receipt.request_id)?.is_nil()
            && event.id == receipt.audit_event_id
            && received == receipt.received_at
            && event.kind == "control.identity.access"
            && event.data["request_id"] == receipt.request_id
            && event.data["action"] == "resources"
            && event.data["principal"] == serde_json::to_value(&membership.principal)?
            && event.data["membership_id"] == membership.membership_id
            && event.data["membership_revision"] == membership.revision
            && event.data["mode"] == serde_json::to_value(context.mode)?
            && event.data["result_count"] == 0,
        "resource read receipt differs from the enrolled operator's committed event"
    );
    Ok(CommittedRead {
        seq: sequence,
        hash,
    })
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
    ensure!(installation.human_sources_manifest == directory.join("closure/manifest.json"));
    for absent in ["runner.token", "viewer.token", "technical-credentials.json"] {
        ensure!(
            !directory.join(absent).exists(),
            "native initialization must not create legacy file {absent}"
        );
    }
    let operator = &installation.initial_operator;
    ensure!(operator.capabilities == ADMINISTRATOR);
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
    let IdentityChangeV1::Membership { membership, .. } = &provision.mutations[2].change else {
        anyhow::bail!("expected the third mutation to enroll the local membership");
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
            && first.principal == membership.principal
            && first.authentication.credential_id == binding.credential_id,
        "gateway identity does not come from the audited enrollment"
    );
    let context = first
        .contexts
        .first()
        .context("missing initial operator context")?;
    let receipt = operator_resources(&gateway, &operator.credential_file, context).await?;
    let committed = durable_resources_read(&readonly(&database)?, &receipt, membership, context)?;
    let missing = HumanReadReceiptV1 {
        audit_event_id: Uuid::new_v4().to_string(),
        ..receipt.clone()
    };
    ensure!(
        durable_resources_read(&readonly(&database)?, &missing, membership, context).is_err(),
        "a receipt without a committed access event was accepted"
    );
    gateway.stop().await?;
    let gateway = Gateway::start(&installation, &policy).await?;
    let reopened = operator_identity(&gateway, &operator.credential_file).await?;
    ensure!(
        durable_resources_read(&readonly(&database)?, &receipt, membership, context)? == committed,
        "gateway restart changed the original resource audit sequence or hash"
    );
    let audit = verify_reopened_audit(&gateway, &database, &installation).await;
    gateway.stop().await?;
    audit?;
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

async fn verify_reopened_audit(
    gateway: &Gateway,
    database: &Path,
    installation: &Installation,
) -> Result<()> {
    let registry: serde_json::Value =
        serde_json::from_slice(&fs::read(&installation.tenants_file)?)?;
    let tenant = &registry["tenants"][0];
    ensure!(tenant["tenant_id"] == TENANT);
    ensure!(
        tenant.get("runner_token_file").is_none() && tenant.get("viewer_token_file").is_none(),
        "owned tenants.json must not declare legacy runner/viewer token files"
    );
    let before_head: i64 = readonly(database)?.query_row(
        "SELECT seq FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    let report: serde_json::Value = serde_json::from_slice(
        &run(
            cli()
                .args([
                    "verify-audit",
                    "--gateway",
                    &gateway.origin,
                    "--credential-file",
                ])
                .arg(&installation.initial_operator.credential_file),
            "verify the reopened Store15 audit with nominative operator credential",
        )
        .await?,
    )?;
    let (head, hash, stored, capability, segments): (i64, String, i64, bool, i64) =
        readonly(database)?.query_row(
            "SELECT seq,hash,(SELECT COUNT(*) FROM events),
                EXISTS(SELECT 1 FROM events WHERE kind='control.audit_retention.genesis'),
                (SELECT COUNT(*) FROM events WHERE kind='control.audit_retention.applied')
         FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    ensure!(
        head == before_head + 2
            && report["valid"] == true
            && report["tenant_id"] == TENANT
            && report["event_count"] == head
            && report["head_hash"] == hash
            && report["stored_events"] == stored
            && report["retention"]["capability"] == capability
            && report["retention"]["segments"] == segments,
        "the nominative integrity report differs from the reopened tenant audit"
    );
    let receipt = &report["read_receipt"];
    let audit_event_id = receipt["audit_event_id"]
        .as_str()
        .context("missing integrity read_receipt.audit_event_id")?;
    let request_id = receipt["request_id"]
        .as_str()
        .context("missing integrity read_receipt.request_id")?;
    let received_at = receipt["received_at"]
        .as_str()
        .context("missing integrity read_receipt.received_at")?;
    let (audit_seq, audit_received_at, audit_payload): (i64, String, String) = readonly(database)?
        .query_row(
            "SELECT seq,received_at,payload FROM events WHERE kind='control.identity.access' AND id=?1",
            [audit_event_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    let audit_event: serde_json::Value = serde_json::from_str(&audit_payload)?;
    ensure!(
        audit_seq == head
            && audit_received_at == received_at
            && audit_event["data"]["action"] == "integrity"
            && audit_event["data"]["mode"] == "administration"
            && audit_event["data"]["request_id"] == request_id
            && audit_event["data"]["result_count"] == 1,
        "integrity read_receipt was not durably recorded in the audit chain"
    );
    // Removed --viewer-token-file flag must fail closed explicitly.
    let refused_cli = cli()
        .args([
            "verify-audit",
            "--gateway",
            &gateway.origin,
            "--viewer-token-file",
        ])
        .arg(&installation.initial_operator.credential_file)
        .output()
        .await?;
    ensure!(
        !refused_cli.status.success(),
        "verify-audit --viewer-token-file must fail closed"
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let operator_token = fs::read_to_string(&installation.initial_operator.credential_file)?;
    // Legacy viewer integrity endpoints are closed fail-closed on owned gateways.
    for legacy in ["/api/integrity", "/api/v1/integrity"] {
        let uri = format!("{}{legacy}", gateway.origin);
        let response = http.get(&uri).bearer_auth(&operator_token).send().await?;
        ensure!(
            response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "legacy {legacy} must be closed on owned gateway"
        );
    }
    // Nominative integrity route requires authentication + Administration context.
    let admin_uri = format!("{}/api/v1/human/admin/integrity", gateway.origin);
    let unauth = http.get(&admin_uri).send().await?;
    ensure!(unauth.status() == reqwest::StatusCode::UNAUTHORIZED);
    let no_context = http
        .get(&admin_uri)
        .bearer_auth(&operator_token)
        .send()
        .await?;
    ensure!(no_context.status() == reqwest::StatusCode::FORBIDDEN);
    let identity =
        operator_identity(gateway, &installation.initial_operator.credential_file).await?;
    let personal = identity
        .contexts
        .iter()
        .find(|context| context.mode == ContextModeV1::Personal)
        .context("missing personal context")?;
    let personal_refused = http
        .get(&admin_uri)
        .bearer_auth(&operator_token)
        .header("x-aiguard-context", &personal.id)
        .send()
        .await?;
    ensure!(personal_refused.status() == reqwest::StatusCode::FORBIDDEN);
    let head_refused = http
        .head(&admin_uri)
        .bearer_auth(&operator_token)
        .send()
        .await?;
    ensure!(head_refused.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED);
    Ok(())
}

/// `--initial-operator-capabilities` records an exact, explicit set of known
/// capabilities, the bootstrap of the approvals that only a holder can delegate
/// on native formats. An unknown value refuses before anything is created.
#[tokio::test]
async fn initial_operator_records_an_exact_explicit_capability_set() -> Result<()> {
    let fixture = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let initialize = |directory: &Path, capabilities: &str| {
        let mut command = cli();
        command
            .args([
                "human-sources",
                "initialize-native",
                "--tenant-id",
                TENANT,
                "--initial-operator-name",
                OPERATOR,
                "--initial-operator-organization",
                ORGANIZATION,
                "--initial-operator-capabilities",
                capabilities,
                "--output-dir",
            ])
            .arg(directory);
        command
    };
    for (name, capabilities) in [("unknown", "read-metadata,root"), ("empty", "")] {
        let refused = fixture.path().join(name);
        let output = initialize(&refused, capabilities).output().await?;
        ensure!(
            !output.status.success(),
            "the {name} capability set was accepted"
        );
        ensure!(!refused.exists(), "the refused {name} set created files");
    }

    let directory = fixture.path().join("installation");
    let raw = run(
        &mut initialize(
            &directory,
            "read-metadata,launch-session,approve-launch,approve-egress",
        ),
        "initialize with an explicit capability set",
    )
    .await?;
    let exact = [
        HumanCapabilityV1::ReadMetadata,
        HumanCapabilityV1::ApproveLaunch,
        HumanCapabilityV1::LaunchSession,
        HumanCapabilityV1::ApproveEgress,
    ];
    let installation: Installation = serde_json::from_slice(&raw)?;
    ensure!(installation.initial_operator.capabilities == exact);
    let operator_dir = directory.join("closure/initial-operator");
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(operator_dir.join("receipt.json"))?)?;
    ensure!(
        receipt["capabilities"]
            == serde_json::json!([
                "read_metadata",
                "approve_launch",
                "launch_session",
                "approve_egress"
            ])
    );
    let provision: LocalHumanProvisionV1 =
        serde_json::from_slice(&fs::read(operator_dir.join("provision.json"))?)?;
    let IdentityChangeV1::Membership { membership, .. } = &provision.mutations[2].change else {
        anyhow::bail!("expected the third mutation to enroll the local membership");
    };
    ensure!(membership.capabilities.iter().copied().eq(exact));
    // The committed membership row is the same exact set.
    let db = readonly(&directory.join("events.sqlite"))?;
    let stored: String = db.query_row(
        "SELECT payload_json FROM identity_memberships WHERE membership_id=?1",
        [&membership.membership_id],
        |row| row.get(0),
    )?;
    let stored: MembershipV1 = serde_json::from_str(&stored)?;
    ensure!(stored.capabilities.iter().copied().eq(exact));
    Ok(())
}
