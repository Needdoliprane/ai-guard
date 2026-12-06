//! Explicit nominative E1 egress policy replacement helper (`broker allow-egress`).
//! Inspects the live gateway head/scope/ceiling under an operator holding
//! `ApproveEgress`, then submits one bounded `EgressReplacePolicyRequestV1`.
use agentsandbox::{
    control::egress_policy::{
        EgressPolicyAdminErrorV1, EgressPolicyInputV1, EgressPolicyInspectionRequestV1,
        EgressPolicyObservedCeilingV1, EgressPolicyObservedHeadV1, EgressPolicySelectorV1,
        EgressPolicyTenantCeilingV1, EgressReplacePolicyRequestV1,
    },
    control_fs::{PrivateFile, absolute_path},
    egress::{Authority, EgressTransport, PolicyLimits},
    identity::HumanCapabilityV1,
    runner::AuditClient,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use std::{io::Write, path::PathBuf};
use uuid::Uuid;

#[derive(Args)]
pub(super) struct AllowEgressArgs {
    /// Gateway origin (loopback HTTP or HTTPS).
    #[arg(long)]
    gateway: String,
    /// Private 0600 file containing the nominative operator bearer token (`ApproveEgress`).
    #[arg(long)]
    token_file: PathBuf,
    /// Optional explicit administration context ID.
    #[arg(long)]
    context: Option<String>,
    /// Optional tenant ID when the operator has administration contexts across several tenants.
    #[arg(long)]
    tenant_id: Option<String>,
    /// Optional session UUID; omitted updates the tenant E1 egress policy ceiling.
    #[arg(long)]
    session: Option<String>,
    /// Exact allowed destinations as `host:port` (repeatable, CONNECT TCP opaque).
    #[arg(long = "allow", required = true)]
    allow: Vec<String>,
    /// Validity window in seconds from now (default: 86400 for tenant, 3600 for session).
    #[arg(long)]
    ttl_seconds: Option<u64>,
    /// Maximum DNS resolution IPs allowed per destination (1..=32, default: 16).
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(1..=32))]
    max_resolution_ips: u8,
}

fn parse_destination(raw: &str) -> Result<Authority> {
    let (host, port_text) = raw
        .rsplit_once(':')
        .with_context(|| format!("egress destination must be host:port, got {raw:?}"))?;
    let port: u16 = port_text
        .parse()
        .with_context(|| format!("invalid egress port in {raw:?}"))?;
    Authority::new(host, port, EgressTransport::ConnectTcpOpaque)
        .map_err(|_| anyhow!("invalid egress destination authority {raw:?}"))
}

pub(super) async fn execute(args: AllowEgressArgs) -> Result<()> {
    ensure!(
        !args.allow.is_empty() && args.allow.len() <= 128,
        "allow list must contain between 1 and 128 destinations"
    );
    let destinations: Vec<Authority> = args
        .allow
        .iter()
        .map(|entry| parse_destination(entry))
        .collect::<Result<_>>()?;
    let selector = match &args.session {
        Some(session_id) => EgressPolicySelectorV1::session(session_id)
            .map_err(|_| anyhow!("invalid session UUID for egress policy"))?,
        None => EgressPolicySelectorV1::Tenant,
    };
    let ttl_seconds = args.ttl_seconds.unwrap_or(match selector {
        EgressPolicySelectorV1::Tenant => 86_400,
        EgressPolicySelectorV1::Session(_) => 3_600,
    });
    ensure!(
        (60..=86_400 * 30).contains(&ttl_seconds),
        "ttl_seconds must be between 60 and 2592000"
    );

    let token_path =
        absolute_path(&args.token_file).map_err(|_| anyhow!("egress_policy_unsafe_token"))?;
    let token =
        PrivateFile::open(&token_path, 4096).map_err(|_| anyhow!("egress_policy_unsafe_token"))?;
    let credential = std::str::from_utf8(token.bytes())
        .map_err(|_| anyhow!("egress_policy_invalid_token"))?
        .trim();
    token
        .revalidate()
        .map_err(|_| anyhow!("egress_policy_token_changed"))?;

    let client = AuditClient::new(&args.gateway, credential)
        .map_err(|_| anyhow!("egress_policy_invalid_origin_or_token"))?;
    let identity = client
        .human_identity()
        .await
        .map_err(|_| anyhow!("egress_policy_preflight_unavailable"))?;
    let context = AuditClient::select_admin_context(
        &identity,
        args.tenant_id.as_deref(),
        args.context.as_deref(),
        &[HumanCapabilityV1::ApproveEgress],
    )
    .map_err(|_| anyhow!("egress_policy_forbidden"))?;
    let context_id = context.id.clone();

    let inspect_req = EgressPolicyInspectionRequestV1::new(selector.clone())
        .map_err(|e| anyhow!("invalid egress inspection request: {e}"))?;
    let mut inspect_attempt = 0u8;
    let inspection = loop {
        match client
            .egress_inspect_policy(&context_id, &inspect_req)
            .await
        {
            Ok(found) => break found,
            Err(EgressPolicyAdminErrorV1::Busy) if inspect_attempt < 20 => {
                inspect_attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => bail!("egress policy inspection failed: {e}"),
        }
    };

    let (expected_revision, expected_epoch) = match inspection.head() {
        EgressPolicyObservedHeadV1::Absent => (0, 0),
        EgressPolicyObservedHeadV1::Present {
            revision, epoch, ..
        } => (*revision, *epoch),
    };
    let tenant_ceiling = match (&selector, inspection.tenant_ceiling()) {
        (EgressPolicySelectorV1::Tenant, _) => None,
        (
            EgressPolicySelectorV1::Session(_),
            EgressPolicyObservedCeilingV1::Active {
                revision,
                epoch,
                digest,
            },
        ) => {
            let bytes = hex::decode(digest).context("invalid tenant ceiling digest hex")?;
            let array: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow!("invalid tenant ceiling digest length"))?;
            Some(
                EgressPolicyTenantCeilingV1::new(*revision, *epoch, array)
                    .map_err(|e| anyhow!("invalid tenant ceiling: {e}"))?,
            )
        }
        (EgressPolicySelectorV1::Session(_), _) => {
            bail!("active tenant egress policy is required before setting a session policy");
        }
    };

    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis())
        .context("system clock precedes Unix epoch")?;
    let not_before_ms = now_ms.saturating_sub(5_000);
    let expires_at_ms = now_ms
        .checked_add(ttl_seconds.saturating_mul(1_000))
        .context("egress policy expiry overflow")?;
    let limits = PolicyLimits::new(destinations.len(), usize::from(args.max_resolution_ips))
        .map_err(|_| anyhow!("invalid egress policy limits"))?;
    let policy = EgressPolicyInputV1::new(not_before_ms, expires_at_ms, &destinations, limits)
        .map_err(|e| anyhow!("invalid egress policy input: {e}"))?;

    let request = EgressReplacePolicyRequestV1::new(
        Uuid::new_v4(),
        inspection.scope().clone(),
        selector,
        expected_revision,
        expected_epoch,
        policy,
        tenant_ceiling,
    )
    .map_err(|e| anyhow!("invalid egress replace request: {e}"))?;

    let mut replace_attempt = 0u8;
    let receipt = loop {
        match client.egress_replace_policy(&context_id, &request).await {
            Ok(committed) => break committed,
            Err(EgressPolicyAdminErrorV1::Busy) if replace_attempt < 20 => {
                replace_attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => bail!("egress policy replace failed: {e}"),
        }
    };

    let dest_labels: Vec<String> = destinations
        .iter()
        .map(|d| format!("{}:{}", d.name(), d.port()))
        .collect();
    let payload = serde_json::json!({
        "version": 1,
        "scope": {
            "tenant_id": inspection.scope().tenant_id(),
            "control_namespace_uuid": inspection.scope().control_namespace_uuid(),
        },
        "session_id": args.session,
        "destinations": dest_labels,
        "revision": receipt.revision(),
        "before_epoch": receipt.before_epoch(),
        "after_epoch": receipt.after_epoch(),
        "event_seq": receipt.event_seq(),
    });
    let mut bytes = serde_json::to_vec(&payload)?;
    bytes.push(b'\n');
    ensure!(
        !credential.is_empty()
            && !bytes
                .windows(credential.len())
                .any(|part| part == credential.as_bytes()),
        "egress_policy_output_unresolved"
    );
    std::io::stdout().lock().write_all(&bytes)?;
    Ok(())
}
