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
    /// Maximum DNS resolution IPs allowed per destination (1..=16, default: 16).
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(1..=16))]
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

fn build_policy_input(
    raw_allow: &[String],
    ttl_seconds: u64,
    max_resolution_ips: u8,
) -> Result<(Vec<Authority>, EgressPolicyInputV1)> {
    ensure!(
        !raw_allow.is_empty() && raw_allow.len() <= 128,
        "allow list must contain between 1 and 128 destinations"
    );
    ensure!(
        (60..=86_400 * 30).contains(&ttl_seconds),
        "ttl_seconds must be between 60 and 2592000"
    );
    let destinations: Vec<Authority> = raw_allow
        .iter()
        .map(|entry| parse_destination(entry))
        .collect::<Result<_>>()?;
    let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis())
        .context("system clock precedes Unix epoch")?;
    let not_before_ms = now_ms.saturating_sub(5_000);
    let expires_at_ms = now_ms
        .checked_add(ttl_seconds.saturating_mul(1_000))
        .context("egress policy expiry overflow")?;
    let limits = PolicyLimits::new(destinations.len(), usize::from(max_resolution_ips))
        .map_err(|_| anyhow!("invalid egress policy limits"))?;
    let policy = EgressPolicyInputV1::new(not_before_ms, expires_at_ms, &destinations, limits)
        .map_err(|e| anyhow!("invalid egress policy input: {e}"))?;
    Ok((destinations, policy))
}

pub(super) async fn execute(args: AllowEgressArgs) -> Result<()> {
    let selector = match &args.session {
        Some(session_id) => EgressPolicySelectorV1::session(session_id)
            .map_err(|_| anyhow!("invalid session UUID for egress policy"))?,
        None => EgressPolicySelectorV1::Tenant,
    };
    let ttl_seconds = args.ttl_seconds.unwrap_or(match selector {
        EgressPolicySelectorV1::Tenant => 86_400,
        EgressPolicySelectorV1::Session(_) => 3_600,
    });
    // Validate destinations, duplicates, TTL, and limits offline before network I/O.
    let (destinations, policy) =
        build_policy_input(&args.allow, ttl_seconds, args.max_resolution_ips)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        args: AllowEgressArgs,
    }

    #[test]
    fn cli_max_resolution_ips_matches_core_limit_1_to_16() {
        let ok = Wrapper::try_parse_from([
            "test",
            "--gateway",
            "http://127.0.0.1:8787",
            "--token-file",
            "/tmp/token",
            "--allow",
            "api.openai.com:443",
            "--max-resolution-ips",
            "16",
        ]);
        assert!(ok.is_ok(), "16 must be accepted");

        for bad in ["0", "17", "32"] {
            let err = Wrapper::try_parse_from([
                "test",
                "--gateway",
                "http://127.0.0.1:8787",
                "--token-file",
                "/tmp/token",
                "--allow",
                "api.openai.com:443",
                "--max-resolution-ips",
                bad,
            ]);
            assert!(err.is_err(), "--max-resolution-ips {bad} must be refused");
        }
    }

    #[test]
    fn build_policy_input_validates_multiple_destinations_and_rejects_duplicates_and_bad_hosts() {
        let (dests, _policy) = build_policy_input(
            &["api.openai.com:443".into(), "api.anthropic.com:443".into()],
            3600,
            16,
        )
        .unwrap();
        assert_eq!(dests.len(), 2);

        // Duplicate destination rejected offline (case-insensitive canonical match).
        assert!(
            build_policy_input(
                &["api.openai.com:443".into(), "API.OPENAI.COM:443".into()],
                3600,
                16,
            )
            .is_err()
        );

        // Bad destinations: IP literal, missing port, leading space, wildcard.
        for bad in [
            "1.1.1.1:443",
            "api.openai.com",
            " api.openai.com:443",
            "*.openai.com:443",
            "api.openai.com:0",
        ] {
            assert!(
                build_policy_input(&[bad.into()], 3600, 16).is_err(),
                "{bad:?} must be refused"
            );
        }
    }
}
