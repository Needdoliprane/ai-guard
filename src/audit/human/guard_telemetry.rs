//! Audited tenant-scoped read models for UI 2026 Gaps 1–3 & Egress 7-view suite:
//! - GuardPort telemetry (`GET /api/v1/human/guard/telemetry`)
//! - Pending/decided human approvals (`GET /api/v1/human/approvals`)
//! - Egress policy inventory (`GET /api/v1/human/egress/policies`)
//! - Egress attempts (`GET /api/v1/human/egress/attempts`)
//! - Egress grants (`GET /api/v1/human/egress/grants`)
//! - Egress coverage (`GET /api/v1/human/egress/coverage`)
//! - Egress summary (`GET /api/v1/human/egress/summary`)
//! - Egress read-only simulator (`POST /api/v1/human/egress/simulate`)
//!
//! Every read revalidates the caller's live scope inside a checked transaction
//! and records a durable `control.identity.access` read receipt before returning.

use super::trends::TrendWindow;
use super::*;
use crate::guard_v1::{
    kill_switch::{KillSwitchRecord, KillSwitchScope},
    wire::WireGuardDecision,
};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_TELEMETRY_EVALUATIONS: usize = 4_096;
const MAX_RECENT_KILL_SWITCHES: usize = 25;
const MAX_RECENT_EGRESS_BLOCKS: usize = 25;
const MAX_APPROVAL_ITEMS: usize = 100;
const MAX_EGRESS_POLICY_ITEMS: usize = 100;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardVerdictTotalsV1 {
    pub allow: u64,
    pub deny: u64,
    pub require_approval: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardLatencySummaryV1 {
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub samples: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardTelemetryBucketV1 {
    pub start_at: String,
    pub end_at: String,
    pub allow: u64,
    pub deny: u64,
    pub require_approval: u64,
    pub count: u64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub egress_blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardKillSwitchItemV1 {
    pub revocation_id: String,
    pub subject_kind: String,
    pub subject_label: String,
    pub subject_key: String,
    pub scope: String,
    pub project_label: Option<String>,
    pub reason: String,
    pub actor_display_name: String,
    pub revoked_at: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardKillSwitchesSummaryV1 {
    pub active_count: u64,
    pub total_count: u64,
    pub recent: Vec<GuardKillSwitchItemV1>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardEgressBlockItemV1 {
    pub id: String,
    pub destination: String,
    pub session_label: String,
    pub session_id: Option<String>,
    pub reason: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardEgressSummaryV1 {
    pub blocked_count: u64,
    pub allowed_count: u64,
    pub active_grants: u64,
    pub recent_blocks: Vec<GuardEgressBlockItemV1>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GuardTelemetryResponseV1 {
    pub version: u8,
    pub window: TrendWindow,
    pub evaluated_at: String,
    pub verdicts: GuardVerdictTotalsV1,
    pub latency_ms: GuardLatencySummaryV1,
    pub buckets: Vec<GuardTelemetryBucketV1>,
    pub kill_switches: GuardKillSwitchesSummaryV1,
    pub egress: GuardEgressSummaryV1,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanApprovalItemV1 {
    pub approval_id: String,
    pub evaluation_id: String,
    pub action_label: String,
    pub action_summary: String,
    pub requester_display_name: String,
    pub target_scope_label: String,
    pub reason_code: String,
    pub reason_message: String,
    pub policy_version: String,
    pub status: String,
    pub requested_at: String,
    pub expires_at: Option<String>,
    pub intent_digest: String,
    pub audit_hash: String,
    pub can_decide: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_workspace_slug: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanApprovalsResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub items: Vec<HumanApprovalItemV1>,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressDestinationV1 {
    pub host: String,
    pub port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressPolicyItemV1 {
    pub policy_id: String,
    pub session_id: String,
    pub session_label: String,
    pub owner_display_name: String,
    pub revision: String,
    pub status: String,
    pub default_action: String,
    pub destinations: Vec<HumanEgressDestinationV1>,
    pub updated_at: String,
    pub expires_at: Option<String>,
    pub can_manage: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressPoliciesResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub items: Vec<HumanEgressPolicyItemV1>,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HumanEgressAttemptsQueryV1 {
    pub limit: usize,
    pub cursor_seq: Option<i64>,
    pub outcome: Option<String>,
    pub session_id: Option<String>,
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressAttemptItemV1 {
    pub attempt_id: String,
    pub kind: String,
    pub decision_id: Option<String>,
    pub grant_id: Option<String>,
    pub session_id: Option<String>,
    pub session_label: String,
    pub worker_id: Option<String>,
    pub destination: String,
    pub host: String,
    pub port: Option<u16>,
    pub protocol: String,
    pub outcome: String,
    pub reason: String,
    pub policy_source: Option<String>,
    pub connection_status: String,
    pub connection_failure: Option<String>,
    pub bytes_up: Option<u64>,
    pub bytes_down: Option<u64>,
    pub duration_ms: Option<u64>,
    pub ipv4_no_route: Option<u64>,
    pub ipv6_no_route: Option<u64>,
    pub observed_at: String,
    pub audit_seq: String,
    pub can_approve: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressAttemptsResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub items: Vec<HumanEgressAttemptItemV1>,
    pub has_more: bool,
    pub next_cursor: Option<String>,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HumanEgressGrantsQueryV1 {
    pub limit: usize,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressGrantItemV1 {
    pub grant_id: String,
    pub source_kind: String,
    pub selector_kind: String,
    pub session_id: Option<String>,
    pub session_label: String,
    pub revision: Option<String>,
    pub epoch: Option<String>,
    pub status: String,
    pub destinations: Vec<HumanEgressDestinationV1>,
    pub approver_display_name: String,
    pub reason: Option<String>,
    pub issued_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub can_revoke: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressGrantsResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub items: Vec<HumanEgressGrantItemV1>,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressBrokerProxyCoverageV1 {
    pub status: String,
    pub open_channels: u64,
    pub last_channel_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressMediatorCoverageV1 {
    pub status: String,
    pub revocation_latency_max_seconds: u64,
    pub enforces_pinned_ip_dial: bool,
    pub enforces_ssrf_block: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressDirectSensorCoverageV1 {
    pub status: String,
    pub backend: String,
    pub host_platform: String,
    pub observed_drops_total: u64,
    pub last_observation_at: Option<String>,
    pub honesty_note: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressTlsCoverageV1 {
    pub mode: String,
    pub inspects_payload: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressRemoteToolsCoverageV1 {
    pub web_tools_mediated: bool,
    pub mcp_remote_mediated: bool,
    pub uncovered_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressCoverageResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub default_policy: String,
    pub enforcement_mode: String,
    pub broker_proxy: HumanEgressBrokerProxyCoverageV1,
    pub web_egress_mediator: HumanEgressMediatorCoverageV1,
    pub direct_attempt_sensor: HumanEgressDirectSensorCoverageV1,
    pub tls_inspection: HumanEgressTlsCoverageV1,
    pub remote_tools: HumanEgressRemoteToolsCoverageV1,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressSummaryResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub active_policies: u64,
    pub active_grants: u64,
    pub pending_reviews: u64,
    pub allowed_attempts: u64,
    pub denied_attempts: u64,
    pub direct_drops: u64,
    pub revoking_policies: u64,
    pub active_kill_switches: u64,
    pub default_deny_active: bool,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone)]
pub(crate) struct HumanEgressSimulateInputV1 {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HumanEgressSimulateResponseV1 {
    pub version: u8,
    pub evaluated_at: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub session_id: Option<String>,
    pub verdict: String,
    pub reason_code: String,
    pub matched_policy_id: Option<String>,
    pub matched_grant_id: Option<String>,
    pub ssrf_blocked: bool,
    pub mutated: bool,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Deserialize)]
struct StoredWireDestination {
    name: String,
    port: u16,
}

#[derive(Deserialize)]
struct StoredWirePolicyView {
    #[serde(default)]
    not_before_ms: u64,
    expires_at_ms: u64,
    #[serde(default)]
    destinations: Vec<StoredWireDestination>,
}

fn load_kept_denied_attempt_ids(tx: &Connection) -> anyhow::Result<HashSet<String>> {
    let mut kept = HashSet::new();
    let mut stmt = tx.prepare(
        "SELECT json_extract(payload, '$.data.attempt_id')
           FROM events
          WHERE kind = ?1
          ORDER BY seq DESC
          LIMIT 4096",
    )?;
    let mut rows = stmt.query([crate::audit::guard_v1::EGRESS_REVIEW_KEPT_DENIED_KIND])?;
    while let Some(row) = rows.next()? {
        if let Ok(Some(id)) = row.get::<_, Option<String>>(0) {
            kept.insert(id);
        }
    }
    Ok(kept)
}

fn table_exists(tx: &Connection, name: &str) -> anyhow::Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )?)
}

fn window_layout(window: TrendWindow) -> (i32, TimeDelta) {
    match window {
        TrendWindow::Hour => (12, TimeDelta::minutes(5)),
        TrendWindow::SixHours => (12, TimeDelta::minutes(30)),
        TrendWindow::Day => (24, TimeDelta::hours(1)),
        TrendWindow::Week => (7, TimeDelta::days(1)),
    }
}

fn format_rfc3339_ms(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
        .to_rfc3339()
}

fn percentile_ms(samples_us: &[u64], pct: f64) -> Option<f64> {
    if samples_us.is_empty() {
        return None;
    }
    let idx = (((samples_us.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(samples_us.len() - 1);
    let ms = (samples_us[idx] as f64) / 1_000.0;
    Some((ms * 10.0).round() / 10.0)
}

fn latency_percentiles(samples_us: &mut [u64]) -> (Option<f64>, Option<f64>) {
    samples_us.sort_unstable();
    (
        percentile_ms(samples_us, 0.50),
        percentile_ms(samples_us, 0.95),
    )
}

/// Truncate `raw` so its UTF-16 code-unit length (matching JS `string.length` in
/// `front/src/guard-telemetry-model.ts`) never exceeds `max_utf16_units` (`AUD-GUARD-007`).
fn truncate_chars(raw: &str, max_utf16_units: usize) -> String {
    let mut out = String::new();
    let mut used_units = 0usize;
    for ch in raw.chars() {
        let u = ch.len_utf16();
        if used_units + u > max_utf16_units {
            break;
        }
        out.push(ch);
        used_units += u;
    }
    out
}

fn friendly_actor_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "System".into();
    }
    truncate_chars(trimmed.strip_prefix("user:").unwrap_or(trimmed), 160)
}

fn friendly_subject_label(subject_kind: &str, subject_key: &str) -> String {
    let stripped = subject_key
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(subject_key);
    let short = if uuid::Uuid::parse_str(stripped).is_ok() {
        stripped.chars().take(8).collect::<String>()
    } else if stripped.chars().count() > 36 {
        stripped.chars().take(32).collect::<String>()
    } else {
        stripped.to_owned()
    };
    let kind_title = match subject_kind {
        "mission" => "Mission",
        "data_workspace" => "Workspace",
        "agent" => "Agent",
        "principal" => "Principal",
        "session" => "Session",
        "tenant" => "Tenant",
        other => other,
    };
    truncate_chars(&format!("{kind_title} {short}"), 160)
}

fn friendly_scope_label(target_scope: &str) -> String {
    let trimmed = target_scope.trim();
    if trimmed.is_empty() {
        return "Tenant scope".into();
    }
    truncate_chars(trimmed, 64)
}

fn friendly_action_label(reason_code: &str, target_scope: &str) -> String {
    if !target_scope.trim().is_empty() {
        let base = target_scope
            .split(':')
            .next()
            .unwrap_or(target_scope)
            .trim();
        if !base.is_empty() && base.chars().count() <= 48 {
            return truncate_chars(&format!("Action {base}"), 160);
        }
    }
    let fallback = match reason_code {
        "APPROVAL_REQUIRED" | "POLICY_APPROVAL_REQUIRED" => "High-impact action approval".into(),
        other if !other.trim().is_empty() => other.replace('_', " ").to_ascii_lowercase(),
        _ => "Action approval".into(),
    };
    truncate_chars(&fallback, 160)
}

fn session_permitted_for_scope(
    tx: &Connection,
    current: &AuthorizedScopeV1,
    admin_org_view: bool,
    session_id: Option<&str>,
) -> anyhow::Result<bool> {
    let Some(sid) = session_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(admin_org_view);
    };
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: sid.to_owned(),
    };
    let Ok(resource_key) = resource.key() else {
        return Ok(false);
    };
    let grant: Option<ResourceGrantV1> = identity::json_row(
        tx,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource_key,
    )?;
    match &grant {
        Some(grant) => {
            if grant.organization_scope != current.organization_scope() {
                return Ok(false);
            }
            Ok(admin_org_view || current.permits_resource(grant, ResourcePermissionV1::Metadata))
        }
        None => Ok(admin_org_view),
    }
}

/// Mediated egress rules govern opaque TCP CONNECT tunnels (`EGRESS_CONTROL.md`).
/// Never infer TLS/HTTPS inspection solely from destination port 443 (`CDX-GUARD-020`).
fn protocol_for_port(_port: u16) -> &'static str {
    "tcp"
}

pub(crate) type DataWorkspaceScopePredicate<'a> = &'a dyn Fn(Option<&str>, Option<&str>) -> bool;

fn event_data_workspace(data: &serde_json::Value) -> (Option<&str>, Option<&str>) {
    let dws_id = data
        .get("data_workspace_id")
        .or_else(|| data.pointer("/request/data_workspace_id"))
        .or_else(|| data.pointer("/grant/data_workspace_id"))
        .and_then(|v| v.as_str());
    let dws_slug = data
        .get("data_workspace_slug")
        .or_else(|| data.pointer("/request/data_workspace_slug"))
        .or_else(|| data.pointer("/grant/data_workspace_slug"))
        .and_then(|v| v.as_str());
    (dws_id, dws_slug)
}

pub(crate) type DataWorkspaceVisibilityPredicate<'a> =
    &'a dyn Fn(Option<&str>, Option<&str>) -> bool;

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn modern_guard_telemetry(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
        live_kill_switches: &[KillSwitchRecord],
        ks_visible: Option<&dyn Fn(&GuardKillSwitchItemV1) -> bool>,
        egress_visible: Option<DataWorkspaceScopePredicate<'_>>,
        redactor: &Redactor,
    ) -> anyhow::Result<GuardTelemetryResponseV1> {
        self.modern_guard_telemetry_at(
            access,
            scope,
            window,
            live_kill_switches,
            ks_visible,
            egress_visible,
            redactor,
            Utc::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn modern_guard_telemetry_at(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
        live_kill_switches: &[KillSwitchRecord],
        ks_visible: Option<&dyn Fn(&GuardKillSwitchItemV1) -> bool>,
        egress_visible: Option<DataWorkspaceScopePredicate<'_>>,
        redactor: &Redactor,
        evaluated_at: DateTime<Utc>,
    ) -> anyhow::Result<GuardTelemetryResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));
            let (bucket_count, bucket_width) = window_layout(window);
            let window_start = evaluated_at - bucket_width * bucket_count;
            // Stored observations have millisecond precision. Use the same half-open
            // interval as the histogram and filter before imposing the sample cap.
            let ceil_ms = |t: DateTime<Utc>| {
                t.timestamp_millis()
                    + i64::from(!t.timestamp_subsec_nanos().is_multiple_of(1_000_000))
            };
            let window_start_ms = ceil_ms(window_start);
            let window_end_ms = ceil_ms(evaluated_at);
            let window_start_rfc = window_start.to_rfc3339();

            struct BucketAcc {
                start_at: DateTime<Utc>,
                end_at: DateTime<Utc>,
                allow: u64,
                deny: u64,
                require_approval: u64,
                egress_blocked: u64,
                durations_us: Vec<u64>,
            }
            let mut accs: Vec<BucketAcc> = (0..bucket_count)
                .map(|index| {
                    let start_at = evaluated_at - bucket_width * (bucket_count - index);
                    BucketAcc {
                        start_at,
                        end_at: start_at + bucket_width,
                        allow: 0,
                        deny: 0,
                        require_approval: 0,
                        egress_blocked: 0,
                        durations_us: Vec::new(),
                    }
                })
                .collect();

            let mut verdicts = GuardVerdictTotalsV1 {
                allow: 0,
                deny: 0,
                require_approval: 0,
            };
            let mut all_durations_us: Vec<u64> = Vec::new();

            if admin_org_view && table_exists(tx, "guard_v1_evaluations")? {
                let mut stmt = tx.prepare(
                    "SELECT g.decision, g.observed_at_ms, json_extract(e.payload,'$.data.duration_us')
                       FROM guard_v1_evaluations g
                       LEFT JOIN events e ON e.seq = g.audit_seq
                      WHERE g.observed_at_ms >= ?1 AND g.observed_at_ms < ?2
                      ORDER BY g.observed_at_ms DESC, g.audit_seq DESC
                      LIMIT ?3",
                )?;
                let mut rows = stmt.query(params![
                    window_start_ms,
                    window_end_ms,
                    i64::try_from(MAX_TELEMETRY_EVALUATIONS)?
                ])?;
                while let Some(row) = rows.next()? {
                    let decision_str: String = row.get(0)?;
                    let observed_ms: i64 = row.get(1)?;
                    let duration_us: Option<u64> =
                        row.get::<_, Option<i64>>(2)?.and_then(|v| u64::try_from(v).ok());
                    let Some(decision) = WireGuardDecision::from_str_checked(&decision_str) else {
                        continue;
                    };
                    match decision {
                        WireGuardDecision::Allow => verdicts.allow += 1,
                        WireGuardDecision::Deny => verdicts.deny += 1,
                        WireGuardDecision::RequireApproval => verdicts.require_approval += 1,
                    }
                    if let Some(dur) = duration_us {
                        all_durations_us.push(dur);
                    }
                    if let Some(ts) = Utc.timestamp_millis_opt(observed_ms).single() {
                        let idx = accs.partition_point(|b| b.end_at <= ts);
                        if let Some(bucket) = accs.get_mut(idx).filter(|b| b.start_at <= ts) {
                            match decision {
                                WireGuardDecision::Allow => bucket.allow += 1,
                                WireGuardDecision::Deny => bucket.deny += 1,
                                WireGuardDecision::RequireApproval => bucket.require_approval += 1,
                            }
                            if let Some(dur) = duration_us {
                                bucket.durations_us.push(dur);
                            }
                        }
                    }
                }
            }

            // Kill switches: merge durable `guard_v1_revocations` + live in-memory records
            // strictly for administration contexts holding ReadTenantMetadata or ApproveEgress.
            let mut ks_by_id: BTreeMap<String, (i64, GuardKillSwitchItemV1)> = BTreeMap::new();
            if admin_org_view && table_exists(tx, "guard_v1_revocations")? {
                let mut stmt = tx.prepare(
                    "SELECT revocation_id, subject_kind, subject_key, scope, project_id,
                            reason, actor_id, revoked_at_ms
                       FROM guard_v1_revocations
                      ORDER BY revoked_at_ms DESC, audit_seq DESC
                      LIMIT 500",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let rev_id: String = row.get(0)?;
                    let subject_kind: String = row.get(1)?;
                    let subject_key: String = row.get(2)?;
                    let scope_str: String = row.get(3)?;
                    let project_id: Option<String> = row.get(4)?;
                    let reason: String = row.get(5)?;
                    let actor_id: String = row.get(6)?;
                    let revoked_at_ms: i64 = row.get(7)?;
                    let normalized_scope = if scope_str == "project" || project_id.is_some() {
                        "project".to_owned()
                    } else {
                        "global".to_owned()
                    };
                    // GuardPort revocations persisted in `guard_v1_revocations` are monotonic
                    // and permanently enforced on every `/v1/evaluate` call, including across restarts.
                    let active = true;
                    let bounded_rev_id = truncate_chars(&rev_id, 128);
                    let bounded_subject_kind = truncate_chars(&subject_kind, 32);
                    let bounded_subject_key = truncate_chars(&subject_key, 256);
                    ks_by_id.insert(
                        bounded_rev_id.clone(),
                        (
                            revoked_at_ms,
                            GuardKillSwitchItemV1 {
                                revocation_id: bounded_rev_id,
                                subject_label: friendly_subject_label(
                                    &bounded_subject_kind,
                                    &bounded_subject_key,
                                ),
                                subject_kind: bounded_subject_kind,
                                subject_key: bounded_subject_key,
                                scope: normalized_scope,
                                project_label: project_id.map(|p| {
                                    if uuid::Uuid::parse_str(&p).is_ok() {
                                        format!("Project {}", &p[..8])
                                    } else {
                                        truncate_chars(&p, 160)
                                    }
                                }),
                                reason: truncate_chars(&reason, 512),
                                actor_display_name: friendly_actor_label(&actor_id),
                                revoked_at: format_rfc3339_ms(revoked_at_ms),
                                active,
                            },
                        ),
                    );
                }
            }
            if admin_org_view {
                for live in live_kill_switches {
                    if live.scope.tenant_id() != self.tenant_id {
                        continue;
                    }
                    let bounded_live_id = truncate_chars(&live.revocation_id, 128);
                    if let Some((_, item)) = ks_by_id.get_mut(&bounded_live_id) {
                        item.active = true;
                        continue;
                    }
                    let (subject_kind, subject_key, scope_str, project_label) = match &live.scope {
                        KillSwitchScope::Tenant { tenant_id } => (
                            "tenant".to_owned(),
                            tenant_id.clone(),
                            "global".to_owned(),
                            None,
                        ),
                        KillSwitchScope::Mission { mission_id, .. } => (
                            "mission".to_owned(),
                            format!("mission:{mission_id}"),
                            "global".to_owned(),
                            None,
                        ),
                        KillSwitchScope::DataWorkspace {
                            data_workspace_id, ..
                        } => (
                            "data_workspace".to_owned(),
                            format!("data_workspace:{data_workspace_id}"),
                            "global".to_owned(),
                            None,
                        ),
                        KillSwitchScope::Subject {
                            subject_kind,
                            subject_key,
                            ..
                        } => (
                            subject_kind.clone(),
                            subject_key.clone(),
                            "global".to_owned(),
                            None,
                        ),
                        KillSwitchScope::ProjectSubject {
                            project_id,
                            subject_kind,
                            subject_key,
                            ..
                        } => (
                            subject_kind.clone(),
                            subject_key.clone(),
                            "project".to_owned(),
                            Some(if uuid::Uuid::parse_str(project_id).is_ok() {
                                format!("Project {}", &project_id[..8])
                            } else {
                                truncate_chars(project_id, 160)
                            }),
                        ),
                        KillSwitchScope::WorkerEgress {
                            session_id,
                            worker_id,
                            ..
                        } => (
                            "session".to_owned(),
                            format!("session:{session_id}:worker:{worker_id}"),
                            "global".to_owned(),
                            None,
                        ),
                    };
                    let bounded_subject_kind = truncate_chars(&subject_kind, 32);
                    let bounded_subject_key = truncate_chars(&subject_key, 256);
                    ks_by_id.insert(
                        bounded_live_id.clone(),
                        (
                            live.revoked_at_ms,
                            GuardKillSwitchItemV1 {
                                revocation_id: bounded_live_id,
                                subject_label: friendly_subject_label(
                                    &bounded_subject_kind,
                                    &bounded_subject_key,
                                ),
                                subject_kind: bounded_subject_kind,
                                subject_key: bounded_subject_key,
                                scope: scope_str,
                                project_label,
                                reason: truncate_chars(&live.reason, 512),
                                actor_display_name: friendly_actor_label(&live.actor_id),
                                revoked_at: format_rfc3339_ms(live.revoked_at_ms),
                                active: true,
                            },
                        ),
                    );
                }
            }
            let mut ks_vec: Vec<(i64, GuardKillSwitchItemV1)> = ks_by_id.into_values().collect();
            // CLD-047: scope filter before the counters and the `recent` window.
            if let Some(visible) = ks_visible {
                ks_vec.retain(|(_, item)| visible(item));
            }
            ks_vec.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.revocation_id.cmp(&b.1.revocation_id))
            });
            let total_ks = ks_vec.len() as u64;
            let active_ks = ks_vec.iter().filter(|(_, item)| item.active).count() as u64;
            let recent_ks: Vec<GuardKillSwitchItemV1> = ks_vec
                .into_iter()
                .take(MAX_RECENT_KILL_SWITCHES)
                .map(|(_, item)| item)
                .collect();

            // Egress telemetry from `events` (`egress.decision`, `egress.grant.issued/revoked`),
            // strictly scoped by organization and per-session resource ACLs.
            let mut egress_blocked: u64 = 0;
            let mut egress_allowed: u64 = 0;
            let mut recent_blocks: Vec<GuardEgressBlockItemV1> = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT received_at, payload
                       FROM events
                      WHERE kind = ?1 AND received_at >= ?2
                      ORDER BY seq DESC
                      LIMIT 2000",
                )?;
                let mut rows = stmt.query(params![
                    crate::audit::egress_decisions::DECISION_KIND,
                    &window_start_rfc
                ])?;
                while let Some(row) = rows.next()? {
                    let received_at: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    let session_id = event.session_id.clone().or_else(|| {
                        event
                            .data
                            .pointer("/request/binding/session_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    });
                    if !session_permitted_for_scope(tx, &current, admin_org_view, session_id.as_deref())?
                    {
                        continue;
                    }
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = event_data_workspace(&event.data);
                        if !visible(dws_id, dws_slug) {
                            continue;
                        }
                    }
                    let outcome = event
                        .data
                        .pointer("/decision/outcome")
                        .and_then(|v| v.as_str())
                        .unwrap_or("deny");
                    if outcome == "allow" {
                        egress_allowed += 1;
                    } else {
                        egress_blocked += 1;
                        if let Ok(parsed) = DateTime::parse_from_rfc3339(&received_at) {
                            let ts = parsed.with_timezone(&Utc);
                            let idx = accs.partition_point(|b| b.end_at <= ts);
                            if let Some(bucket) = accs.get_mut(idx).filter(|b| b.start_at <= ts) {
                                bucket.egress_blocked += 1;
                            }
                        }
                        if recent_blocks.len() < MAX_RECENT_EGRESS_BLOCKS {
                            let destination = truncate_chars(
                                event
                                    .data
                                    .pointer("/request/authority")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown"),
                                256,
                            );
                            let reason = truncate_chars(
                                event
                                    .data
                                    .pointer("/decision/reason")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("policy_denied"),
                                256,
                            );
                            let session_label = match &session_id {
                                Some(sid) => truncate_chars(
                                    &format_resource_display_name(&ResourceRefV1 {
                                        kind: ResourceKindV1::Session,
                                        resource_id: sid.clone(),
                                    }),
                                    160,
                                ),
                                None => "Unbound session".into(),
                            };
                            recent_blocks.push(GuardEgressBlockItemV1 {
                                id: truncate_chars(&event.id, 128),
                                destination,
                                session_label,
                                session_id: session_id.map(|s| truncate_chars(&s, 128)),
                                reason,
                                observed_at: received_at,
                            });
                        }
                    }
                }
            }

            let mut active_grant_ids: HashSet<String> = HashSet::new();
            let now_ms = evaluated_at.timestamp_millis();
            {
                let mut stmt = tx.prepare(
                    "SELECT kind, payload
                       FROM events
                      WHERE kind IN (?1, ?2)
                      ORDER BY seq ASC
                      LIMIT 4096",
                )?;
                let mut rows = stmt.query(params![
                    crate::audit::egress_decisions::GRANT_ISSUED_KIND,
                    crate::audit::egress_decisions::GRANT_REVOKED_KIND
                ])?;
                while let Some(row) = rows.next()? {
                    let kind: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    if kind == crate::audit::egress_decisions::GRANT_ISSUED_KIND {
                        let gid = event
                            .data
                            .pointer("/grant/grant_id")
                            .or_else(|| event.data.get("grant_id"))
                            .and_then(|v| v.as_str());
                        let Some(gid) = gid else {
                            continue;
                        };
                        let grant_session_id = event
                            .data
                            .pointer("/grant/binding/session_id")
                            .and_then(|v| v.as_str())
                            .or(event.session_id.as_deref());
                        if !session_permitted_for_scope(tx, &current, admin_org_view, grant_session_id)?
                        {
                            continue;
                        }
                        if let Some(visible) = egress_visible {
                            let (dws_id, dws_slug) = event_data_workspace(&event.data);
                            if !visible(dws_id, dws_slug) {
                                continue;
                            }
                        }
                        let not_before = event
                            .data
                            .pointer("/grant/not_before_ms")
                            .or_else(|| event.data.get("not_before_ms"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let expires_at = event
                            .data
                            .pointer("/grant/expires_at_ms")
                            .or_else(|| event.data.get("expires_at_ms"))
                            .and_then(|v| v.as_i64());
                        let active_window =
                            not_before <= now_ms && expires_at.is_none_or(|exp| exp > now_ms);
                        if active_window {
                            active_grant_ids.insert(gid.to_owned());
                        }
                    } else if let Some(gid) = event
                        .data
                        .get("grant_id")
                        .or_else(|| event.data.pointer("/grant/grant_id"))
                        .and_then(|v| v.as_str())
                    {
                        active_grant_ids.remove(gid);
                    }
                }
            }

            let latency_ms = {
                let (p50, p95) = latency_percentiles(&mut all_durations_us);
                GuardLatencySummaryV1 {
                    samples: all_durations_us.len() as u64,
                    p50,
                    p95,
                }
            };
            let buckets: Vec<GuardTelemetryBucketV1> = accs
                .into_iter()
                .map(|mut b| {
                    let count = b.allow + b.deny + b.require_approval;
                    let (p50_ms, p95_ms) = latency_percentiles(&mut b.durations_us);
                    GuardTelemetryBucketV1 {
                        start_at: b.start_at.to_rfc3339(),
                        end_at: b.end_at.to_rfc3339(),
                        allow: b.allow,
                        deny: b.deny,
                        require_approval: b.require_approval,
                        count,
                        p50_ms,
                        p95_ms,
                        egress_blocked: b.egress_blocked,
                    }
                })
                .collect();

            let result_count = buckets.len().min(HUMAN_MAX_PAGE_ITEMS);
            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "events",
                result_count,
                redactor,
            )?;

            Ok(GuardTelemetryResponseV1 {
                version: 1,
                window,
                evaluated_at: evaluated_at.to_rfc3339(),
                verdicts,
                latency_ms,
                buckets,
                kill_switches: GuardKillSwitchesSummaryV1 {
                    active_count: active_ks,
                    total_count: total_ks,
                    recent: recent_ks,
                },
                egress: GuardEgressSummaryV1 {
                    blocked_count: egress_blocked,
                    allowed_count: egress_allowed,
                    active_grants: active_grant_ids.len() as u64,
                    recent_blocks,
                },
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_approvals(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanApprovalsResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let now_ms = evaluated_at.timestamp_millis();
            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_approvals = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveLaunch));
            let can_decide = is_admin && current.has_capability(HumanCapabilityV1::ApproveLaunch);

            let mut human_decisions: HashMap<String, String> = HashMap::new();
            let mut consumed_prev: HashSet<String> = HashSet::new();
            let mut items: Vec<HumanApprovalItemV1> = Vec::new();

            if admin_approvals && table_exists(tx, "guard_v1_evaluations")? {
                {
                    let mut stmt = tx.prepare(
                        "SELECT payload FROM events WHERE kind = ?1 ORDER BY seq ASC",
                    )?;
                    let mut rows = stmt.query([crate::audit::guard_v1::APPROVAL_DECISION_KIND])?;
                    while let Some(row) = rows.next()? {
                        let payload: String = row.get(0)?;
                        if let Ok(event) = serde_json::from_str::<Event>(&payload)
                            && let (Some(eval_id), Some(decision)) = (
                                event.data.get("evaluation_id").and_then(|v| v.as_str()),
                                event.data.get("decision").and_then(|v| v.as_str()),
                            )
                        {
                            human_decisions
                                .entry(eval_id.to_owned())
                                .or_insert_with(|| decision.to_owned());
                        }
                    }
                }
                {
                    let mut stmt = tx.prepare(
                        "SELECT json_extract(payload,'$.data.consumed_approval_evaluation_id')
                           FROM events
                          WHERE kind = ?1
                            AND json_extract(payload,'$.data.decision') = 'allow'
                            AND json_extract(payload,'$.data.consumed_approval_evaluation_id') IS NOT NULL",
                    )?;
                    let mut rows = stmt.query([crate::audit::guard_v1::EVALUATE_KIND])?;
                    while let Some(row) = rows.next()? {
                        if let Ok(Some(prev_id)) = row.get::<_, Option<String>>(0) {
                            consumed_prev.insert(prev_id);
                        }
                    }
                }
                let mut stmt = tx.prepare(
                    "SELECT g.evaluation_id, g.action_id, g.reason_code, g.reason_message,
                            g.policy_version, g.target_scope, g.intent_digest, g.expires_at_ms,
                            g.observed_at_ms, g.audit_hash,
                            json_extract(e.payload,'$.data.data_workspace_id'),
                            json_extract(e.payload,'$.data.data_workspace_slug')
                       FROM guard_v1_evaluations g
                       LEFT JOIN events e ON e.seq = g.audit_seq
                      WHERE g.decision = 'require_approval'
                      ORDER BY g.observed_at_ms DESC, g.audit_seq DESC
                      LIMIT ?1",
                )?;
                let mut rows = stmt.query([i64::try_from(MAX_APPROVAL_ITEMS)?])?;
                while let Some(row) = rows.next()? {
                    let evaluation_id: String = row.get(0)?;
                    let action_id: String = row.get(1)?;
                    let reason_code: String = row.get(2)?;
                    let reason_message: String = row.get(3)?;
                    let policy_version: String = row.get(4)?;
                    let target_scope: String = row.get(5)?;
                    let intent_digest: String = row.get(6)?;
                    let expires_at_ms: Option<i64> = row.get(7)?;
                    let observed_at_ms: i64 = row.get(8)?;
                    let audit_hash: String = row.get(9)?;
                    let data_workspace_id: Option<String> = row.get(10)?;
                    let data_workspace_slug: Option<String> = row.get(11)?;

                    let status = match human_decisions.get(&evaluation_id).map(String::as_str) {
                        Some("approve") => "approved",
                        Some("deny") => "denied",
                        _ if consumed_prev.contains(&evaluation_id) => "approved_remote",
                        _ if expires_at_ms.is_some_and(|exp| exp <= now_ms) => "expired",
                        _ => "pending",
                    }
                    .to_owned();

                    let action_label = friendly_action_label(&reason_code, &target_scope);
                    let action_summary = truncate_chars(
                        if !reason_message.trim().is_empty() {
                            &reason_message
                        } else {
                            ""
                        },
                        512,
                    );
                    let action_summary = if action_summary.is_empty() {
                        truncate_chars(
                            &format!("Action {action_id} requires operator approval"),
                            512,
                        )
                    } else {
                        action_summary
                    };
                    let requester_display_name =
                        truncate_chars(&friendly_scope_label(&target_scope), 160);
                    let bounded_eval_id = truncate_chars(&evaluation_id, 128);

                    items.push(HumanApprovalItemV1 {
                        approval_id: bounded_eval_id.clone(),
                        evaluation_id: bounded_eval_id,
                        action_label,
                        action_summary,
                        requester_display_name,
                        target_scope_label: truncate_chars(&friendly_scope_label(&target_scope), 160),
                        reason_code: truncate_chars(&reason_code, 128),
                        reason_message: truncate_chars(&reason_message, 1024),
                        policy_version: truncate_chars(&policy_version, 64),
                        status: status.clone(),
                        requested_at: format_rfc3339_ms(observed_at_ms),
                        expires_at: expires_at_ms.filter(|v| *v > 0).map(format_rfc3339_ms),
                        intent_digest: truncate_chars(&intent_digest, 128),
                        audit_hash: truncate_chars(&audit_hash, 128),
                        can_decide: can_decide && status == "pending",
                        data_workspace_id,
                        data_workspace_slug,
                    });
                }
            }

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                items.len().min(HUMAN_MAX_PAGE_ITEMS),
                redactor,
            )?;

            Ok(HumanApprovalsResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                items,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_policies(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        egress_visible: Option<DataWorkspaceVisibilityPredicate<'_>>,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressPoliciesResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let now_ms = u64::try_from(evaluated_at.timestamp_millis().max(0)).unwrap_or(0);
            let is_admin = current.mode() == ContextModeV1::Administration;
            let can_manage = is_admin && current.has_capability(HumanCapabilityV1::ApproveEgress);
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));

            let mut items: Vec<HumanEgressPolicyItemV1> = Vec::new();
            if table_exists(tx, "egress_policy_heads")?
                && table_exists(tx, "egress_policy_revisions")?
            {
                let mut stmt = tx.prepare(
                    "SELECT h.scope_kind, h.scope_id, h.revision, h.state,
                            r.policy_json, e.received_at, e.payload
                       FROM egress_policy_heads h
                       JOIN egress_policy_revisions r
                         ON r.scope_kind = h.scope_kind
                        AND r.scope_id = h.scope_id
                        AND r.revision = h.revision
                       JOIN events e ON e.seq = h.event_seq
                      ORDER BY h.event_seq DESC
                      LIMIT ?1",
                )?;
                let mut rows = stmt.query([i64::try_from(MAX_EGRESS_POLICY_ITEMS)?])?;
                while let Some(row) = rows.next()? {
                    let scope_kind: String = row.get(0)?;
                    let scope_id: String = row.get(1)?;
                    let revision: i64 = row.get(2)?;
                    let state: String = row.get(3)?;
                    let policy_json: String = row.get(4)?;
                    let updated_at: String = row.get(5)?;
                    let event_payload: String = row.get(6)?;
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = serde_json::from_str::<Event>(&event_payload)
                            .ok()
                            .map(|ev| {
                                let (i, s) = event_data_workspace(&ev.data);
                                (i.map(str::to_owned), s.map(str::to_owned))
                            })
                            .unwrap_or((None, None));
                        if !visible(dws_id.as_deref(), dws_slug.as_deref()) {
                            continue;
                        }
                    }

                    let (policy_id, session_id, session_label, owner_display_name) =
                        if scope_kind == "tenant" {
                            if !admin_org_view {
                                continue;
                            }
                            (
                                format!("tenant:{}:r{}", self.tenant_id, revision),
                                "tenant".to_owned(),
                                format!("Tenant {}", format_tenant_display_name(&self.tenant_id)),
                                "Tenant ceiling".to_owned(),
                            )
                        } else {
                            let resource = ResourceRefV1 {
                                kind: ResourceKindV1::Session,
                                resource_id: scope_id.clone(),
                            };
                            let resource_key = resource.key()?;
                            let grant: Option<ResourceGrantV1> = identity::json_row(
                                tx,
                                "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
                                &resource_key,
                            )?;
                            let owner_name = match &grant {
                                Some(grant) => {
                                    if grant.organization_scope != current.organization_scope() {
                                        continue;
                                    }
                                    if !admin_org_view
                                        && !current
                                            .permits_resource(grant, ResourcePermissionV1::Metadata)
                                    {
                                        continue;
                                    }
                                    grant
                                        .owner
                                        .key()
                                        .ok()
                                        .and_then(|k| {
                                            identity::json_row::<HumanAccountV1>(
                                                tx,
                                                "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
                                                &k,
                                            )
                                            .ok()
                                            .flatten()
                                        })
                                        .map(|a| a.display_name)
                                        .unwrap_or_else(|| "Session owner".into())
                                }
                                None if admin_org_view => "Tenant operator".into(),
                                None => continue,
                            };
                            (
                                format!("session:{scope_id}:r{revision}"),
                                scope_id.clone(),
                                format_resource_display_name(&resource),
                                owner_name,
                            )
                        };

                    let parsed: StoredWirePolicyView = serde_json::from_str(&policy_json)?;
                    let status = if state == "revoke_requested" {
                        "revoke_requested"
                    } else if parsed.expires_at_ms <= now_ms {
                        "expired"
                    } else {
                        "active"
                    }
                    .to_owned();
                    let destinations = parsed
                        .destinations
                        .into_iter()
                        .map(|d| HumanEgressDestinationV1 {
                            protocol: protocol_for_port(d.port).to_owned(),
                            host: d.name,
                            port: d.port,
                        })
                        .collect();
                    let expires_at = i64::try_from(parsed.expires_at_ms)
                        .ok()
                        .filter(|v| *v > 0)
                        .map(format_rfc3339_ms);

                    items.push(HumanEgressPolicyItemV1 {
                        policy_id,
                        session_id,
                        session_label,
                        owner_display_name,
                        revision: revision.to_string(),
                        status,
                        default_action: "deny".to_owned(),
                        destinations,
                        updated_at,
                        expires_at,
                        can_manage,
                    });
                }
            }

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                items.len().min(HUMAN_MAX_PAGE_ITEMS),
                redactor,
            )?;

            Ok(HumanEgressPoliciesResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                items,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_attempts(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        query: &HumanEgressAttemptsQueryV1,
        egress_visible: Option<DataWorkspaceVisibilityPredicate<'_>>,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressAttemptsResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;
            let kept_denied_ids = load_kept_denied_attempt_ids(tx)?;

            let evaluated_at = Utc::now();
            let is_admin = current.mode() == ContextModeV1::Administration;
            let can_approve = is_admin && current.has_capability(HumanCapabilityV1::ApproveEgress);
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));

            if let Some(req_sid) = query.session_id.as_deref()
                && !session_permitted_for_scope(tx, &current, admin_org_view, Some(req_sid))?
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }

            let limit = query.limit.clamp(1, HUMAN_MAX_PAGE_ITEMS);
            let host_filter = query
                .host
                .as_deref()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty());

            // Preload recent connection & close observations indexed by decision_id so each
            // decision correlates honestly with observed connection & transfer metrics.
            struct ConnObs {
                connected: bool,
                failure: Option<String>,
            }
            struct CloseObs {
                bytes_up: u64,
                bytes_down: u64,
                duration_ms: u64,
            }
            let mut conn_by_decision: HashMap<String, ConnObs> = HashMap::new();
            let mut close_by_decision: HashMap<String, CloseObs> = HashMap::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT kind, payload
                       FROM events
                      WHERE kind IN ('egress.connection', 'egress.closed')
                      ORDER BY seq DESC
                      LIMIT 4096",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let kind: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    let Some(dec_id) = event.data.get("decision_id").and_then(|v| v.as_str())
                    else {
                        continue;
                    };
                    if kind == "egress.connection" {
                        conn_by_decision
                            .entry(dec_id.to_owned())
                            .or_insert_with(|| ConnObs {
                                connected: event
                                    .data
                                    .get("connected")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                                failure: event
                                    .data
                                    .get("failure")
                                    .and_then(|v| v.as_str())
                                    .map(|s| truncate_chars(s, 128)),
                            });
                    } else if kind == "egress.closed" {
                        close_by_decision
                            .entry(dec_id.to_owned())
                            .or_insert_with(|| CloseObs {
                                bytes_up: event
                                    .data
                                    .get("bytes_up")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0),
                                bytes_down: event
                                    .data
                                    .get("bytes_down")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0),
                                duration_ms: event
                                    .data
                                    .get("duration_ms")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0),
                            });
                    }
                }
            }

            let mut items: Vec<HumanEgressAttemptItemV1> = Vec::new();
            let mut has_more = false;
            let mut last_seq: Option<i64> = None;

            let sql = if query.cursor_seq.is_some() {
                "SELECT seq, received_at, kind, payload
                   FROM events
                  WHERE kind IN (?1, 'egress.direct_attempts')
                    AND seq < ?2
                  ORDER BY seq DESC
                  LIMIT 2048"
            } else {
                "SELECT seq, received_at, kind, payload
                   FROM events
                  WHERE kind IN (?1, 'egress.direct_attempts')
                  ORDER BY seq DESC
                  LIMIT 2048"
            };
            let mut stmt = tx.prepare(sql)?;
            let mut rows = if let Some(cseq) = query.cursor_seq {
                stmt.query(params![crate::audit::egress_decisions::DECISION_KIND, cseq])?
            } else {
                stmt.query(params![crate::audit::egress_decisions::DECISION_KIND])?
            };

            while let Some(row) = rows.next()? {
                let seq: i64 = row.get(0)?;
                let received_at: String = row.get(1)?;
                let kind: String = row.get(2)?;
                let payload: String = row.get(3)?;
                let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                    continue;
                };
                if let Some(visible) = egress_visible {
                    let (dws_id, dws_slug) = event_data_workspace(&event.data);
                    if !visible(dws_id, dws_slug) {
                        continue;
                    }
                }

                let session_id = event.session_id.clone().or_else(|| {
                    event
                        .data
                        .pointer("/request/binding/session_id")
                        .or_else(|| event.data.pointer("/binding/session_id"))
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                });
                if !session_permitted_for_scope(
                    tx,
                    &current,
                    admin_org_view,
                    session_id.as_deref(),
                )? {
                    continue;
                }
                if let Some(req_sid) = query.session_id.as_deref()
                    && session_id.as_deref() != Some(req_sid)
                {
                    continue;
                }

                let session_label = match &session_id {
                    Some(sid) => truncate_chars(
                        &format_resource_display_name(&ResourceRefV1 {
                            kind: ResourceKindV1::Session,
                            resource_id: sid.clone(),
                        }),
                        160,
                    ),
                    None => "Unbound session".into(),
                };
                let worker_id = event
                    .sandbox_id
                    .clone()
                    .or_else(|| {
                        event
                            .data
                            .pointer("/request/binding/worker_id")
                            .or_else(|| event.data.pointer("/binding/worker_id"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    })
                    .map(|w| truncate_chars(&w, 128));

                let item = if kind == "egress.direct_attempts" {
                    let v4 = event
                        .data
                        .get("ipv4_no_route")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let v6 = event
                        .data
                        .get("ipv6_no_route")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    HumanEgressAttemptItemV1 {
                        attempt_id: truncate_chars(&event.id, 128),
                        kind: "direct_drop".to_owned(),
                        decision_id: None,
                        grant_id: None,
                        session_id: session_id.map(|s| truncate_chars(&s, 128)),
                        session_label,
                        worker_id,
                        destination: "direct-unmediated".to_owned(),
                        host: "direct-unmediated".to_owned(),
                        port: None,
                        protocol: "tcp".to_owned(),
                        outcome: "direct_drop".to_owned(),
                        reason: "direct_egress_blocked".to_owned(),
                        policy_source: Some("default_deny".to_owned()),
                        connection_status: "failed".to_owned(),
                        connection_failure: Some("direct_egress_blocked".to_owned()),
                        bytes_up: None,
                        bytes_down: None,
                        duration_ms: None,
                        ipv4_no_route: Some(v4),
                        ipv6_no_route: Some(v6),
                        observed_at: received_at,
                        audit_seq: seq.to_string(),
                        can_approve: false,
                    }
                } else {
                    let authority = event
                        .data
                        .pointer("/request/authority")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let (host, port) = split_authority_host_port(authority);
                    let raw_outcome = event
                        .data
                        .pointer("/decision/outcome")
                        .and_then(|v| v.as_str())
                        .unwrap_or("deny");
                    let was_kept_denied =
                        raw_outcome == "review" && kept_denied_ids.contains(&event.id);
                    let outcome = if was_kept_denied {
                        "deny".to_owned()
                    } else {
                        raw_outcome.to_owned()
                    };
                    let reason = if was_kept_denied {
                        "review_kept_denied".to_owned()
                    } else {
                        truncate_chars(
                            event
                                .data
                                .pointer("/decision/reason")
                                .and_then(|v| v.as_str())
                                .unwrap_or("not_in_policy"),
                            128,
                        )
                    };
                    let decision_id = event
                        .data
                        .pointer("/decision/decision_id")
                        .or_else(|| event.data.pointer("/request/decision_id"))
                        .and_then(|v| v.as_str())
                        .map(|s| truncate_chars(s, 128))
                        .unwrap_or_else(|| truncate_chars(&event.id, 128));
                    let grant_id = event
                        .data
                        .pointer("/decision/grant_id")
                        .and_then(|v| v.as_str())
                        .map(|s| truncate_chars(s, 128));
                    let policy_source = event
                        .data
                        .pointer("/decision/policy/source")
                        .and_then(|v| v.as_str())
                        .map(|s| truncate_chars(s, 64));
                    let conn = conn_by_decision.get(&decision_id);
                    let closed = close_by_decision.get(&decision_id);
                    let connection_status = match (closed, conn) {
                        (Some(_), _) => "closed",
                        (None, Some(c)) if c.connected => "connected",
                        (None, Some(_)) => "failed",
                        (None, None) => "not_observed",
                    }
                    .to_owned();
                    let connection_failure = conn.and_then(|c| c.failure.clone());
                    let approve_eligible = can_approve
                        && matches!(outcome.as_str(), "review" | "deny")
                        && !matches!(
                            reason.as_str(),
                            "ssrf_blocked" | "kill_switch_revoked" | "binding_mismatch"
                        );
                    HumanEgressAttemptItemV1 {
                        attempt_id: truncate_chars(&event.id, 128),
                        kind: "decision".to_owned(),
                        decision_id: Some(decision_id),
                        grant_id,
                        session_id: session_id.map(|s| truncate_chars(&s, 128)),
                        session_label,
                        worker_id,
                        destination: truncate_chars(authority, 256),
                        host: truncate_chars(&host, 253),
                        port,
                        protocol: protocol_for_port(port.unwrap_or(443)).to_owned(),
                        outcome,
                        reason,
                        policy_source,
                        connection_status,
                        connection_failure,
                        bytes_up: closed.map(|c| c.bytes_up),
                        bytes_down: closed.map(|c| c.bytes_down),
                        duration_ms: closed.map(|c| c.duration_ms),
                        ipv4_no_route: None,
                        ipv6_no_route: None,
                        observed_at: received_at,
                        audit_seq: seq.to_string(),
                        can_approve: approve_eligible,
                    }
                };

                if let Some(ref want_outcome) = query.outcome
                    && item.outcome != *want_outcome
                {
                    continue;
                }
                if let Some(ref needle) = host_filter
                    && !item.host.to_ascii_lowercase().contains(needle)
                    && !item.destination.to_ascii_lowercase().contains(needle)
                {
                    continue;
                }

                if items.len() == limit {
                    has_more = true;
                    break;
                }
                last_seq = Some(seq);
                items.push(item);
            }

            let next_cursor = if has_more {
                last_seq.map(|s| s.to_string())
            } else {
                None
            };
            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "events",
                items.len().min(HUMAN_MAX_PAGE_ITEMS),
                redactor,
            )?;

            Ok(HumanEgressAttemptsResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                items,
                has_more,
                next_cursor,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_grants(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        query: &HumanEgressGrantsQueryV1,
        egress_visible: Option<DataWorkspaceVisibilityPredicate<'_>>,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressGrantsResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let now_ms_i64 = evaluated_at.timestamp_millis();
            let now_ms = u64::try_from(now_ms_i64.max(0)).unwrap_or(0);
            let is_admin = current.mode() == ContextModeV1::Administration;
            let can_revoke = is_admin && current.has_capability(HumanCapabilityV1::ApproveEgress);
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));
            let limit = query.limit.clamp(1, HUMAN_MAX_PAGE_ITEMS);

            let mut items: Vec<HumanEgressGrantItemV1> = Vec::new();

            // 1. Durable policy scopes (`egress_policy_heads` + `egress_policy_revisions`)
            if table_exists(tx, "egress_policy_heads")?
                && table_exists(tx, "egress_policy_revisions")?
            {
                let mut stmt = tx.prepare(
                    "SELECT h.scope_kind, h.scope_id, h.revision, h.epoch, h.state,
                            r.policy_json, e.received_at, e.payload
                       FROM egress_policy_heads h
                       JOIN egress_policy_revisions r
                         ON r.scope_kind = h.scope_kind
                        AND r.scope_id = h.scope_id
                        AND r.revision = h.revision
                       JOIN events e ON e.seq = h.event_seq
                      ORDER BY h.event_seq DESC
                      LIMIT ?1",
                )?;
                let mut rows = stmt.query([i64::try_from(MAX_EGRESS_POLICY_ITEMS)?])?;
                while let Some(row) = rows.next()? {
                    let scope_kind: String = row.get(0)?;
                    let scope_id: String = row.get(1)?;
                    let revision: i64 = row.get(2)?;
                    let epoch: i64 = row.get(3)?;
                    let state: String = row.get(4)?;
                    let policy_json: String = row.get(5)?;
                    let issued_at: String = row.get(6)?;
                    let event_payload: String = row.get(7)?;
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = serde_json::from_str::<Event>(&event_payload)
                            .ok()
                            .map(|ev| {
                                let (i, s) = event_data_workspace(&ev.data);
                                (i.map(str::to_owned), s.map(str::to_owned))
                            })
                            .unwrap_or((None, None));
                        if !visible(dws_id.as_deref(), dws_slug.as_deref()) {
                            continue;
                        }
                    }

                    let (grant_id, session_id, session_label) = if scope_kind == "tenant" {
                        if !admin_org_view {
                            continue;
                        }
                        (
                            format!("tenant:{}:r{}", self.tenant_id, revision),
                            None,
                            format!("Tenant {}", format_tenant_display_name(&self.tenant_id)),
                        )
                    } else {
                        if !session_permitted_for_scope(
                            tx,
                            &current,
                            admin_org_view,
                            Some(&scope_id),
                        )? {
                            continue;
                        }
                        (
                            format!("session:{scope_id}:r{revision}"),
                            Some(scope_id.clone()),
                            format_resource_display_name(&ResourceRefV1 {
                                kind: ResourceKindV1::Session,
                                resource_id: scope_id,
                            }),
                        )
                    };

                    let parsed: StoredWirePolicyView = serde_json::from_str(&policy_json)?;
                    let status = if state == "revoke_requested" {
                        "revoke_requested"
                    } else if parsed.expires_at_ms <= now_ms {
                        "expired"
                    } else {
                        "active"
                    }
                    .to_owned();
                    let destinations = parsed
                        .destinations
                        .into_iter()
                        .map(|d| HumanEgressDestinationV1 {
                            protocol: protocol_for_port(d.port).to_owned(),
                            host: d.name,
                            port: d.port,
                        })
                        .collect();
                    let expires_at = i64::try_from(parsed.expires_at_ms)
                        .ok()
                        .filter(|v| *v > 0)
                        .map(format_rfc3339_ms);

                    items.push(HumanEgressGrantItemV1 {
                        grant_id,
                        source_kind: "policy_scope".to_owned(),
                        selector_kind: scope_kind,
                        session_id,
                        session_label,
                        revision: Some(revision.to_string()),
                        epoch: Some(epoch.to_string()),
                        can_revoke: can_revoke && status == "active",
                        status,
                        destinations,
                        approver_display_name: "Tenant operator".to_owned(),
                        reason: None,
                        issued_at,
                        expires_at,
                        revoked_at: None,
                    });
                }
            }

            // 2. Temporary egress grants (`egress.grant.issued` + `egress.grant.revoked`)
            let mut revoked_at_by_id: HashMap<String, String> = HashMap::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT received_at, payload
                       FROM events
                      WHERE kind = ?1
                      ORDER BY seq DESC
                      LIMIT 2048",
                )?;
                let mut rows = stmt.query([crate::audit::egress_decisions::GRANT_REVOKED_KIND])?;
                while let Some(row) = rows.next()? {
                    let received_at: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    if let Ok(event) = serde_json::from_str::<Event>(&payload)
                        && let Some(gid) = event
                            .data
                            .get("grant_id")
                            .or_else(|| event.data.pointer("/grant/grant_id"))
                            .and_then(|v| v.as_str())
                    {
                        revoked_at_by_id
                            .entry(gid.to_owned())
                            .or_insert(received_at);
                    }
                }
            }
            {
                let mut stmt = tx.prepare(
                    "SELECT received_at, payload
                       FROM events
                      WHERE kind = ?1
                      ORDER BY seq DESC
                      LIMIT 2048",
                )?;
                let mut rows = stmt.query([crate::audit::egress_decisions::GRANT_ISSUED_KIND])?;
                while let Some(row) = rows.next()? {
                    let received_at: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    let grant_obj = event.data.get("grant").unwrap_or(&event.data);
                    let Some(gid) = grant_obj.get("grant_id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let grant_session_id = grant_obj
                        .pointer("/binding/session_id")
                        .and_then(|v| v.as_str())
                        .or(event.session_id.as_deref())
                        .map(str::to_owned);
                    if !session_permitted_for_scope(
                        tx,
                        &current,
                        admin_org_view,
                        grant_session_id.as_deref(),
                    )? {
                        continue;
                    }
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = event_data_workspace(&event.data);
                        if !visible(dws_id, dws_slug) {
                            continue;
                        }
                    }
                    let not_before = grant_obj
                        .get("not_before_ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let expires_at_ms = grant_obj.get("expires_at_ms").and_then(|v| v.as_i64());
                    let revoked_at = revoked_at_by_id.get(gid).cloned();
                    let status = if revoked_at.is_some() {
                        "revoked"
                    } else if expires_at_ms.is_some_and(|exp| exp <= now_ms_i64) {
                        "expired"
                    } else if not_before > now_ms_i64 {
                        "pending"
                    } else {
                        "active"
                    }
                    .to_owned();
                    let authority = grant_obj
                        .get("authority")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let (host, port) = split_authority_host_port(authority);
                    let dest_port = port.unwrap_or(443);
                    let destinations = vec![HumanEgressDestinationV1 {
                        host: truncate_chars(&host, 253),
                        port: dest_port,
                        protocol: protocol_for_port(dest_port).to_owned(),
                    }];
                    let session_label = match &grant_session_id {
                        Some(sid) => format_resource_display_name(&ResourceRefV1 {
                            kind: ResourceKindV1::Session,
                            resource_id: sid.clone(),
                        }),
                        None => format!("Tenant {}", format_tenant_display_name(&self.tenant_id)),
                    };
                    let approver = grant_obj
                        .get("approved_by")
                        .or_else(|| event.data.get("actor_id"))
                        .and_then(|v| v.as_str())
                        .map(friendly_actor_label)
                        .unwrap_or_else(|| "Tenant operator".to_owned());
                    let reason = grant_obj
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(|s| truncate_chars(s, 256));

                    items.push(HumanEgressGrantItemV1 {
                        grant_id: truncate_chars(gid, 128),
                        source_kind: "temporary_grant".to_owned(),
                        selector_kind: if grant_session_id.is_some() {
                            "session".to_owned()
                        } else {
                            "tenant".to_owned()
                        },
                        session_id: grant_session_id.map(|s| truncate_chars(&s, 128)),
                        session_label,
                        revision: None,
                        epoch: None,
                        can_revoke: can_revoke && status == "active",
                        status,
                        destinations,
                        approver_display_name: approver,
                        reason,
                        issued_at: received_at,
                        expires_at: expires_at_ms.filter(|v| *v > 0).map(format_rfc3339_ms),
                        revoked_at,
                    });
                }
            }

            if let Some(ref want_status) = query.status {
                items.retain(|g| g.status == *want_status);
            }
            items.truncate(limit);

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                items.len().min(HUMAN_MAX_PAGE_ITEMS),
                redactor,
            )?;

            Ok(HumanEgressGrantsResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                items,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_coverage(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        mediator_configured: bool,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressCoverageResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let mut open_channels: u64 = 0;
            let last_channel_at: Option<String>;
            if table_exists(tx, "egress_channel_heads")? {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM egress_channel_heads WHERE state IN ('claimed', 'attached')",
                    [],
                    |r| r.get(0),
                )?;
                open_channels = u64::try_from(count.max(0)).unwrap_or(0);
                last_channel_at = tx
                    .query_row(
                        "SELECT e.received_at
                           FROM egress_channel_heads h
                           JOIN events e ON e.seq = h.event_seq
                          ORDER BY h.event_seq DESC
                          LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?;
            } else {
                last_channel_at = tx
                    .query_row(
                        "SELECT received_at FROM events WHERE kind = 'egress.channel.opened' ORDER BY seq DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?;
            }

            let mut observed_drops_total: u64 = 0;
            let mut last_direct_at: Option<String> = None;
            {
                let mut stmt = tx.prepare(
                    "SELECT received_at, payload
                       FROM events
                      WHERE kind = 'egress.direct_attempts'
                      ORDER BY seq DESC
                      LIMIT 1024",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let received_at: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    if last_direct_at.is_none() {
                        last_direct_at = Some(received_at);
                    }
                    if let Ok(event) = serde_json::from_str::<Event>(&payload) {
                        let v4 = event
                            .data
                            .get("ipv4_no_route")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let v6 = event
                            .data
                            .get("ipv6_no_route")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        observed_drops_total = observed_drops_total
                            .saturating_add(v4)
                            .saturating_add(v6);
                    }
                }
            }

            let broker_status = if open_channels > 0 {
                "active"
            } else if last_channel_at.is_some() {
                "configured"
            } else {
                "inactive"
            }
            .to_owned();

            // Strict platform honesty: NEVER report `observed` on macOS!
            let (sensor_status, sensor_backend, host_platform, honesty_note) =
                if cfg!(target_os = "linux") {
                    let k8s_sensor = std::env::var_os("KUBERNETES_SERVICE_HOST").is_some();
                    let backend = if k8s_sensor {
                        "k8s_cilium_hubble"
                    } else {
                        "linux_netfilter"
                    };
                    let active = last_direct_at.is_some()
                        || crate::egress::direct_sensor::linux_direct_sensor_available();
                    if active {
                        (
                            "observed".to_owned(),
                            backend.to_owned(),
                            "linux".to_owned(),
                            "Direct blocked egress attempts are observed from host/CNI drop counters."
                                .to_owned(),
                        )
                    } else {
                        (
                            "direct_attempts_unobserved".to_owned(),
                            backend.to_owned(),
                            "linux".to_owned(),
                            "Linux direct-attempt drop sensor is not attached on this instance; mediated proxy egress remains enforced."
                                .to_owned(),
                        )
                    }
                } else {
                    (
                        "direct_attempts_unobserved".to_owned(),
                        "unsupported_macos".to_owned(),
                        "macos".to_owned(),
                        "Direct kernel/CNI drop counters are not observable on macOS; containers still enforce network=none and broker proxy mediation."
                            .to_owned(),
                    )
                };

            let enforcement_mode = if mediator_configured {
                "web_egress_mediator"
            } else if open_channels > 0 || last_channel_at.is_some() {
                "broker_proxy_v1"
            } else {
                "deny_all_only"
            }
            .to_owned();

            let mut uncovered_paths = Vec::new();
            if !mediator_configured {
                uncovered_paths.push("worker_v2_web_off_pod_mediator_unconfigured".to_owned());
            }
            if sensor_status != "observed" {
                uncovered_paths.push("direct_attempt_kernel_counter_unobserved".to_owned());
            }

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                1,
                redactor,
            )?;

            Ok(HumanEgressCoverageResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                default_policy: "deny_all".to_owned(),
                enforcement_mode,
                broker_proxy: HumanEgressBrokerProxyCoverageV1 {
                    status: broker_status,
                    open_channels,
                    last_channel_at,
                },
                web_egress_mediator: HumanEgressMediatorCoverageV1 {
                    status: if mediator_configured {
                        "configured".to_owned()
                    } else {
                        "not_configured".to_owned()
                    },
                    revocation_latency_max_seconds: 30,
                    enforces_pinned_ip_dial: mediator_configured,
                    enforces_ssrf_block: mediator_configured,
                },
                direct_attempt_sensor: HumanEgressDirectSensorCoverageV1 {
                    status: sensor_status,
                    backend: sensor_backend,
                    host_platform,
                    observed_drops_total,
                    last_observation_at: last_direct_at,
                    honesty_note,
                },
                tls_inspection: HumanEgressTlsCoverageV1 {
                    mode: "opaque_connect_tunnel".to_owned(),
                    inspects_payload: false,
                    note: "Opaque TCP CONNECT tunnel; TLS payload, headers, and URL paths are not decrypted."
                        .to_owned(),
                },
                remote_tools: HumanEgressRemoteToolsCoverageV1 {
                    web_tools_mediated: mediator_configured,
                    mcp_remote_mediated: mediator_configured,
                    uncovered_paths,
                },
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_summary(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        live_kill_switches: &[KillSwitchRecord],
        egress_visible: Option<DataWorkspaceVisibilityPredicate<'_>>,
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressSummaryResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;
            let kept_denied_ids = load_kept_denied_attempt_ids(tx)?;

            let evaluated_at = Utc::now();
            let now_ms_i64 = evaluated_at.timestamp_millis();
            let now_ms = u64::try_from(now_ms_i64.max(0)).unwrap_or(0);
            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));

            let mut active_policies: u64 = 0;
            let mut revoking_policies: u64 = 0;
            if table_exists(tx, "egress_policy_heads")?
                && table_exists(tx, "egress_policy_revisions")?
            {
                let mut stmt = tx.prepare(
                    "SELECT h.scope_kind, h.scope_id, h.state, r.policy_json, e.payload
                       FROM egress_policy_heads h
                       JOIN egress_policy_revisions r
                         ON r.scope_kind = h.scope_kind
                        AND r.scope_id = h.scope_id
                        AND r.revision = h.revision
                       JOIN events e ON e.seq = h.event_seq
                      LIMIT 512",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let scope_kind: String = row.get(0)?;
                    let scope_id: String = row.get(1)?;
                    let state: String = row.get(2)?;
                    let policy_json: String = row.get(3)?;
                    let event_payload: String = row.get(4)?;
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = serde_json::from_str::<Event>(&event_payload)
                            .ok()
                            .map(|ev| {
                                let (i, s) = event_data_workspace(&ev.data);
                                (i.map(str::to_owned), s.map(str::to_owned))
                            })
                            .unwrap_or((None, None));
                        if !visible(dws_id.as_deref(), dws_slug.as_deref()) {
                            continue;
                        }
                    }
                    let permitted = if scope_kind == "tenant" {
                        admin_org_view
                    } else {
                        session_permitted_for_scope(tx, &current, admin_org_view, Some(&scope_id))?
                    };
                    if !permitted {
                        continue;
                    }
                    if state == "revoke_requested" {
                        revoking_policies += 1;
                    } else if let Ok(parsed) =
                        serde_json::from_str::<StoredWirePolicyView>(&policy_json)
                        && parsed.not_before_ms <= now_ms
                        && parsed.expires_at_ms > now_ms
                    {
                        active_policies += 1;
                    }
                }
            }

            let mut allowed_attempts: u64 = 0;
            let mut denied_attempts: u64 = 0;
            let mut pending_reviews: u64 = 0;
            let mut direct_drops: u64 = 0;
            {
                let mut stmt = tx.prepare(
                    "SELECT kind, payload
                       FROM events
                      WHERE kind IN (?1, 'egress.direct_attempts')
                      ORDER BY seq DESC
                      LIMIT 4096",
                )?;
                let mut rows = stmt.query([crate::audit::egress_decisions::DECISION_KIND])?;
                while let Some(row) = rows.next()? {
                    let kind: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    if let Some(visible) = egress_visible {
                        let (dws_id, dws_slug) = event_data_workspace(&event.data);
                        if !visible(dws_id, dws_slug) {
                            continue;
                        }
                    }
                    let session_id = event.session_id.clone().or_else(|| {
                        event
                            .data
                            .pointer("/request/binding/session_id")
                            .or_else(|| event.data.pointer("/binding/session_id"))
                            .and_then(|v| v.as_str())
                            .map(str::to_owned)
                    });
                    if !session_permitted_for_scope(
                        tx,
                        &current,
                        admin_org_view,
                        session_id.as_deref(),
                    )? {
                        continue;
                    }
                    if kind == "egress.direct_attempts" {
                        let v4 = event
                            .data
                            .get("ipv4_no_route")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let v6 = event
                            .data
                            .get("ipv6_no_route")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        direct_drops = direct_drops.saturating_add(v4.saturating_add(v6).max(1));
                    } else {
                        match event
                            .data
                            .pointer("/decision/outcome")
                            .and_then(|v| v.as_str())
                            .unwrap_or("deny")
                        {
                            "allow" => allowed_attempts += 1,
                            "review" if !kept_denied_ids.contains(&event.id) => {
                                pending_reviews += 1
                            }
                            _ => denied_attempts += 1,
                        }
                    }
                }
            }

            let mut active_grant_ids: HashSet<String> = HashSet::new();
            {
                let mut stmt = tx.prepare(
                    "SELECT kind, payload
                       FROM events
                      WHERE kind IN (?1, ?2)
                      ORDER BY seq ASC
                      LIMIT 4096",
                )?;
                let mut rows = stmt.query(params![
                    crate::audit::egress_decisions::GRANT_ISSUED_KIND,
                    crate::audit::egress_decisions::GRANT_REVOKED_KIND
                ])?;
                while let Some(row) = rows.next()? {
                    let kind: String = row.get(0)?;
                    let payload: String = row.get(1)?;
                    let Ok(event) = serde_json::from_str::<Event>(&payload) else {
                        continue;
                    };
                    if kind == crate::audit::egress_decisions::GRANT_ISSUED_KIND {
                        if let Some(visible) = egress_visible {
                            let (dws_id, dws_slug) = event_data_workspace(&event.data);
                            if !visible(dws_id, dws_slug) {
                                continue;
                            }
                        }
                        let grant_obj = event.data.get("grant").unwrap_or(&event.data);
                        let Some(gid) = grant_obj.get("grant_id").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let grant_session_id = grant_obj
                            .pointer("/binding/session_id")
                            .and_then(|v| v.as_str())
                            .or(event.session_id.as_deref());
                        if !session_permitted_for_scope(
                            tx,
                            &current,
                            admin_org_view,
                            grant_session_id,
                        )? {
                            continue;
                        }
                        let not_before = grant_obj
                            .get("not_before_ms")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        let expires_at = grant_obj.get("expires_at_ms").and_then(|v| v.as_i64());
                        if not_before <= now_ms_i64 && expires_at.is_none_or(|exp| exp > now_ms_i64)
                        {
                            active_grant_ids.insert(gid.to_owned());
                        }
                    } else if let Some(gid) = event
                        .data
                        .get("grant_id")
                        .or_else(|| event.data.pointer("/grant/grant_id"))
                        .and_then(|v| v.as_str())
                    {
                        active_grant_ids.remove(gid);
                    }
                }
            }

            let active_kill_switches = if admin_org_view {
                live_kill_switches
                    .iter()
                    .filter(|ks| {
                        ks.scope.tenant_id() == self.tenant_id
                            && match &ks.scope {
                                KillSwitchScope::Tenant { .. } => true,
                                KillSwitchScope::DataWorkspace {
                                    data_workspace_id, ..
                                } => egress_visible.is_none_or(|visible| {
                                    visible(Some(&data_workspace_id.to_string()), None)
                                }),
                                KillSwitchScope::WorkerEgress { .. } => egress_visible.is_none(),
                                _ => false,
                            }
                    })
                    .count() as u64
            } else {
                0
            };

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                1,
                redactor,
            )?;

            Ok(HumanEgressSummaryResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                active_policies,
                active_grants: active_grant_ids.len() as u64,
                pending_reviews,
                allowed_attempts,
                denied_attempts,
                direct_drops,
                revoking_policies,
                active_kill_switches,
                default_deny_active: true,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_egress_simulate(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        input: &HumanEgressSimulateInputV1,
        live_kill_switches: &[KillSwitchRecord],
        redactor: &Redactor,
    ) -> anyhow::Result<HumanEgressSimulateResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let now_ms_i64 = evaluated_at.timestamp_millis();
            let now_ms = u64::try_from(now_ms_i64.max(0)).unwrap_or(0);
            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));

            if let Some(sid) = input.session_id.as_deref()
                && !session_permitted_for_scope(tx, &current, admin_org_view, Some(sid))?
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }

            let raw_host = input.host.trim().trim_end_matches('.').to_ascii_lowercase();
            let authority_str = format!("{raw_host}:{}", input.port);
            let parsed_ip = raw_host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok();

            let (verdict, reason_code, matched_policy_id, matched_grant_id, ssrf_blocked) =
                if raw_host.is_empty()
                    || raw_host.len() > 253
                    || input.port == 0
                    || raw_host.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    ("deny", "invalid_host", None, None, false)
                } else if parsed_ip
                    .is_some_and(|ip| crate::egress::validate_resolved_ip_anti_ssrf(ip, &[]).is_err())
                    || (parsed_ip.is_none()
                        && crate::egress::validate_external_hostname_anti_ssrf(&raw_host).is_err())
                {
                    ("deny", "ssrf_blocked", None, None, true)
                } else if crate::egress::Authority::parse_connect(&authority_str).is_err() {
                    ("deny", "invalid_host", None, None, false)
                } else if live_kill_switches.iter().any(|ks| {
                    ks.scope.tenant_id() == self.tenant_id
                        && match &ks.scope {
                            KillSwitchScope::Tenant { .. } => true,
                            KillSwitchScope::WorkerEgress { session_id, .. } => {
                                input.session_id.as_deref() == Some(session_id.as_str())
                            }
                            _ => false,
                        }
                }) {
                    ("deny", "kill_switch_revoked", None, None, false)
                } else {
                    // Pure read-only check against active tenant/session policy & temporary grants
                    // matching `src/egress/policy.rs::Policy::evaluate` (`tenant ∩ session` + `not_before_ms <= now_ms < expires_at_ms`).
                    let mut tenant_policy_present = false;
                    let mut tenant_active: Option<(String, Vec<StoredWireDestination>)> = None;
                    let mut session_active: Option<(String, Vec<StoredWireDestination>)> = None;
                    let mut any_inactive_policy = false;

                    if table_exists(tx, "egress_policy_heads")?
                        && table_exists(tx, "egress_policy_revisions")?
                    {
                        let load_scope = |sk: &str, sid: &str| -> anyhow::Result<
                            Option<(String, String, StoredWirePolicyView)>,
                        > {
                            let row: Option<(i64, String, String)> = tx
                                .query_row(
                                    "SELECT h.revision, h.state, r.policy_json
                                       FROM egress_policy_heads h
                                       JOIN egress_policy_revisions r
                                         ON r.scope_kind = h.scope_kind
                                        AND r.scope_id = h.scope_id
                                        AND r.revision = h.revision
                                      WHERE h.scope_kind = ?1 AND h.scope_id = ?2",
                                    params![sk, sid],
                                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                                )
                                .optional()?;
                            Ok(match row {
                                Some((rev, state, json)) => {
                                    let parsed: StoredWirePolicyView = serde_json::from_str(&json)?;
                                    let id = if sk == "tenant" {
                                        format!("tenant:{}:r{}", self.tenant_id, rev)
                                    } else {
                                        format!("session:{sid}:r{rev}")
                                    };
                                    Some((id, state, parsed))
                                }
                                None => None,
                            })
                        };

                        if let Some((id, state, parsed)) = load_scope("tenant", "")? {
                            tenant_policy_present = true;
                            if state == "active"
                                && parsed.not_before_ms <= now_ms
                                && now_ms < parsed.expires_at_ms
                            {
                                tenant_active = Some((id, parsed.destinations));
                            } else {
                                any_inactive_policy = true;
                            }
                        }
                        if let Some(sid) = input.session_id.as_deref()
                            && let Some((id, state, parsed)) = load_scope("session", sid)?
                        {
                            if state == "active"
                                && parsed.not_before_ms <= now_ms
                                && now_ms < parsed.expires_at_ms
                            {
                                session_active = Some((id, parsed.destinations));
                            } else {
                                any_inactive_policy = true;
                            }
                        }
                    }

                    let matches_dest = |dests: &[StoredWireDestination]| {
                        dests.iter().any(|d| {
                            d.name.eq_ignore_ascii_case(&raw_host) && d.port == input.port
                        })
                    };

                    // Check active temporary grant matching host:port & scope
                    let mut matched_grant: Option<String> = None;
                    {
                        let mut revoked: HashSet<String> = HashSet::new();
                        let mut stmt = tx.prepare(
                            "SELECT payload FROM events WHERE kind = ?1 ORDER BY seq DESC LIMIT 2048",
                        )?;
                        let mut rows =
                            stmt.query([crate::audit::egress_decisions::GRANT_REVOKED_KIND])?;
                        while let Some(row) = rows.next()? {
                            let payload: String = row.get(0)?;
                            if let Ok(ev) = serde_json::from_str::<Event>(&payload)
                                && let Some(gid) = ev
                                    .data
                                    .get("grant_id")
                                    .or_else(|| ev.data.pointer("/grant/grant_id"))
                                    .and_then(|v| v.as_str())
                            {
                                revoked.insert(gid.to_owned());
                            }
                        }
                        let mut stmt = tx.prepare(
                            "SELECT payload FROM events WHERE kind = ?1 ORDER BY seq DESC LIMIT 2048",
                        )?;
                        let mut rows =
                            stmt.query([crate::audit::egress_decisions::GRANT_ISSUED_KIND])?;
                        while let Some(row) = rows.next()? {
                            let payload: String = row.get(0)?;
                            let Ok(ev) = serde_json::from_str::<Event>(&payload) else {
                                continue;
                            };
                            let grant_obj = ev.data.get("grant").unwrap_or(&ev.data);
                            let Some(gid) = grant_obj.get("grant_id").and_then(|v| v.as_str())
                            else {
                                continue;
                            };
                            if revoked.contains(gid) {
                                continue;
                            }
                            let not_before = grant_obj
                                .get("not_before_ms")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(0);
                            let expires_at =
                                grant_obj.get("expires_at_ms").and_then(|v| v.as_i64());
                            if not_before > now_ms_i64
                                || expires_at.is_some_and(|exp| exp <= now_ms_i64)
                            {
                                continue;
                            }
                            let g_sid = grant_obj
                                .pointer("/binding/session_id")
                                .and_then(|v| v.as_str())
                                .or(ev.session_id.as_deref());
                            if g_sid.is_some() && g_sid != input.session_id.as_deref() {
                                continue;
                            }
                            let auth = grant_obj
                                .get("authority")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if auth.eq_ignore_ascii_case(&authority_str) {
                                matched_grant = Some(truncate_chars(gid, 128));
                                break;
                            }
                        }
                    }

                    // AUD-P5-AIGUARD-017: An expired, not-yet-active, or revoked tenant ceiling
                    // ALWAYS denies fail-closed (never bypassed by a session policy or grant).
                    if tenant_policy_present && tenant_active.is_none() {
                        ("deny", "policy_inactive", None, None, false)
                    } else if let Some(gid) = matched_grant {
                        ("allow", "allowed_by_grant", None, Some(gid), false)
                    } else if let Some((ref tid, ref tdests)) = tenant_active {
                        if !matches_dest(tdests) {
                            ("deny", "not_in_policy", Some(tid.clone()), None, false)
                        } else if let Some((ref sid_pid, ref sdests)) = session_active {
                            if matches_dest(sdests) {
                                (
                                    "allow",
                                    "allowed_by_policy",
                                    Some(sid_pid.clone()),
                                    None,
                                    false,
                                )
                            } else {
                                ("deny", "not_in_policy", Some(sid_pid.clone()), None, false)
                            }
                        } else if input.session_id.is_some() && any_inactive_policy {
                            ("deny", "policy_inactive", Some(tid.clone()), None, false)
                        } else {
                            ("allow", "allowed_by_policy", Some(tid.clone()), None, false)
                        }
                    } else if any_inactive_policy {
                        ("deny", "policy_inactive", None, None, false)
                    } else {
                        ("deny", "default_deny", None, None, false)
                    }
                };

            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                1,
                redactor,
            )?;

            Ok(HumanEgressSimulateResponseV1 {
                version: 1,
                evaluated_at: evaluated_at.to_rfc3339(),
                host: truncate_chars(&raw_host, 253),
                port: input.port,
                protocol: input.protocol.clone(),
                session_id: input.session_id.clone(),
                verdict: verdict.to_owned(),
                reason_code: reason_code.to_owned(),
                matched_policy_id,
                matched_grant_id,
                ssrf_blocked,
                mutated: false,
                read_receipt,
            })
        })
    }
}

fn split_authority_host_port(authority: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
        && !h.is_empty()
    {
        return (h.trim_matches(['[', ']']).to_owned(), Some(port));
    }
    (authority.to_owned(), None)
}

#[cfg(test)]
#[path = "guard_telemetry_window_tests.rs"]
mod window_tests;
