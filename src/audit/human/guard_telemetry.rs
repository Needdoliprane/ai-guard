//! Audited tenant-scoped read models for UI 2026 Gaps 1–3:
//! - GuardPort telemetry (`GET /api/v1/human/guard/telemetry`)
//! - Pending/decided human approvals (`GET /api/v1/human/approvals`)
//! - Egress policy inventory (`GET /api/v1/human/egress/policies`)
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

#[derive(Deserialize)]
struct StoredWireDestination {
    name: String,
    port: u16,
}

#[derive(Deserialize)]
struct StoredWirePolicyView {
    expires_at_ms: u64,
    #[serde(default)]
    destinations: Vec<StoredWireDestination>,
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

fn percentile_ms(samples_us: &mut [u64], pct: f64) -> Option<f64> {
    if samples_us.is_empty() {
        return None;
    }
    samples_us.sort_unstable();
    let idx = (((samples_us.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(samples_us.len() - 1);
    let ms = (samples_us[idx] as f64) / 1_000.0;
    Some((ms * 10.0).round() / 10.0)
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

impl Store {
    pub(crate) fn modern_guard_telemetry(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
        live_kill_switches: &[KillSwitchRecord],
        redactor: &Redactor,
    ) -> anyhow::Result<GuardTelemetryResponseV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let evaluated_at = Utc::now();
            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_org_view = is_admin
                && (current.has_capability(HumanCapabilityV1::ReadTenantMetadata)
                    || current.has_capability(HumanCapabilityV1::ApproveEgress));
            let (bucket_count, bucket_width) = window_layout(window);
            let window_start = evaluated_at - bucket_width * bucket_count;
            let window_start_ms = window_start.timestamp_millis();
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
                      WHERE g.observed_at_ms >= ?1
                      ORDER BY g.observed_at_ms DESC, g.audit_seq DESC
                      LIMIT ?2",
                )?;
                let mut rows = stmt.query(params![
                    window_start_ms,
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

            let latency_ms = GuardLatencySummaryV1 {
                samples: all_durations_us.len() as u64,
                p50: percentile_ms(&mut all_durations_us, 0.50),
                p95: percentile_ms(&mut all_durations_us, 0.95),
            };
            let buckets: Vec<GuardTelemetryBucketV1> = accs
                .into_iter()
                .map(|mut b| {
                    let count = b.allow + b.deny + b.require_approval;
                    let p50_ms = percentile_ms(&mut b.durations_us, 0.50);
                    let p95_ms = percentile_ms(&mut b.durations_us, 0.95);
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
                            r.policy_json, e.received_at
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
}
