//! Audited tenant-scoped read snapshots for Wave 2 adaptive capabilities,
//! dry-run policy simulation, and opt-in safe policy explanation.
//!
//! Strictly read-only on policy/resource tables; every call revalidates the
//! caller's live scope inside a checked transaction and records a durable
//! `control.identity.access` read receipt before returning.

use super::*;
use crate::guard_v1::kill_switch::KillSwitchRecord;
use chrono::Utc;
use serde::Deserialize;

const MAX_ACTIVE_SESSION_POLICIES: usize = 100;

#[derive(Debug, Clone)]
pub(crate) struct CapabilitiesStoreSnapshotV1 {
    pub tenant_id: String,
    pub tenant_label: String,
    pub is_admin: bool,
    pub capabilities: Vec<HumanCapabilityV1>,
    pub read_receipt: HumanReadReceiptV1,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredEgressDestinationV1 {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredEgressPolicySnapshotV1 {
    pub state: String,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
    pub destinations: Vec<StoredEgressDestinationV1>,
}

impl StoredEgressPolicySnapshotV1 {
    pub(crate) fn is_active_at(&self, now_ms: u64) -> bool {
        self.state != "revoke_requested"
            && self.not_before_ms <= now_ms
            && now_ms < self.expires_at_ms
    }

    pub(crate) fn allows(&self, host: &str, port: u16) -> bool {
        self.destinations
            .iter()
            .any(|d| d.host.eq_ignore_ascii_case(host) && d.port == port)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PolicyToolStoreContextV1 {
    pub is_admin: bool,
    pub tenant_policy: Option<StoredEgressPolicySnapshotV1>,
    pub session_policy: Option<StoredEgressPolicySnapshotV1>,
    pub active_session_destinations: Vec<(String, Vec<StoredEgressDestinationV1>)>,
    pub durable_kill_switches: Vec<KillSwitchRecord>,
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

fn table_exists(tx: &Connection, name: &str) -> anyhow::Result<bool> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )?)
}

fn parse_stored_policy(
    state: String,
    policy_json: &str,
) -> anyhow::Result<StoredEgressPolicySnapshotV1> {
    let parsed: StoredWirePolicyView = serde_json::from_str(policy_json)?;
    Ok(StoredEgressPolicySnapshotV1 {
        state,
        not_before_ms: parsed.not_before_ms,
        expires_at_ms: parsed.expires_at_ms,
        destinations: parsed
            .destinations
            .into_iter()
            .map(|d| StoredEgressDestinationV1 {
                host: d.name,
                port: d.port,
            })
            .collect(),
    })
}

fn load_policy_head(
    tx: &Connection,
    scope_kind: &str,
    scope_id: &str,
) -> anyhow::Result<Option<StoredEgressPolicySnapshotV1>> {
    if !table_exists(tx, "egress_policy_heads")? || !table_exists(tx, "egress_policy_revisions")? {
        return Ok(None);
    }
    let row = tx
        .query_row(
            "SELECT h.state, r.policy_json
               FROM egress_policy_heads h
               JOIN egress_policy_revisions r
                 ON r.scope_kind = h.scope_kind
                AND r.scope_id = h.scope_id
                AND r.revision = h.revision
              WHERE h.scope_kind = ?1 AND h.scope_id = ?2",
            params![scope_kind, scope_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    match row {
        Some((state, json)) => Ok(Some(parse_stored_policy(state, &json)?)),
        None => Ok(None),
    }
}

fn session_permitted_for_scope(
    tx: &Connection,
    current: &AuthorizedScopeV1,
    admin_org_view: bool,
    session_id: &str,
) -> anyhow::Result<bool> {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: session_id.to_owned(),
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

#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyContextSnapshotQuery<'a> {
    pub session_id: Option<&'a str>,
    pub require_tenant_admin_egress: bool,
    pub include_active_sessions: bool,
    pub require_admin_subject_lookup: bool,
}

impl Store {
    pub(crate) fn modern_human_capabilities_snapshot(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> anyhow::Result<CapabilitiesStoreSnapshotV1> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let is_admin = current.mode() == ContextModeV1::Administration;
            let capabilities = HumanCapabilityV1::ALL
                .into_iter()
                .filter(|cap| current.has_capability(*cap))
                .collect::<Vec<_>>();
            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                1,
                redactor,
            )?;
            Ok(CapabilitiesStoreSnapshotV1 {
                tenant_id: self.tenant_id.clone(),
                tenant_label: format_tenant_display_name(&self.tenant_id),
                is_admin,
                capabilities,
                read_receipt,
            })
        })
    }

    pub(crate) fn modern_human_policy_context_snapshot(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        query: PolicyContextSnapshotQuery<'_>,
        redactor: &Redactor,
    ) -> anyhow::Result<PolicyToolStoreContextV1> {
        let PolicyContextSnapshotQuery {
            session_id,
            require_tenant_admin_egress,
            include_active_sessions,
            require_admin_subject_lookup,
        } = query;
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;

            let is_admin = current.mode() == ContextModeV1::Administration;
            let admin_egress_read = is_admin
                && (current.has_capability(HumanCapabilityV1::ApproveEgress)
                    || current.has_capability(HumanCapabilityV1::ReadTenantMetadata));

            if require_tenant_admin_egress && !admin_egress_read {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }
            if require_admin_subject_lookup && !is_admin {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }

            if let Some(sid) = session_id
                && !session_permitted_for_scope(tx, &current, admin_egress_read, sid)?
            {
                return Err(IdentityFailureV1::PermissionDenied.into());
            }

            let tenant_policy = load_policy_head(tx, "tenant", "")?;
            let session_policy = match session_id {
                Some(sid) => load_policy_head(tx, "session", sid)?,
                None => None,
            };

            let now_ms = u64::try_from(Utc::now().timestamp_millis().max(0)).unwrap_or(0);
            let mut active_session_destinations = Vec::new();
            if include_active_sessions
                && admin_egress_read
                && table_exists(tx, "egress_policy_heads")?
                && table_exists(tx, "egress_policy_revisions")?
            {
                let mut stmt = tx.prepare(
                    "SELECT h.scope_id, h.state, r.policy_json
                       FROM egress_policy_heads h
                       JOIN egress_policy_revisions r
                         ON r.scope_kind = h.scope_kind
                        AND r.scope_id = h.scope_id
                        AND r.revision = h.revision
                      WHERE h.scope_kind = 'session'
                      ORDER BY h.event_seq DESC
                      LIMIT ?1",
                )?;
                let mut rows = stmt.query([i64::try_from(MAX_ACTIVE_SESSION_POLICIES)?])?;
                while let Some(row) = rows.next()? {
                    let scope_id: String = row.get(0)?;
                    let state: String = row.get(1)?;
                    let policy_json: String = row.get(2)?;
                    if let Ok(parsed) = parse_stored_policy(state, &policy_json)
                        && parsed.is_active_at(now_ms)
                        && !parsed.destinations.is_empty()
                    {
                        active_session_destinations.push((scope_id, parsed.destinations));
                    }
                }
            }

            let mut durable_kill_switches = Vec::new();
            if table_exists(tx, "guard_v1_revocations")? {
                if is_admin {
                    let mut stmt = tx.prepare(
                        "SELECT revocation_id, subject_kind, subject_key, scope, project_id,
                                reason, actor_id, revoked_at_ms
                           FROM guard_v1_revocations
                          ORDER BY revoked_at_ms DESC
                          LIMIT 256",
                    )?;
                    let mut rows = stmt.query([])?;
                    while let Some(row) = rows.next()? {
                        let revocation_id: String = row.get(0)?;
                        let subject_kind: String = row.get(1)?;
                        let subject_key: String = row.get(2)?;
                        let scope_raw: String = row.get(3)?;
                        let project_id: Option<String> = row.get(4)?;
                        let reason: String = row.get(5)?;
                        let actor_id: String = row.get(6)?;
                        let revoked_at_ms: i64 = row.get(7)?;
                        let ks_scope = if scope_raw == "project"
                            && let Some(pid) = project_id
                        {
                            crate::guard_v1::kill_switch::KillSwitchScope::ProjectSubject {
                                tenant_id: self.tenant_id.clone(),
                                project_id: pid,
                                subject_kind,
                                subject_key,
                            }
                        } else if subject_kind == "tenant"
                            && subject_key == format!("tenant:{}", self.tenant_id)
                        {
                            crate::guard_v1::kill_switch::KillSwitchScope::Tenant {
                                tenant_id: self.tenant_id.clone(),
                            }
                        } else if subject_kind == "mission"
                            && let Some(mid) = subject_key
                                .strip_prefix("mission:")
                                .and_then(|raw| uuid::Uuid::parse_str(raw).ok())
                        {
                            crate::guard_v1::kill_switch::KillSwitchScope::Mission {
                                tenant_id: self.tenant_id.clone(),
                                mission_id: mid,
                            }
                        } else {
                            crate::guard_v1::kill_switch::KillSwitchScope::Subject {
                                tenant_id: self.tenant_id.clone(),
                                subject_kind,
                                subject_key,
                            }
                        };
                        durable_kill_switches.push(KillSwitchRecord {
                            revocation_id,
                            scope: ks_scope,
                            reason,
                            actor_id,
                            revoked_at_ms,
                        });
                    }
                } else {
                    // Non-admin callers only observe tenant-wide emergency stops (never other
                    // subjects' revocations or privileged operator reasons).
                    let tenant_subject_key = format!("tenant:{}", self.tenant_id);
                    let mut stmt = tx.prepare(
                        "SELECT revocation_id, revoked_at_ms
                           FROM guard_v1_revocations
                          WHERE subject_kind = 'tenant' AND subject_key = ?1
                          ORDER BY revoked_at_ms DESC
                          LIMIT 16",
                    )?;
                    let mut rows = stmt.query([&tenant_subject_key])?;
                    while let Some(row) = rows.next()? {
                        let revocation_id: String = row.get(0)?;
                        let revoked_at_ms: i64 = row.get(1)?;
                        durable_kill_switches.push(KillSwitchRecord {
                            revocation_id,
                            scope: crate::guard_v1::kill_switch::KillSwitchScope::Tenant {
                                tenant_id: self.tenant_id.clone(),
                            },
                            reason: String::new(),
                            actor_id: String::new(),
                            revoked_at_ms,
                        });
                    }
                }
            }

            let result_count = usize::from(tenant_policy.is_some())
                + usize::from(session_policy.is_some())
                + active_session_destinations.len();
            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "resources",
                result_count.min(HUMAN_MAX_PAGE_ITEMS),
                redactor,
            )?;

            Ok(PolicyToolStoreContextV1 {
                is_admin,
                tenant_policy,
                session_policy,
                active_session_destinations,
                durable_kill_switches,
                read_receipt,
            })
        })
    }
}
