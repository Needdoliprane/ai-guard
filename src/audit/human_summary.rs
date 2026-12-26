//! Store side of the per-context 360° summary: one checked snapshot
//! transaction of one tenant, recorded under the human read action `summary`.
//!
//! Every count is computed here over the control's own durable registries or
//! the verified journal, inside the transaction that revalidates the context.
//! A section whose capability the context lacks is `not_granted`; nothing is
//! inferred from it. A runtime inventory is never claimed.
use super::*;
use crate::{
    broker_registry::BrokerStateV1,
    control::{QuotaPolicyV1, RuntimeKindV1, WorkerStateV1, WorkerV1},
    identity::*,
};
use rusqlite::named_params;
use std::collections::BTreeMap;

/// Row budgets that keep one summary inside the read lane's cost envelope.
const MAX_WORKER_ROWS: i64 = 100_000;
const MAX_JOURNAL_ROWS: i64 = 20_000;
const MAX_ALLOCATION_ROWS: i64 = 100_000;

/// Immutable response anchors supplied only by the selected server context.
pub(crate) struct HumanSummaryFrameV1 {
    context_id: String,
    authorization_version: String,
}
impl HumanSummaryFrameV1 {
    pub(crate) fn new(context_id: &str, authorization_version: &str) -> anyhow::Result<Self> {
        for value in [context_id, authorization_version] {
            anyhow::ensure!(
                value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid human summary frame anchor"
            );
        }
        Ok(Self {
            context_id: context_id.into(),
            authorization_version: authorization_version.into(),
        })
    }

    #[cfg(feature = "mysql-storage")]
    pub(crate) fn context_id(&self) -> &str {
        &self.context_id
    }

    #[cfg(feature = "mysql-storage")]
    pub(crate) fn authorization_version(&self) -> &str {
        &self.authorization_version
    }
}

fn count(value: u64) -> String {
    value.to_string()
}
fn counts(entries: impl IntoIterator<Item = (String, u64)>) -> SummaryCountsV1 {
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        *map.entry(key).or_insert(0u64) += value;
    }
    map.into_iter().map(|(k, v)| (k, count(v))).collect()
}
fn label<T: Serialize>(value: &T) -> anyhow::Result<String> {
    match serde_json::to_value(value)? {
        Value::String(text) => Ok(text),
        _ => anyhow::bail!("summary label is not a closed word"),
    }
}

impl Store {
    pub(crate) fn human_summary(
        &self,
        scope: &AuthorizedScopeV1,
        frame: &HumanSummaryFrameV1,
        window: SummaryWindowV1,
        quota: &QuotaPolicyV1,
        transient: &Redactor,
    ) -> anyhow::Result<HumanSummaryV1> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_checked(&mut db)?;
        let summary =
            self.human_summary_checked(&tx, scope, frame, window, quota, transient, false)?;
        self.commit_checked(tx)?;
        Ok(summary)
    }
    /// The same summary in the business read epoch of the retained 14/15 source.
    pub(crate) fn modern_human_summary(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        frame: &HumanSummaryFrameV1,
        window: SummaryWindowV1,
        quota: &QuotaPolicyV1,
        transient: &Redactor,
    ) -> anyhow::Result<HumanSummaryV1> {
        self.with_modern_read(access, |tx| {
            self.human_summary_checked(tx, scope, frame, window, quota, transient, true)
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn human_summary_checked(
        &self,
        tx: &CheckedTransaction<'_>,
        scope: &AuthorizedScopeV1,
        frame: &HumanSummaryFrameV1,
        window: SummaryWindowV1,
        quota: &QuotaPolicyV1,
        transient: &Redactor,
        owned: bool,
    ) -> anyhow::Result<HumanSummaryV1> {
        identity::require_human_read(tx)?;
        let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
        // A native Store16 serves its registries through its Store15 catalog.
        let version = super::fresh_tenant::inherited_format(tx)?;
        let administration = current.mode() == ContextModeV1::Administration;
        let has = |capability| current.has_capability(capability);
        let metadata = has(HumanCapabilityV1::ReadMetadata)
            || (administration && has(HumanCapabilityV1::ReadTenantMetadata));
        let workers = administration && has(HumanCapabilityV1::ReadWorkerRegistry);
        let brokers = administration && has(HumanCapabilityV1::ReadBrokerRegistry);
        let members = administration && has(HumanCapabilityV1::ReadMemberships);
        let now = chrono::Utc::now();
        let evaluated_at = crate::broker_registry::format_time(now);
        let from = window
            .duration()
            .map(|span| crate::broker_registry::format_time(now - span));
        let registry = if owned {
            matches!(version, 14 | 15)
        } else {
            (6..=13).contains(&version)
        };

        let sections = SummarySectionsV1 {
            resources: if metadata {
                resources(tx, &current)?
            } else {
                SummarySectionV1::NotGranted
            },
            decisions: if metadata {
                decisions(tx, &current, from.as_deref(), &evaluated_at)?
            } else {
                SummarySectionV1::NotGranted
            },
            workers: if !workers {
                SummarySectionV1::NotGranted
            } else if !registry {
                unavailable(SummaryUnavailableV1::MigrationRequired)
            } else {
                worker_groups(tx, &evaluated_at)?
            },
            brokers: if !brokers {
                SummarySectionV1::NotGranted
            } else if !registry {
                unavailable(SummaryUnavailableV1::MigrationRequired)
            } else {
                broker_states(tx, &evaluated_at)?
            },
            quota: if let Some(section) = quota_usage_gate(workers, registry) {
                section
            } else {
                let usage = super::control::quota_usage(tx, quota)?;
                SummarySectionV1::Ready {
                    coverage: SummaryCoverageV1::CompleteRegistry,
                    data: SummaryQuotaV1 {
                        max_active_workers: usage.policy.max_active_workers.to_string(),
                        max_cpu_millis: usage.policy.max_cpu_millis.to_string(),
                        max_memory_bytes: usage.policy.max_memory_bytes.to_string(),
                        held_workers: usage.held_workers.to_string(),
                        held_cpu_millis: usage.held_cpu_millis.to_string(),
                        held_memory_bytes: usage.held_memory_bytes.to_string(),
                    },
                }
            },
            usage: match quota_usage_gate(workers, registry) {
                Some(section) => section,
                None => usage(tx, from.as_deref(), &evaluated_at)?,
            },
            attention: if !(workers || brokers) {
                SummarySectionV1::NotGranted
            } else if !registry {
                unavailable(SummaryUnavailableV1::MigrationRequired)
            } else if owned && !brokers {
                unavailable(SummaryUnavailableV1::ProfileUnavailable)
            } else {
                // On the owned profile only the broker facts are read.
                attention(tx, &evaluated_at, workers && !owned, brokers)?
            },
            memberships: if members {
                memberships(tx, &current)?
            } else {
                SummarySectionV1::NotGranted
            },
        };
        let ready = [
            matches!(sections.resources, SummarySectionV1::Ready { .. }),
            matches!(sections.decisions, SummarySectionV1::Ready { .. }),
            matches!(sections.workers, SummarySectionV1::Ready { .. }),
            matches!(sections.brokers, SummarySectionV1::Ready { .. }),
            matches!(sections.quota, SummarySectionV1::Ready { .. }),
            matches!(sections.usage, SummarySectionV1::Ready { .. }),
            matches!(sections.attention, SummarySectionV1::Ready { .. }),
            matches!(sections.memberships, SummarySectionV1::Ready { .. }),
        ]
        .into_iter()
        .filter(|ready| *ready)
        .count();
        let read_receipt = self.record_human_read_checked(
            tx,
            current.principal(),
            Some(&current),
            "summary",
            ready,
            transient,
        )?;
        let summary = HumanSummaryV1 {
            version: 1,
            context_id: frame.context_id.clone(),
            authorization_version: frame.authorization_version.clone(),
            mode: current.mode(),
            evaluated_at: evaluated_at.clone(),
            period: SummaryPeriodV1 {
                window,
                from,
                to: evaluated_at,
            },
            consistency: "transaction_snapshot".into(),
            sections,
            read_receipt,
        };
        let value = serde_json::to_value(&summary)?;
        anyhow::ensure!(
            self.redactor.union(transient).value(&value) == value,
            "human summary requires redaction"
        );
        anyhow::ensure!(
            serde_json::to_vec(&summary)?.len() <= HUMAN_MAX_PAGE_BYTES,
            "human summary exceeds its byte bound"
        );
        Ok(summary)
    }
}

fn unavailable<T>(code: SummaryUnavailableV1) -> SummarySectionV1<T> {
    SummarySectionV1::Unavailable { code }
}

/// Quota and usage require registry access in an admitted store format.
fn quota_usage_gate<T>(granted: bool, registry: bool) -> Option<SummarySectionV1<T>> {
    if !granted {
        Some(SummarySectionV1::NotGranted)
    } else if !registry {
        Some(unavailable(SummaryUnavailableV1::MigrationRequired))
    } else {
        None
    }
}

fn resources(
    tx: &Connection,
    scope: &AuthorizedScopeV1,
) -> anyhow::Result<SummarySectionV1<SummaryResourcesV1>> {
    let sql = format!(
        "SELECT r.resource_kind,COUNT(*) FROM identity_resources r WHERE r.active=1 AND json_extract(r.payload_json,'$.organization_scope')=:organization AND {} GROUP BY r.resource_kind",
        super::human::allowed_sql(scope, ResourcePermissionV1::Metadata)
    );
    let key = scope.principal().key()?;
    let mut statement = tx.prepare(&sql)?;
    let rows = statement
        .query_map(
            named_params! {":organization": scope.organization_scope(), ":principal": key},
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut by_kind: SummaryCountsV1 = ["session", "agent", "sandbox", "project"]
        .into_iter()
        .map(|kind| (kind.to_owned(), count(0)))
        .collect();
    for (kind, value) in rows {
        anyhow::ensure!(
            by_kind.contains_key(&kind),
            "unknown authorized resource kind"
        );
        by_kind.insert(kind, count(u64::try_from(value)?));
    }
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::AuthorizedSelection,
        data: SummaryResourcesV1 { by_kind },
    })
}

/// Memberships of the context's own organization, from the identity registry
/// in this transaction. One membership exists per principal and organization.
fn memberships(
    tx: &Connection,
    scope: &AuthorizedScopeV1,
) -> anyhow::Result<SummarySectionV1<SummaryMembershipsV1>> {
    let (active, inactive, inactive_accounts): (i64, i64, i64) = tx.query_row(
        "SELECT COALESCE(SUM(m.active=1),0),COALESCE(SUM(m.active=0),0),COALESCE(SUM(m.active=1 AND json_extract(a.payload_json,'$.active')=0),0) FROM identity_memberships m JOIN identity_accounts a ON a.principal_key=m.principal_key WHERE m.organization_scope=?1",
        [scope.organization_scope()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::AuthorizedSelection,
        data: SummaryMembershipsV1 {
            by_state: counts([
                ("active".to_owned(), u64::try_from(active)?),
                ("inactive".to_owned(), u64::try_from(inactive)?),
            ]),
            inactive_accounts: count(u64::try_from(inactive_accounts)?),
        },
    })
}

/// Gateway decisions on authorized resources, newest first, within the
/// period and the journal row budget. A budget cut is reported, not hidden.
fn decisions(
    tx: &Connection,
    scope: &AuthorizedScopeV1,
    from: Option<&str>,
    to: &str,
) -> anyhow::Result<SummarySectionV1<SummaryDecisionsV1>> {
    let sql = format!(
        "SELECT e.decision,e.received_at FROM events e JOIN identity_resources r ON r.resource_kind=CASE WHEN json_extract(e.payload,'$.session_id') IS NOT NULL THEN 'session' WHEN e.sandbox_id IS NOT NULL THEN 'sandbox' WHEN e.agent_id IS NOT NULL THEN 'agent' ELSE 'project' END AND r.resource_id=COALESCE(json_extract(e.payload,'$.session_id'),e.sandbox_id,e.agent_id,e.project_id) WHERE e.decision IS NOT NULL AND e.kind NOT GLOB 'control.identity.*' AND r.active=1 AND json_extract(r.payload_json,'$.organization_scope')=:organization AND (:from IS NULL OR e.received_at>=:from) AND e.received_at<=:to AND {} ORDER BY e.seq DESC LIMIT :limit",
        super::human::allowed_sql(scope, ResourcePermissionV1::Metadata)
    );
    let key = scope.principal().key()?;
    let mut statement = tx.prepare(&sql)?;
    let rows = statement
        .query_map(
            named_params! {
                ":organization": scope.organization_scope(),
                ":principal": key,
                ":from": from,
                ":to": to,
                ":limit": MAX_JOURNAL_ROWS + 1,
            },
            |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let budget_reached = rows.len() as i64 > MAX_JOURNAL_ROWS;
    let mut by_outcome: BTreeMap<String, u64> = ["allow", "deny", "review"]
        .into_iter()
        .map(|outcome| (outcome.to_owned(), 0))
        .collect();
    let mut oldest: Option<String> = None;
    for (decision, received_at) in rows.into_iter().take(MAX_JOURNAL_ROWS as usize) {
        if oldest
            .as_deref()
            .is_none_or(|current| received_at.as_str() < current)
        {
            oldest = Some(received_at);
        }
        if let Some(decision) = decision {
            let slot = by_outcome
                .get_mut(&decision)
                .ok_or_else(|| anyhow::anyhow!("unknown recorded decision"))?;
            *slot += 1;
        }
    }
    let complete = !budget_reached;
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::VerifiedJournal,
        data: SummaryDecisionsV1 {
            by_outcome: by_outcome.into_iter().map(|(k, v)| (k, count(v))).collect(),
            complete,
            oldest_counted_at: if complete { None } else { oldest },
        },
    })
}

fn worker_rows(tx: &Connection) -> anyhow::Result<Option<Vec<WorkerV1>>> {
    let rows: i64 = tx.query_row("SELECT COUNT(*) FROM workers", [], |r| r.get(0))?;
    if rows > MAX_WORKER_ROWS {
        return Ok(None);
    }
    let mut statement = tx.prepare("SELECT snapshot_json FROM workers ORDER BY worker_id")?;
    let workers = statement
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|row| Ok(serde_json::from_str(&row?)?))
        .collect::<anyhow::Result<Vec<WorkerV1>>>()?;
    Ok(Some(workers))
}

fn worker_groups(
    tx: &Connection,
    evaluated_at: &str,
) -> anyhow::Result<SummarySectionV1<SummaryWorkersV1>> {
    let Some(workers) = worker_rows(tx)? else {
        return Ok(unavailable(SummaryUnavailableV1::CapacityExceeded));
    };
    let mut by_state = Vec::new();
    let mut held = 0u64;
    type Groups = BTreeMap<(String, String), (Vec<(String, u64)>, u64)>;
    let mut groups: Groups = BTreeMap::new();
    for worker in &workers {
        let state = label(&worker.state)?;
        by_state.push((state.clone(), 1));
        held += u64::from(worker.quota_held);
        let runtime = label(&worker.launch.runtime_kind)?;
        let group = groups
            .entry((worker.launch.authority_id.clone(), runtime))
            .or_default();
        group.0.push((state, 1));
        group.1 += u64::from(worker.quota_held);
    }
    let mut projected = Vec::new();
    for ((authority, runtime), (states, quota_held)) in groups {
        let runtime_kind: RuntimeKindV1 = serde_json::from_value(Value::String(runtime.clone()))?;
        let association = super::broker_registry::federation::association(
            tx,
            Some((&authority, runtime_kind)),
            evaluated_at,
            true,
        )?;
        projected.push(SummaryWorkerGroupV1 {
            association: label(&association.status)?,
            runtime_kind: runtime,
            broker: match association.broker {
                Some(broker) => Some(SummaryBrokerRefV1 {
                    broker_id: broker.broker_id,
                    state: label(&broker.state)?,
                    last_received_at: broker.last_received_at,
                    lease_expires_at: broker.lease_expires_at,
                }),
                None => None,
            },
            by_state: counts(states),
            quota_held: count(quota_held),
        });
    }
    // Brokers first by identifier, then the groups no registered broker owns.
    projected.sort_by(|a, b| {
        (
            a.broker.is_none(),
            a.broker.as_ref().map(|b| b.broker_id.clone()),
        )
            .cmp(&(
                b.broker.is_none(),
                b.broker.as_ref().map(|b| b.broker_id.clone()),
            ))
    });
    let groups_complete = projected.len() <= SUMMARY_MAX_GROUPS;
    projected.truncate(SUMMARY_MAX_GROUPS);
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::CompleteRegistry,
        data: SummaryWorkersV1 {
            by_state: counts(by_state),
            quota_held: count(held),
            groups: projected,
            groups_complete,
            runtime_inventory: "unknown".into(),
        },
    })
}

fn broker_states(
    tx: &Connection,
    evaluated_at: &str,
) -> anyhow::Result<SummarySectionV1<SummaryBrokersV1>> {
    let states = super::broker_registry::states_at(tx, evaluated_at)?;
    let mut by_state: Vec<(String, u64)> = [
        BrokerStateV1::Unseen,
        BrokerStateV1::Current,
        BrokerStateV1::Stale,
        BrokerStateV1::Expired,
        BrokerStateV1::Revoked,
        BrokerStateV1::ClockUncertain,
    ]
    .iter()
    .map(|state| Ok((label(state)?, 0)))
    .collect::<anyhow::Result<_>>()?;
    for (_, state, _) in &states {
        by_state.push((label(state)?, 1));
    }
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::CompleteRegistry,
        data: SummaryBrokersV1 {
            by_state: counts(by_state),
        },
    })
}

/// Terminal allocations whose finish lies in the period. Decimal sums stay
/// exact (u128) and refuse overflow instead of rounding.
fn usage(
    tx: &Connection,
    from: Option<&str>,
    to: &str,
) -> anyhow::Result<SummarySectionV1<SummaryUsageV1>> {
    let rows: i64 = tx.query_row("SELECT COUNT(*) FROM worker_allocations", [], |r| r.get(0))?;
    if rows > MAX_ALLOCATION_ROWS {
        return Ok(unavailable(SummaryUnavailableV1::CapacityExceeded));
    }
    let from = from
        .map(chrono::DateTime::parse_from_rfc3339)
        .transpose()
        .context("invalid usage period start")?;
    let to = chrono::DateTime::parse_from_rfc3339(to).context("invalid usage period end")?;
    let mut statement = tx.prepare("SELECT payload_json FROM worker_allocations")?;
    let allocations = statement
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|row| Ok(serde_json::from_str(&row?)?))
        .collect::<anyhow::Result<Vec<crate::control::AllocationV1>>>()?;
    let (mut n, mut duration, mut cpu, mut memory) = (0u64, 0u128, 0u128, 0u128);
    for allocation in allocations {
        anyhow::ensure!(
            allocation.method_version == 1 && !allocation.billable,
            "unknown allocation method"
        );
        // The ledger normalizes runtime observations to UTC and can contain signed years.
        let finished = allocation
            .finished_at
            .parse::<chrono::DateTime<chrono::Utc>>()
            .context("invalid allocation finish time")?;
        if from.as_ref().is_some_and(|from| &finished < from) || finished > to {
            continue;
        }
        let add = |sum: u128, value: &str| -> anyhow::Result<u128> {
            sum.checked_add(value.parse::<u128>()?)
                .ok_or_else(|| anyhow::anyhow!("allocation sum overflow"))
        };
        n += 1;
        duration = add(duration, &allocation.duration_ns)?;
        cpu = add(cpu, &allocation.cpu_millicore_nanoseconds)?;
        memory = add(memory, &allocation.memory_byte_nanoseconds)?;
    }
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::CompleteRegistry,
        data: SummaryUsageV1 {
            allocations: count(n),
            duration_ns: duration.to_string(),
            cpu_millicore_nanoseconds: cpu.to_string(),
            memory_byte_nanoseconds: memory.to_string(),
            method_version: 1,
            billable: false,
        },
    })
}

/// Points of attention derived only from durable control states.
fn attention(
    tx: &Connection,
    evaluated_at: &str,
    workers: bool,
    brokers: bool,
) -> anyhow::Result<SummarySectionV1<SummaryAttentionV1>> {
    let mut items = Vec::new();
    if workers {
        let Some(rows) = worker_rows(tx)? else {
            return Ok(unavailable(SummaryUnavailableV1::CapacityExceeded));
        };
        for worker in rows {
            let at = worker
                .last_observation
                .as_ref()
                .map(|observation| observation.observed_at.clone());
            let mut push = |kind: &str| {
                items.push(SummaryAttentionItemV1 {
                    kind: kind.into(),
                    subject_kind: "worker".into(),
                    subject_id: worker.worker_id.clone(),
                    at: at.clone(),
                })
            };
            if worker.state == WorkerStateV1::InDoubt {
                push("worker_in_doubt");
            }
            if worker.allocation_inconsistent {
                push("worker_allocation_inconsistent");
            }
            if worker
                .last_observation
                .as_ref()
                .is_some_and(|observation| observation.oom_killed == Some(true))
            {
                push("worker_oom_killed");
            }
        }
    }
    if brokers {
        for (broker_id, state, received_at) in super::broker_registry::states_at(tx, evaluated_at)?
        {
            let kind = match state {
                BrokerStateV1::Current => continue,
                BrokerStateV1::Unseen => "broker_heartbeat_unseen",
                BrokerStateV1::Stale => "broker_lease_stale",
                BrokerStateV1::Expired => "broker_grant_expired",
                BrokerStateV1::Revoked => "broker_revoked",
                BrokerStateV1::ClockUncertain => "broker_clock_uncertain",
            };
            items.push(SummaryAttentionItemV1 {
                kind: kind.into(),
                subject_kind: "broker".into(),
                subject_id: broker_id,
                at: received_at,
            });
        }
    }
    let by_kind = counts(items.iter().map(|item| (item.kind.clone(), 1)));
    // Compare instants before truncation, preserving the original timestamp in the report.
    let mut timed = items
        .into_iter()
        .map(|item| {
            let at = item
                .at
                .as_deref()
                .map(chrono::DateTime::parse_from_rfc3339)
                .transpose()?;
            Ok((at, item))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    timed.sort_unstable_by(|(ta, a), (tb, b)| {
        tb.cmp(ta)
            .then_with(|| a.subject_id.cmp(&b.subject_id))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    let has_more = timed.len() > SUMMARY_MAX_ATTENTION;
    let items = timed
        .into_iter()
        .take(SUMMARY_MAX_ATTENTION)
        .map(|(_, item)| item)
        .collect();
    Ok(SummarySectionV1::Ready {
        coverage: SummaryCoverageV1::CompleteRegistry,
        data: SummaryAttentionV1 {
            by_kind,
            items,
            has_more,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{AllocationProvenanceV1, AllocationSourceV1, AllocationV1};
    use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};

    fn allocation_ledger() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute(
            "CREATE TABLE worker_allocations (payload_json TEXT NOT NULL)",
            [],
        )
        .unwrap();
        db
    }

    fn insert_observed_allocation(
        db: &Connection,
        id: u128,
        started: DateTime<FixedOffset>,
        finished: DateTime<FixedOffset>,
    ) -> AllocationV1 {
        let duration = u128::try_from((finished - started).num_nanoseconds().unwrap()).unwrap();
        let allocation = AllocationV1 {
            worker_id: uuid::Uuid::from_u128(id).to_string(),
            attempt_id: uuid::Uuid::from_u128(id + 4).to_string(),
            terminal_observation_id: uuid::Uuid::from_u128(id + 8).to_string(),
            started_at: started
                .with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Nanos, true),
            finished_at: finished
                .with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Nanos, true),
            duration_ns: duration.to_string(),
            cpu_millicore_nanoseconds: (duration * 2000).to_string(),
            memory_byte_nanoseconds: (duration * 1_073_741_824).to_string(),
            method_version: 1,
            billable: false,
            source: AllocationSourceV1 {
                authority_id: uuid::Uuid::from_u128(13).to_string(),
                runtime_kind: RuntimeKindV1::Docker,
                container_id: "a".repeat(64),
                spec_hash: "b".repeat(64),
                provenance: AllocationProvenanceV1::Observed,
            },
        };
        db.execute(
            "INSERT INTO worker_allocations (payload_json) VALUES (?1)",
            [serde_json::to_string(&allocation).unwrap()],
        )
        .unwrap();
        allocation
    }

    #[test]
    fn usage_counts_allocations_on_both_bounds_and_excludes_adjacent_instants() {
        let db = allocation_ledger();
        for (id, finished_at, duration) in [
            (1, "2026-11-01T12:00:00.122999999Z", 1),
            (2, "2026-11-01T12:00:00.123000000Z", 2),
            (3, "2026-11-02T12:00:00.123000000Z", 4),
            (4, "2026-11-02T12:00:00.123000001Z", 8),
        ] {
            let finished = DateTime::parse_from_rfc3339(finished_at).unwrap();
            let started = finished - chrono::Duration::nanoseconds(duration);
            insert_observed_allocation(&db, id, started, finished);
        }

        let summary = usage(
            &db,
            Some("2026-11-01T12:00:00.123Z"),
            "2026-11-02T12:00:00.123Z",
        )
        .unwrap();
        let SummarySectionV1::Ready { coverage, data } = summary else {
            panic!("a valid allocation interval must be available");
        };
        assert_eq!(coverage, SummaryCoverageV1::CompleteRegistry);
        assert_eq!(data.allocations, "2");
        assert_eq!(data.duration_ns, "6");
        assert_eq!(data.cpu_millicore_nanoseconds, "12000");
        assert_eq!(data.memory_byte_nanoseconds, "6442450944");
        assert_eq!(data.method_version, 1);
        assert!(!data.billable);
    }

    #[test]
    fn usage_ignores_valid_normalized_allocation_with_extended_year_outside_window() {
        let db = allocation_ledger();
        let started = DateTime::parse_from_rfc3339("9999-12-31T23:59:58.123456789-01:00").unwrap();
        let finished = DateTime::parse_from_rfc3339("9999-12-31T23:59:59.123456789-01:00").unwrap();
        let outside = insert_observed_allocation(&db, 1, started, finished);
        assert_eq!(outside.finished_at, "+10000-01-01T00:59:59.123456789Z");

        let started = DateTime::parse_from_rfc3339("2026-11-01T12:00:00.000000001Z").unwrap();
        let finished = DateTime::parse_from_rfc3339("2026-11-01T12:00:00.000000004Z").unwrap();
        insert_observed_allocation(&db, 2, started, finished);

        let summary = usage(
            &db,
            Some("2026-11-01T00:00:00.000Z"),
            "2026-11-02T00:00:00.000Z",
        )
        .unwrap();
        let SummarySectionV1::Ready { coverage, data } = summary else {
            panic!("the out-of-period allocation must leave usage available");
        };
        assert_eq!(coverage, SummaryCoverageV1::CompleteRegistry);
        assert_eq!(data.allocations, "1");
        assert_eq!(data.duration_ns, "3");
        assert_eq!(data.cpu_millicore_nanoseconds, "6000");
        assert_eq!(data.memory_byte_nanoseconds, "3221225472");
        assert_eq!(data.method_version, 1);
        assert!(!data.billable);
    }

    #[test]
    fn allocation_errors_never_turn_into_a_partial_total() {
        let db = allocation_ledger();
        let start = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap();
        let end = DateTime::parse_from_rfc3339("2026-01-01T00:00:01Z").unwrap();
        let to = "2026-01-02T00:00:00Z";
        insert_observed_allocation(&db, 1, start, end);
        let mut row = insert_observed_allocation(&db, 2, start, end);
        let replace_second = |row: &AllocationV1| {
            assert_eq!(
                db.execute(
                    "UPDATE worker_allocations SET payload_json=?1 WHERE rowid=2",
                    [serde_json::to_string(row).unwrap()],
                )
                .unwrap(),
                1
            );
        };
        for (version, billable) in [(2, false), (1, true)] {
            row.method_version = version;
            row.billable = billable;
            replace_second(&row);
            assert_eq!(
                usage(&db, None, to).unwrap_err().to_string(),
                "unknown allocation method"
            );
        }
        row.billable = false;
        row.memory_byte_nanoseconds = u128::MAX.to_string();
        replace_second(&row);
        assert_eq!(
            usage(&db, None, to).unwrap_err().to_string(),
            "allocation sum overflow"
        );
        row.memory_byte_nanoseconds = "1073741824000000000".into();
        replace_second(&row);
        let SummarySectionV1::Ready { data, .. } = usage(&db, None, to).unwrap() else {
            panic!("the corrected ledger must be readable");
        };
        assert_eq!(data.allocations, "2");
        assert_eq!(data.memory_byte_nanoseconds, "2147483648000000000");
    }

    #[test]
    fn oversized_ledger_reports_capacity_before_reading_any_payload() {
        let db = allocation_ledger();
        // An undecodable sentinel proves that the count short-circuits the scan.
        db.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
             INSERT INTO worker_allocations SELECT '{}' FROM n",
            [MAX_ALLOCATION_ROWS + 1],
        )
        .unwrap();
        assert!(matches!(
            usage(&db, None, "2026-01-02T00:00:00Z"),
            Ok(SummarySectionV1::Unavailable {
                code: SummaryUnavailableV1::CapacityExceeded,
            })
        ));
    }

    #[test]
    fn summary_window_counts_a_decision_after_a_backwards_clock_step() -> anyhow::Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE events(seq INTEGER PRIMARY KEY, received_at TEXT, decision TEXT,
                                 kind TEXT, project_id TEXT, sandbox_id TEXT, agent_id TEXT, payload TEXT);
             CREATE TABLE identity_resources(resource_kind TEXT, resource_id TEXT,
                                             active INTEGER, payload_json TEXT);
             INSERT INTO identity_resources VALUES ('project','project-qa',1,'{\"organization_scope\":\"org-qa\"}');",
        )?;
        for (seq, timestamp, outcome) in [
            (1, "2026-12-01T00:00:00.001Z", "deny"),
            (2, "2026-11-30T23:59:59.999Z", "allow"),
        ] {
            db.execute(
                "INSERT INTO events VALUES (?1,?2,?3,'qa.decision','project-qa',NULL,NULL,'{}')",
                rusqlite::params![seq, timestamp, outcome],
            )?;
        }
        let principal = PrincipalRefV1::HumanLocal {
            installation_id: "00000000-0000-4000-8000-000000000001".into(),
            account_id: "00000000-0000-4000-8000-000000000002".into(),
        };
        let membership = MembershipV1 {
            version: 1,
            membership_id: "00000000-0000-4000-8000-000000000003".into(),
            principal: principal.clone(),
            tenant_id: "tenant-qa".into(),
            organization_scope: "org-qa".into(),
            revision: 1,
            active: true,
            capabilities: [HumanCapabilityV1::ReadTenantMetadata]
                .into_iter()
                .collect(),
        };
        let scope = authorize_context(&principal, &membership, ContextModeV1::Administration, 1)?;
        let result = decisions(
            &db,
            &scope,
            Some("2026-12-01T00:00:00.000Z"),
            "2026-12-02T00:00:00.000Z",
        )?;
        let SummarySectionV1::Ready { data, .. } = result else {
            panic!("authorized journal section must be available");
        };
        assert!(data.complete);
        assert_eq!(data.by_outcome["allow"], "0");
        assert_eq!(
            data.by_outcome["deny"], "1",
            "the in-window decision is in the older sequence"
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "human_summary_time_tests.rs"]
mod time_tests;
