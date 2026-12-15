//! Receipt-time histogram of the authorized, retained Journal. The owner's
//! checked transaction covers the ACL, the bounded scan and its durable receipt.
use super::*;
use chrono::{DateTime, TimeDelta, Utc};

const MAX_SCAN_POSITIONS: i64 = 4096;

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub(crate) enum TrendWindow {
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "6h")]
    SixHours,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

impl TrendWindow {
    fn layout(self) -> (i32, TimeDelta) {
        match self {
            Self::Hour => (12, TimeDelta::minutes(5)),
            Self::SixHours => (12, TimeDelta::minutes(30)),
            Self::Day => (24, TimeDelta::hours(1)),
            Self::Week => (7, TimeDelta::days(1)),
        }
    }
}

#[derive(Default, Serialize)]
struct Counts {
    allow: u32,
    deny: u32,
    review: u32,
    unspecified: u32,
}

#[derive(Serialize)]
#[serde(tag = "coverage", content = "counts", rename_all = "snake_case")]
enum Observation {
    Complete(Counts),
    Indeterminate(()),
}

#[derive(Serialize)]
struct Bucket {
    start_at: DateTime<Utc>,
    end_at: DateTime<Utc>,
    #[serde(flatten)]
    observation: Observation,
}

#[derive(Serialize)]
pub(crate) struct JournalTrends {
    evaluated_at: DateTime<Utc>,
    time_basis: &'static str,
    window: TrendWindow,
    buckets: Vec<Bucket>,
    read_receipt: HumanReadReceiptV1,
}

fn bounds(tx: &Connection) -> anyhow::Result<(i64, Option<DateTime<Utc>>)> {
    let head = audit_head(tx)?.0;
    let (archived, _) = crate::audit::retention::ledger::base(tx)?;
    let omitted = (head - MAX_SCAN_POSITIONS).max(archived);
    if omitted == 0 {
        return Ok((0, None));
    }
    // A receive clock can move backwards. Only the checked cumulative maximum
    // through the omitted prefix proves that a later bucket is unaffected.
    let floor: String = if omitted == archived {
        crate::audit::retention::ledger::latest_floor(tx)?
            .context("missing archived journal time floor")?
    } else {
        tx.query_row(
            "SELECT max_received_at FROM audit_time_floors WHERE event_seq=?1",
            [omitted],
            |r| r.get(0),
        )?
    };
    Ok((omitted, Some(DateTime::parse_from_rfc3339(&floor)?.into())))
}

fn buckets(
    window: TrendWindow,
    end: DateTime<Utc>,
    omitted_through: Option<DateTime<Utc>>,
) -> Vec<Bucket> {
    let (length, width) = window.layout();
    (0..length)
        .map(|index| {
            let start_at = end - width * (length - index);
            Bucket {
                start_at,
                end_at: start_at + width,
                observation: if omitted_through.is_some_and(|floor| floor >= start_at) {
                    Observation::Indeterminate(())
                } else {
                    Observation::Complete(Counts::default())
                },
            }
        })
        .collect()
}

fn count_events(
    tx: &Connection,
    scope: &AuthorizedScopeV1,
    omitted: i64,
    buckets: &mut [Bucket],
) -> anyhow::Result<()> {
    let include_guard_v1 = scope.mode() == ContextModeV1::Administration
        && scope.has_capability(HumanCapabilityV1::ReadTenantMetadata);
    // Keep the bounded ROWID range as the outer loop. Each candidate looks up
    // one resource by its unique (kind,id), then its ACL.
    let sql = if include_guard_v1 {
        format!(
            "SELECT e.received_at,e.decision,json_extract(e.payload,'$.coverage')
               FROM events e LEFT JOIN identity_resources r ON {EVENT_RESOURCE_MATCH}
              WHERE e.seq>:omitted AND e.kind NOT GLOB 'control.identity.*'
                AND ((r.resource_key IS NOT NULL AND r.active=1 AND json_extract(r.payload_json,'$.organization_scope')=:organization AND {})
                  OR (r.resource_key IS NULL AND {GUARD_V1_ADMIN_JOURNAL_KINDS_SQL} AND :principal IS NOT NULL))",
            allowed(scope, ResourcePermissionV1::Metadata)
        )
    } else {
        format!(
            "SELECT e.received_at,e.decision,json_extract(e.payload,'$.coverage')
               FROM events e CROSS JOIN identity_resources r ON {EVENT_RESOURCE_MATCH}
              WHERE e.seq>:omitted AND e.kind NOT GLOB 'control.identity.*'
                AND r.active=1 AND json_extract(r.payload_json,'$.organization_scope')=:organization
                AND {}",
            allowed(scope, ResourcePermissionV1::Metadata)
        )
    };
    let mut statement = tx.prepare(&sql)?;
    let mut rows = statement.query(named_params! {
        ":omitted": omitted,
        ":organization": scope.organization_scope(),
        ":principal": scope.principal().key()?,
    })?;
    while let Some(row) = rows.next()? {
        let received: DateTime<Utc> =
            DateTime::parse_from_rfc3339(row.get_ref(0)?.as_str()?)?.into();
        let index = buckets.partition_point(|bucket| bucket.end_at <= received);
        let Some(bucket) = buckets.get_mut(index).filter(|b| b.start_at <= received) else {
            continue;
        };
        if !matches!(row.get_ref(2)?.as_str()?, "native" | "observed") {
            bucket.observation = Observation::Indeterminate(());
        }
        if let Observation::Complete(counts) = &mut bucket.observation {
            match row.get::<_, Option<String>>(1)?.as_deref() {
                Some("allow") => counts.allow += 1,
                Some("deny") => counts.deny += 1,
                Some("review") => counts.review += 1,
                None => counts.unspecified += 1,
                Some(_) => anyhow::bail!("invalid journal decision"),
            }
        }
    }
    Ok(())
}

impl Store {
    pub(crate) fn modern_journal_trends(
        &self,
        access: &HumanSourceAccess<'_>,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
        redactor: &Redactor,
    ) -> anyhow::Result<JournalTrends> {
        self.with_modern_read(access, |tx| {
            identity::require_human_read(tx)?;
            let current = identity::revalidate_scope_checked(tx, scope, &self.tenant_id)?;
            require_metadata(&current)?;
            let evaluated_at = Utc::now();
            let (omitted, floor) = bounds(tx)?;
            let mut buckets = buckets(window, evaluated_at, floor);
            count_events(tx, &current, omitted, &mut buckets)?;
            let read_receipt = self.record_human_read_checked(
                tx,
                current.principal(),
                Some(&current),
                "events",
                buckets.len(),
                redactor,
            )?;
            Ok(JournalTrends {
                evaluated_at,
                time_basis: "received_at_utc",
                window,
                buckets,
                read_receipt,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_limit_uses_cumulative_receive_floor_even_after_a_clock_step() -> anyhow::Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE events(seq INTEGER PRIMARY KEY,hash TEXT,received_at TEXT);
             CREATE TABLE audit_time_floors(event_seq INTEGER PRIMARY KEY,max_received_at TEXT);",
        )?;
        let cutoff = "2026-12-01T10:30:00Z";
        db.execute(
            "INSERT INTO events VALUES(1,'first','2026-12-01T10:30:00Z'),
                                      (2,'second','2026-12-01T10:05:00Z'),
                                      (?1,'head','2026-12-01T10:50:00Z')",
            [2 + MAX_SCAN_POSITIONS],
        )?;
        db.execute("INSERT INTO audit_time_floors VALUES(2,?1)", [cutoff])?;
        let (after, omitted_through) = bounds(&db)?;
        assert_eq!(after, 2);
        let end = DateTime::parse_from_rfc3339("2026-12-01T11:00:00Z")?.into();
        let buckets = buckets(TrendWindow::Hour, end, omitted_through);
        // Inclusive maximum at exactly 10:30: it can still affect [10:30,10:35).
        assert!(
            buckets[..7]
                .iter()
                .all(|b| matches!(b.observation, Observation::Indeterminate(())))
        );
        assert!(
            buckets[7..]
                .iter()
                .all(|b| matches!(b.observation, Observation::Complete(_)))
        );
        Ok(())
    }
}
