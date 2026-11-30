//! Read-only schema and historical projection validator for `runner_review_bindings`.
//! Runtime runner review binding provisioning and verification were removed in V1 (R19/R20).
use super::*;
use crate::control::review_binding::{self as contract, *};
use contract::{conflict, require};

pub(super) const SCHEMA: [(&str, &str, &str); 3] = [
    (
        "table",
        "runner_review_bindings",
        "CREATE TABLE runner_review_bindings(binding_id TEXT PRIMARY KEY NOT NULL,credential_id TEXT NOT NULL,tenant_id TEXT NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)),binding_revision INTEGER NOT NULL CHECK(binding_revision>=1),policy_revision INTEGER NOT NULL CHECK(policy_revision>=1),snapshot_json TEXT NOT NULL,snapshot_hash TEXT NOT NULL,last_event_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq))",
    ),
    (
        "index",
        "runner_review_bindings_active_credential",
        "CREATE UNIQUE INDEX runner_review_bindings_active_credential ON runner_review_bindings(credential_id,tenant_id) WHERE active=1",
    ),
    (
        "index",
        "runner_review_bindings_active_tenant",
        "CREATE UNIQUE INDEX runner_review_bindings_active_tenant ON runner_review_bindings(tenant_id) WHERE active=1",
    ),
];
pub(super) const AUTO_INDEX_COUNTS: [(&str, u32); 1] = [("runner_review_bindings", 2)];
const PROVISION_KIND: &str = "control.review_binding.provisioned";
const REVOKE_KIND: &str = "control.review_binding.revoked";
pub(crate) const MAX_REVIEW_BINDING_RECORD_BYTES: usize = 120 * 1024;

fn require_modern(db: &Connection) -> anyhow::Result<()> {
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    require_modern_format(version)
}

fn require_modern_format(version: i64) -> anyhow::Result<()> {
    if matches!(version, 14 | 15) {
        Ok(())
    } else {
        Err(ReviewBindingFailureV1::MigrationRequired.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Durable serde binding-change contract; preserve the value shape.
#[allow(clippy::large_enum_variant)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum BindingChangeV1 {
    Provision {
        command: ProvisionRunnerReviewBindingV1,
    },
    Revoke {
        command: RevokeRunnerReviewBindingV1,
    },
}
impl BindingChangeV1 {
    fn operation_id(&self) -> &str {
        match self {
            Self::Provision { command } => &command.operation_id,
            Self::Revoke { command } => &command.operation_id,
        }
    }
    fn binding_id(&self) -> &str {
        match self {
            Self::Provision { command } => &command.binding.binding_id,
            Self::Revoke { command } => &command.binding_id,
        }
    }
    fn expected_revision(&self) -> u64 {
        match self {
            Self::Provision { command } => command.expected_revision,
            Self::Revoke { command } => command.expected_revision,
        }
    }
    fn input_hash(&self) -> anyhow::Result<String> {
        match self {
            Self::Provision { command } => command.input_hash(),
            Self::Revoke { command } => command.input_hash(),
        }
    }
    fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::Provision { command } => command.validate(),
            Self::Revoke { command } => command.validate(),
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Self::Provision { .. } => PROVISION_KIND,
            Self::Revoke { .. } => REVOKE_KIND,
        }
    }
}

/// Historical evidence, deliberately descriptive and never a live proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRecordV1 {
    version: u32,
    authority_source_id: String,
    owner_incarnation: String,
    input_hash: String,
    previous_revision: u64,
    change: BindingChangeV1,
    snapshot: ReviewBindingSnapshotV1,
}
impl BindingRecordV1 {
    fn validate(&self, tenant: &str) -> anyhow::Result<()> {
        self.change.validate()?;
        self.snapshot.validate()?;
        require(
            self.version == 1
                && self.snapshot.binding.tenant_id == tenant
                && self.change.binding_id() == self.snapshot.binding.binding_id
                && self.input_hash == self.change.input_hash()?
                && self.previous_revision == self.change.expected_revision(),
        )?;
        for value in [&self.authority_source_id, &self.owner_incarnation] {
            require(
                uuid::Uuid::parse_str(value)
                    .is_ok_and(|id| !id.is_nil() && id.to_string() == *value),
            )?;
        }
        require(serde_json::to_vec(self)?.len() <= MAX_REVIEW_BINDING_RECORD_BYTES)
    }
}

fn transition(
    previous: Option<&ReviewBindingSnapshotV1>,
    change: &BindingChangeV1,
) -> anyhow::Result<ReviewBindingSnapshotV1> {
    change.validate()?;
    conflict(previous.map_or(0, |old| old.binding.revision) == change.expected_revision())?;
    match change {
        BindingChangeV1::Provision { command } => {
            conflict(
                previous.map_or(0, |old| old.policy.revision) == command.expected_policy_revision,
            )?;
            if let Some(old) = previous {
                old.validate()?;
                // A technical credential is never reassigned to another tenant
                // or namespace. A revoked generation cannot be resurrected.
                conflict(
                    old.binding.credential_id == command.binding.credential_id
                        && old.binding.tenant_id == command.binding.tenant_id
                        && old.binding.control_namespace_uuid
                            == command.binding.control_namespace_uuid
                        && old.policy.policy_id == command.policy.policy_id,
                )?;
                conflict(
                    command.binding.credential_generation >= old.binding.credential_generation
                        && (old.binding.active
                            || command.binding.credential_generation
                                > old.binding.credential_generation),
                )?;
                conflict(
                    command.binding.credential_generation
                        <= old.binding.credential_generation.saturating_add(1),
                )?;
            }
            let snapshot = ReviewBindingSnapshotV1 {
                version: 1,
                binding: command.binding.clone(),
                policy: command.policy.clone(),
                binding_digest: command.binding.digest()?,
                policy_digest: command.policy.digest()?,
            };
            snapshot.validate()?;
            Ok(snapshot)
        }
        BindingChangeV1::Revoke { command } => {
            let old = previous.ok_or(ReviewBindingFailureV1::NotFound)?;
            old.validate()?;
            conflict(old.binding.active && old.binding_digest == command.expected_binding_digest)?;
            let mut snapshot = old.clone();
            snapshot.binding.revision = snapshot
                .binding
                .revision
                .checked_add(1)
                .ok_or(ReviewBindingFailureV1::Conflict)?;
            contract::revision(snapshot.binding.revision)?;
            snapshot.binding.active = false;
            snapshot.binding_digest = snapshot.binding.digest()?;
            snapshot.validate()?;
            Ok(snapshot)
        }
    }
}

#[derive(Default)]
pub(crate) struct Projection {
    snapshots: BTreeMap<String, (ReviewBindingSnapshotV1, i64)>,
    operations: BTreeMap<String, (String, i64)>,
    last_seq: i64,
}
fn ensure_cardinality(
    projection: &Projection,
    next: &ReviewBindingSnapshotV1,
) -> anyhow::Result<()> {
    if !next.binding.active {
        return Ok(());
    }
    for (id, (other, _)) in &projection.snapshots {
        if id == &next.binding.binding_id {
            continue;
        }
        conflict(
            !other.binding.active
                || (other.binding.tenant_id != next.binding.tenant_id
                    && other.binding.credential_id != next.binding.credential_id),
        )?;
        if other.binding.credential_id == next.binding.credential_id {
            // New binding IDs are not a route around the credential's durable
            // generation floor or its original tenant/namespace assignment.
            conflict(
                next.binding.tenant_id == other.binding.tenant_id
                    && next.binding.control_namespace_uuid == other.binding.control_namespace_uuid
                    && next.binding.credential_generation > other.binding.credential_generation,
            )?;
        }
        // A new binding ID must use its own policy identity, rather than reset
        // the revision of a previously provisioned logical policy to one.
        conflict(next.policy.policy_id != other.policy.policy_id)?;
    }
    Ok(())
}
impl Projection {
    fn observe(&mut self, stored: &StoredEvent, tenant: &str) -> anyhow::Result<()> {
        self.apply(&record(stored, tenant)?, stored.seq, tenant)
    }

    /// Replay Review binding markers already verified as audit chain links.
    /// The source and namespace come from the verified creation anchor.
    pub(crate) fn observe_for_source(
        &mut self,
        stored: &StoredEvent,
        tenant: &str,
        source: uuid::Uuid,
        namespace: uuid::Uuid,
    ) -> anyhow::Result<()> {
        if !stored.event.kind.starts_with("control.review_binding.") {
            return Ok(());
        }
        let record = record(stored, tenant)?;
        require(
            record.authority_source_id == source.to_string()
                && record.snapshot.binding.control_namespace_uuid == namespace.to_string(),
        )?;
        self.apply(&record, stored.seq, tenant)
    }

    pub(in crate::audit) fn snapshot_at_prefix(
        &self,
        id: &str,
    ) -> Option<&ReviewBindingSnapshotV1> {
        self.snapshots.get(id).map(|(snapshot, _)| snapshot)
    }

    #[cfg(feature = "mysql-storage")]
    pub(crate) fn row_count(&self) -> usize {
        self.snapshots.len()
    }

    fn apply(&mut self, record: &BindingRecordV1, seq: i64, tenant: &str) -> anyhow::Result<()> {
        record.validate(tenant)?;
        require(seq > self.last_seq)?;
        conflict(!self.operations.contains_key(record.change.operation_id()))?;
        let previous = self.snapshots.get(record.change.binding_id());
        let next = transition(previous.map(|(snapshot, _)| snapshot), &record.change)?;
        require(next == record.snapshot)?;
        // The first vertical admits one active tuple per tenant. Credential
        // reuse across different sources is additionally rejected by Root's
        // whole-closure index loader; this projection cannot inspect another DB.
        ensure_cardinality(self, &next)?;
        self.operations.insert(
            record.change.operation_id().into(),
            (record.input_hash.clone(), seq),
        );
        self.snapshots
            .insert(next.binding.binding_id.clone(), (next, seq));
        self.last_seq = seq;
        Ok(())
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = anyhow::Result<ReviewBindingRow>> + '_ {
        self.snapshots
            .values()
            .map(|(snapshot, seq)| ReviewBindingRow::from_snapshot(snapshot, *seq))
    }
}

fn decode(event: &Event, tenant: &str) -> anyhow::Result<BindingRecordV1> {
    require(
        [PROVISION_KIND, REVOKE_KIND].contains(&event.kind.as_str())
            && event.source == "gateway"
            && event.provenance == "observed"
            && event.coverage == "native"
            && event.session_id.is_none()
            && event.project_id.is_none()
            && event.sandbox_id.is_none()
            && event.agent_id.is_none()
            && event.parent_agent_id.is_none()
            && event.correlation_id.is_none()
            && event.trace_id.is_none()
            && event.command.is_none()
            && event.decision.is_none()
            && event.result.is_none(),
    )?;
    require(serde_json::to_vec(&event.data)?.len() <= 128 * 1024)?;
    let record: BindingRecordV1 = serde_json::from_value(event.data.clone())
        .map_err(|_| ReviewBindingFailureV1::Integrity)?;
    record.validate(tenant)?;
    require(event.id == record.change.operation_id() && event.kind == record.change.kind())?;
    Ok(record)
}

/// Strict descriptive dispatch for the parent control replay. Recognizing this
/// closed marker never constructs a runner identity or source authority.
pub(super) fn marker(event: &Event, tenant: &str) -> anyhow::Result<()> {
    decode(event, tenant).map(|_| ())
}

fn record(stored: &StoredEvent, tenant: &str) -> anyhow::Result<BindingRecordV1> {
    decode(&stored.event, tenant)
}

type SqlRow = Vec<rusqlite::types::Value>;

/// The columns derived from the verified binding history before SQL encoding.
#[derive(PartialEq, Eq)]
pub(crate) struct ReviewBindingRow {
    pub(crate) binding_id: String,
    pub(crate) credential_id: String,
    pub(crate) tenant_id: String,
    pub(crate) active: bool,
    pub(crate) binding_revision: i64,
    pub(crate) policy_revision: i64,
    pub(crate) snapshot_json: String,
    pub(crate) snapshot_hash: String,
    pub(crate) last_event_seq: i64,
}

impl ReviewBindingRow {
    fn from_snapshot(
        snapshot: &ReviewBindingSnapshotV1,
        last_event_seq: i64,
    ) -> anyhow::Result<Self> {
        snapshot.validate()?;
        Ok(Self {
            binding_id: snapshot.binding.binding_id.clone(),
            credential_id: snapshot.binding.credential_id.clone(),
            tenant_id: snapshot.binding.tenant_id.clone(),
            active: snapshot.binding.active,
            binding_revision: i64::try_from(snapshot.binding.revision)?,
            policy_revision: i64::try_from(snapshot.policy.revision)?,
            snapshot_json: serde_json::to_string(snapshot)?,
            snapshot_hash: snapshot.snapshot_hash()?,
            last_event_seq,
        })
    }

    fn into_sqlite_values(self) -> SqlRow {
        use rusqlite::types::Value as S;
        vec![
            S::Text(self.binding_id),
            S::Text(self.credential_id),
            S::Text(self.tenant_id),
            S::Integer(i64::from(self.active)),
            S::Integer(self.binding_revision),
            S::Integer(self.policy_revision),
            S::Text(self.snapshot_json),
            S::Text(self.snapshot_hash),
            S::Integer(self.last_event_seq),
        ]
    }
}
// Closed Review binding ledger target; production wiring pending.
#[allow(dead_code)]
fn load_snapshot(
    db: &Connection,
    binding_id: &str,
) -> anyhow::Result<Option<ReviewBindingSnapshotV1>> {
    let value = db
        .query_row(
            "SELECT snapshot_json FROM runner_review_bindings WHERE binding_id=?1",
            [binding_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    value
        .map(|value| {
            require(value.len() <= 100 * 1024)?;
            let snapshot: ReviewBindingSnapshotV1 =
                serde_json::from_str(&value).map_err(|_| ReviewBindingFailureV1::Integrity)?;
            snapshot.validate()?;
            Ok(snapshot)
        })
        .transpose()
}
// Closed Review binding ledger target; production wiring pending.
#[allow(dead_code)]
fn write_snapshot(
    db: &Connection,
    snapshot: &ReviewBindingSnapshotV1,
    seq: i64,
    previous: Option<u64>,
) -> anyhow::Result<()> {
    let mut row = ReviewBindingRow::from_snapshot(snapshot, seq)?.into_sqlite_values();
    let changed = if let Some(previous) = previous {
        row.push(rusqlite::types::Value::Integer(i64::try_from(previous)?));
        db.execute("UPDATE runner_review_bindings SET credential_id=?2,tenant_id=?3,active=?4,binding_revision=?5,policy_revision=?6,snapshot_json=?7,snapshot_hash=?8,last_event_seq=?9 WHERE binding_id=?1 AND binding_revision=?10",rusqlite::params_from_iter(row))?
    } else {
        db.execute("INSERT INTO runner_review_bindings(binding_id,credential_id,tenant_id,active,binding_revision,policy_revision,snapshot_json,snapshot_hash,last_event_seq) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",rusqlite::params_from_iter(row))?
    };
    conflict(changed == 1)
}
fn verify_rows(db: &Connection, projection: &Projection) -> anyhow::Result<()> {
    let expected = projection
        .rows()
        .map(|row| row.map(ReviewBindingRow::into_sqlite_values))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let mut statement=db.prepare("SELECT binding_id,credential_id,tenant_id,active,binding_revision,policy_revision,snapshot_json,snapshot_hash,last_event_seq FROM runner_review_bindings ORDER BY binding_id")?;
    let actual = statement
        .query_map([], |row| {
            (0..9)
                .map(|column| row.get(column))
                .collect::<rusqlite::Result<SqlRow>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if expected == actual {
        Ok(())
    } else {
        Err(ReviewBindingFailureV1::Integrity.into())
    }
}

fn replay(db: &Connection, tenant: &str) -> anyhow::Result<Projection> {
    let mut statement=db.prepare("SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind GLOB 'control.review_binding.*' ORDER BY seq")?;
    let events = statement.query_map([], row_event)?;
    let mut projection = Projection::default();
    for stored in events {
        projection.observe(&stored?, tenant)?;
    }
    verify_rows(db, &projection)?;
    Ok(projection)
}
/// Called by the parent schema verifier. Replay is a descriptive integrity
/// check, not readiness or authority to accept modern writes.
pub(super) fn validate(db: &Connection, tenant: &str, format: i64) -> anyhow::Result<()> {
    require_modern_format(format)?;
    replay(db, tenant).map(|_| ())
}

// Closed Review binding ledger target; production wiring pending.
#[allow(dead_code)]
fn receipt(stored: &StoredEvent, record: &BindingRecordV1) -> ReviewBindingReceiptV1 {
    ReviewBindingReceiptV1 {
        version: 1,
        operation_id: record.change.operation_id().into(),
        input_hash: record.input_hash.clone(),
        binding_id: record.snapshot.binding.binding_id.clone(),
        binding_revision: record.snapshot.binding.revision,
        audit_seq: stored.seq,
        audit_hash: stored.hash.clone(),
    }
}

// Closed Review binding ledger target; production wiring pending.
#[allow(dead_code)]
fn historical_result(
    stored: &StoredEvent,
    change: &BindingChangeV1,
    tenant: &str,
    authority_source_id: &str,
) -> anyhow::Result<ReviewBindingMutationResultV1> {
    conflict(stored.event.kind == change.kind())?;
    let record = record(stored, tenant)?;
    conflict(
        record.change == *change
            && record.input_hash == change.input_hash()?
            && record.authority_source_id == authority_source_id,
    )?;
    Ok(ReviewBindingMutationResultV1 {
        version: 1,
        receipt: receipt(stored, &record),
        snapshot: record.snapshot,
        replayed: true,
    })
}

/// Validate the owned review authority and binding histories together with
/// their shared source, namespace, and tenant. Exact SQLite DDL and inherited
/// catalog replays remain the parent's responsibility.
pub(super) fn validate_review_history(db: &Connection) -> anyhow::Result<()> {
    use super::review_authority::ReviewAuthorityFailure;

    let exact = |value: bool| -> anyhow::Result<()> {
        if value {
            Ok(())
        } else {
            Err(ReviewAuthorityFailure::Mismatch.into())
        }
    };
    let format = crate::audit::fresh_tenant::inherited_format(db)?;
    exact(matches!(format, 14 | 15))?;
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    crate::tenancy::validate_tenant_id(&tenant)?;
    let authority = review_authority::replay(db)?;
    exact(authority.anchor.tenant_id == tenant)?;
    validate(db, &tenant, format)?;
    validate_binding_source_history(db, &authority)
}

/// Bind each historical review binding to the incarnation that preceded it,
/// rather than comparing an old binding to the latest owner's incarnation.
fn validate_binding_source_history(
    db: &Connection,
    authority: &review_authority::AuthoritySnapshot,
) -> anyhow::Result<()> {
    use super::review_authority::ReviewAuthorityFailure;

    let exact = |value: bool| -> anyhow::Result<()> {
        if value {
            Ok(())
        } else {
            Err(ReviewAuthorityFailure::Mismatch.into())
        }
    };
    let source_id = authority.anchor.source_id.to_string();
    let namespace = authority.anchor.durable_namespace_id.to_string();
    let mut incarnation: Option<Value> = None;
    let mut query = db.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind GLOB 'control.review_authority.*' OR kind GLOB 'control.review_binding.*' ORDER BY seq",
    )?;
    for event in query.query_map([], row_event)? {
        let stored = event?;
        match stored.event.kind.as_str() {
            review_authority::ANCHOR_KIND => {
                exact(stored.seq == authority.anchor_receipt.seq)?;
            }
            review_authority::INCARNATION_KIND => {
                incarnation = Some(stored.event.data["record"].clone());
            }
            PROVISION_KIND | REVOKE_KIND => {
                let current = incarnation
                    .as_ref()
                    .ok_or(ReviewAuthorityFailure::Mismatch)?;
                let record = &stored.event.data;
                let binding = &record["snapshot"]["binding"];
                exact(
                    stored.seq > authority.anchor_receipt.seq
                        && record["authority_source_id"].as_str() == Some(source_id.as_str())
                        && record["owner_incarnation"].as_str()
                            == current["owner_incarnation"].as_str()
                        && record["owner_incarnation"].is_string()
                        && binding["tenant_id"].as_str()
                            == Some(authority.anchor.tenant_id.as_str())
                        && binding["control_namespace_uuid"].as_str() == Some(namespace.as_str())
                        && binding["closure_id"] == current["closure_id"]
                        && binding["closure_revision"] == current["closure_revision"]
                        && binding["closure_digest"] == current["closure_digest"]
                        && binding["control_config_public_digest"]
                            == current["control_config_public_digest"],
                )?;
            }
            _ => return Err(ReviewAuthorityFailure::Mismatch.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn sqlite_projection_refuses_a_different_event_sequence_for_the_same_snapshot() -> anyhow::Result<()>
{
    let db = Connection::open_in_memory()?;
    db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE events(seq INTEGER PRIMARY KEY);")?;
    for (_, _, sql) in SCHEMA {
        db.execute_batch(sql)?;
    }
    db.execute("INSERT INTO events(seq) VALUES(1),(2)", [])?;

    let command = crate::control::review_binding::tests::provision();
    let change = BindingChangeV1::Provision { command };
    let snapshot = transition(None, &change)?;
    let record = BindingRecordV1 {
        version: 1,
        authority_source_id: "11000000-0000-4000-8000-000000000020".into(),
        owner_incarnation: "11000000-0000-4000-8000-000000000021".into(),
        input_hash: change.input_hash()?,
        previous_revision: change.expected_revision(),
        change,
        snapshot,
    };
    let mut event = Event::new(record.change.kind());
    event.id = record.change.operation_id().into();
    event.source = "gateway".into();
    event.provenance = "observed".into();
    event.coverage = "native".into();
    event.data = serde_json::to_value(&record)?;
    let stored = StoredEvent {
        seq: 2,
        received_at: event.timestamp.clone(),
        prev_hash: "a".repeat(64),
        hash: "b".repeat(64),
        event,
    };
    let mut projection = Projection::default();
    projection.observe(&stored, &record.snapshot.binding.tenant_id)?;
    write_snapshot(&db, &record.snapshot, stored.seq, None)?;
    verify_rows(&db, &projection)?;

    // The foreign key still refers to an existing event. All other columns match.
    assert_eq!(
        db.execute("UPDATE runner_review_bindings SET last_event_seq=1", [])?,
        1
    );
    let error = verify_rows(&db, &projection).expect_err("the last event must match the replay");
    assert_eq!(
        error.downcast_ref::<ReviewBindingFailureV1>(),
        Some(&ReviewBindingFailureV1::Integrity)
    );
    Ok(())
}

#[cfg(all(test, feature = "mysql-storage"))]
pub(crate) fn review_binding_fixture(
    tenant: &str,
    source: uuid::Uuid,
    namespace: uuid::Uuid,
    sequence: i64,
) -> anyhow::Result<(Event, ReviewBindingRow)> {
    let mut command = crate::control::review_binding::tests::provision();
    command.binding.tenant_id = tenant.into();
    command.policy.tenant_id = tenant.into();
    command.binding.control_namespace_uuid = namespace.to_string();
    command.policy.control_namespace_uuid = namespace.to_string();
    command.binding.session_binding_policy_digest = command.policy.digest()?;
    let change = BindingChangeV1::Provision { command };
    let snapshot = transition(None, &change)?;
    let record = BindingRecordV1 {
        version: 1,
        authority_source_id: source.to_string(),
        owner_incarnation: uuid::Uuid::from_u128(1).to_string(),
        input_hash: change.input_hash()?,
        previous_revision: change.expected_revision(),
        change,
        snapshot,
    };
    let mut event = Event::new(record.change.kind());
    event.id = record.change.operation_id().into();
    event.source = "gateway".into();
    event.provenance = "observed".into();
    event.coverage = "native".into();
    event.data = serde_json::to_value(&record)?;
    let row = ReviewBindingRow::from_snapshot(&record.snapshot, sequence)?;
    Ok((event, row))
}

#[cfg(all(test, feature = "mysql-storage"))]
#[test]
fn review_binding_replay_requires_the_anchored_scope_and_known_marker() -> anyhow::Result<()> {
    let source = uuid::Uuid::from_u128(2);
    let namespace = uuid::Uuid::from_u128(3);
    let (event, row) = review_binding_fixture("tenant-A", source, namespace, 3)?;
    let mut stored = StoredEvent {
        seq: 3,
        received_at: event.timestamp.clone(),
        prev_hash: "a".repeat(64),
        hash: "b".repeat(64),
        event,
    };
    let mut projection = Projection::default();
    projection.observe_for_source(&stored, "tenant-A", source, namespace)?;
    assert!(projection.rows().next().transpose()? == Some(row));

    let foreign = uuid::Uuid::from_u128(4);
    for (tenant, source, namespace) in [
        ("tenant-B", source, namespace),
        ("tenant-A", foreign, namespace),
        ("tenant-A", source, foreign),
    ] {
        assert!(
            Projection::default()
                .observe_for_source(&stored, tenant, source, namespace)
                .is_err()
        );
    }
    stored.event.kind = "control.review_binding.unknown".into();
    assert!(
        Projection::default()
            .observe_for_source(&stored, "tenant-A", source, namespace)
            .is_err()
    );
    Ok(())
}
