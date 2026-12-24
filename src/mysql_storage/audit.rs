//! Transactional audit for a prepared MySQL target.
use super::{
    MysqlCredentials, MysqlEndpoint, MysqlProbeError, broker_registry, connect_options, decision,
    driver_error,
    event_read::Selection,
    identity, open_verified, owned_authority,
    owned_origin::{
        MysqlOwnedPreparationRequest, OwnedAuditLock, OwnedAuditSource, verify_runtime_structure,
    },
    owned_session::DedicatedSession,
    supervision, worker, workload,
};
use crate::{
    audit::{
        AuditCapacityFailureV1, AuditCapacityPolicyV1, AuditCapacityV1, AuthorityReceiptV1,
        EventQuery, HumanConfigurationStoreFactsV1, HumanDiscoveryStale, HumanEventFilterV1,
        HumanEventPollV1, HumanProfileSnapshotV1, HumanStorePageV1, HumanSummaryFrameV1,
        HumanUsageFrameV1, Integrity, MAX_EVENT_BATCH, RETIREMENT_RESUME_EVENT_KIND,
        capacity_policy::{PHYSICAL_BYTES, ReservedWrite},
        control_delivery_kind,
        decision_codec::{self, DecisionFailure},
        entities,
        event_codec::{digest, prepare_event},
        human::{HumanReadAuditV1, safe_source},
        overview,
        owned_mysql_authority::{self, OwnedAuthoritySnapshotV1, OwnedIncarnationInputV1},
        retention::OwnedAuditIntegrity,
        retirement_resume_record, supervision_admission, supervision_genesis,
        worker_admission::{self, ControlRecord},
        worker_transition,
        workload::projection::Change as WorkloadChange,
    },
    broker_registry::{
        BrokerRegistryFailureV1, BrokerViewV1, registry_uuid, require as require_broker,
    },
    control::{
        AdmissionResultV1, AdmissionV1, AllocationV1, ControlFailure, MutationReceiptV1,
        MutationResultV1, QuotaPolicyV1, QuotaUsageV1, SupervisedAdmissionV1, WorkerMutationV1,
        WorkerV1, invalid, uuid,
    },
    identity::{
        AuthorizedScopeV1, ContextModeV1, HUMAN_MAX_PAGE_BYTES, HUMAN_MAX_PAGE_ITEMS,
        HUMAN_PAGE_ENVELOPE_RESERVE, HumanCapabilityV1, HumanEventItemV1, HumanEventMetadataV1,
        HumanQuotaV1, HumanReadReceiptV1, HumanReadViewV1, HumanResourceItemV1, HumanSummaryV1,
        IdentityFailureV1, PrincipalRefV1, SummaryBrokersV1, SummaryCountsV1, SummaryCoverageV1,
        SummaryPeriodV1, SummaryQuotaV1, SummaryResourcesV1, SummarySectionV1, SummarySectionsV1,
        SummaryUnavailableV1, SummaryWindowV1, VerifiedLocalCredentialV1,
    },
    model::{Decision, DecisionRequest, Event, Outcome, StoredEvent},
    policy::Policy,
    redaction::Redactor,
    tenancy::validate_tenant_id,
    workload::{
        WorkloadBindingIssueV1, WorkloadBindingReceiptV1, WorkloadBindingRevocationV1,
        WorkloadDigestOwnerV1, WorkloadFailureV1, workload_valid,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use arc_swap::ArcSwap;
use chrono::{DateTime, SecondsFormat, Utc};
use mysql_async::{
    Conn, IsolationLevel, Opts, Row, Transaction, TxOpts, from_row_opt, prelude::Queryable,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, MutexGuard},
    time::{Instant, timeout_at},
};
use uuid::Uuid;

pub use super::supervision::MysqlSupervisionOrigin;
pub use crate::audit::BatchConflict;

pub const DEADLINE: Duration = Duration::from_secs(8);
/// Margin subtracted from the outer transaction deadline for owned human-events
/// batch scanning so partial-page cutoff or clean rollback completes before
/// `timeout_at(deadline, ...)` cancels preparation and closes the session (V11).
const OWNED_EVENT_SCAN_MARGIN: Duration = Duration::from_secs(1);

fn owned_events_scan_deadline(outer_deadline: Instant) -> Instant {
    outer_deadline
        .checked_sub(OWNED_EVENT_SCAN_MARGIN)
        .unwrap_or(outer_deadline)
}

/// Owned human-events scan exhausted its bounded per-request scan budget
/// before advancing past the requested cursor. Treated as a verified business
/// refusal so rollback retains the owned MySQL session instead of poisoning it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedHumanScanBudgetExceeded;
impl fmt::Display for OwnedHumanScanBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MySQL owned human events scan budget exceeded before cursor progress")
    }
}
impl std::error::Error for OwnedHumanScanBudgetExceeded {}
/// Bound on the full verification of an owned source at its opening, outside
/// any owner epoch. Later operations verify only their delta under
/// `DEADLINE`.
pub const OPENING_DEADLINE: Duration = Duration::from_secs(120);
// The gateway's CredentialIndex admits one runner and one viewer for at most 256 tenants.
const MAX_CONTROL_COLLISION_CANDIDATES: usize = 512;
const GENESIS: &str = "control.mysql.audit.genesis";
const STATE: &str = "SELECT schema_version,tenant_id,namespace_id,head_seq,head_hash,payload_bytes FROM ai_guard_audit_state WHERE singleton=1";
const LOCK_STATE: &str = "SELECT schema_version,tenant_id,namespace_id,head_seq,head_hash,payload_bytes FROM ai_guard_audit_state WHERE singleton=1 FOR UPDATE";
macro_rules! events_select {
    () => {
        "SELECT e.seq,e.event_id,e.received_at,e.prev_hash,e.hash,e.payload,
    d.request_id,d.human_approved,d.request_hash,
    EXISTS(SELECT 1 FROM ai_guard_worker w WHERE w.request_id=d.request_id)
    FROM ai_guard_audit_event e
    LEFT JOIN ai_guard_audit_decision d ON e.seq=d.event_seq"
    };
}
const EVENTS_SELECT: &str = events_select!();
pub(super) const EVENTS: &str = concat!(events_select!(), " ORDER BY e.seq ASC");
const EVENT_BY_ID: &str = "SELECT seq,event_id,received_at,prev_hash,hash,payload FROM ai_guard_audit_event WHERE event_id=?";
const FIRST_EVENT: &str =
    "SELECT seq,event_id,received_at,prev_hash,hash,payload FROM ai_guard_audit_event WHERE seq=1";

/// The owned fresh-source genesis binds the tenant and namespace at sequence 1.
/// It shares the Legacy genesis discriminant and closed data shape so the same
/// chain replay recognizes it; publication and the owned open guard reuse it.
pub(super) fn owned_genesis_event(tenant: &str, namespace: &str) -> Event {
    let mut event = Event::new(GENESIS);
    event.source = "mysql-storage".into();
    event.data =
        json!({"format": "mysql-audit-v1", "tenant_id": tenant, "namespace_id": namespace});
    event
}

/// Validate a stored genesis against the configured tenant and namespace.
pub(super) fn require_owned_genesis(event: &Event, tenant: &str, namespace: &str) -> Result<()> {
    ensure!(
        event.kind == GENESIS
            && event.source == "mysql-storage"
            && event.provenance == "observed"
            && event.coverage == "observed"
            && event.data
                == json!({"format": "mysql-audit-v1", "tenant_id": tenant, "namespace_id": namespace}),
        "MySQL audit genesis mismatch"
    );
    Ok(())
}

/// The Store's single session is held by another operation beyond the wait
/// bound. Nothing was read or written; the caller may retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedStoreBusy;
impl fmt::Display for OwnedStoreBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MySQL audit Store is busy with another operation; retry")
    }
}
impl std::error::Error for OwnedStoreBusy {}

/// A failed or timed-out COMMIT cannot prove rollback.
#[derive(Debug)]
pub struct CommitUncertain;
impl fmt::Display for CommitUncertain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MySQL audit commit outcome is unknown; reconcile the same operation")
    }
}
impl std::error::Error for CommitUncertain {}

fn uncertain_commit(owned: bool) -> anyhow::Error {
    let error = anyhow::Error::new(CommitUncertain);
    if owned {
        error.context(RequiredAuditVerificationFailed(
            "MySQL owned audit commit outcome is unknown; reopen and verify the source before reconciling the same operation".into(),
        ))
    } else {
        error
    }
}

#[derive(Debug)]
pub(super) struct AuditChainMismatch {
    prefix: AuditHead,
    sequence: i64,
    pub(super) reason: &'static str,
}

impl fmt::Display for AuditChainMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for AuditChainMismatch {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditHead {
    pub seq: i64,
    pub hash: String,
    pub payload_bytes: u64,
}

impl AuditHead {
    pub(super) fn empty() -> Self {
        Self {
            seq: 0,
            hash: "0".repeat(64),
            payload_bytes: 0,
        }
    }

    pub(super) fn extended(&self, received: &str, payload: &str) -> Result<Self> {
        let seq = self.seq.checked_add(1).context("audit sequence overflow")?;
        let payload_bytes = self
            .payload_bytes
            .checked_add(payload.len() as u64)
            .filter(|bytes| *bytes <= PHYSICAL_BYTES)
            .context("audit byte capacity exhausted")?;
        Ok(Self {
            seq,
            hash: digest(seq, received, &self.hash, payload),
            payload_bytes,
        })
    }
}

type BindingColumns = (u16, Option<String>, Option<String>, i64, String, u64);

/// The caller selects the expected format before reading the singleton.
#[derive(Clone, Copy)]
pub(super) enum ExpectedAuditBinding<'a> {
    Legacy,
    Owned {
        version: u16,
        tenant: &'a str,
        namespace: &'a str,
    },
}

pub(super) struct Binding {
    tenant: Option<String>,
    namespace: Option<String>,
    pub(super) head: AuditHead,
}

impl Binding {
    pub(super) fn decode(row: Row, expected: ExpectedAuditBinding<'_>) -> Result<Self> {
        Self::from_columns(decode_row(row)?, expected)
    }

    fn from_columns(
        (version, tenant, namespace, seq, hash, payload_bytes): BindingColumns,
        expected: ExpectedAuditBinding<'_>,
    ) -> Result<Self> {
        match expected {
            ExpectedAuditBinding::Legacy => {
                ensure!(version == 1, "unsupported MySQL audit schema version");
            }
            ExpectedAuditBinding::Owned {
                version: expected_version,
                tenant: expected_tenant,
                namespace: expected_namespace,
            } => {
                ensure!(
                    matches!(expected_version, 14 | 15)
                        && version == expected_version
                        && tenant.as_deref() == Some(expected_tenant)
                        && namespace.as_deref() == Some(expected_namespace),
                    "MySQL owned publication binding mismatch"
                );
            }
        }
        Ok(Self {
            tenant,
            namespace,
            head: AuditHead {
                seq,
                hash,
                payload_bytes,
            },
        })
    }
}

pub(super) struct EncodedEvent {
    pub(super) stored: StoredEvent,
    pub(super) payload: String,
    received: DateTime<Utc>,
}

impl EncodedEvent {
    /// Extend a verified head with the exact stored bytes of its successor.
    pub(super) fn verify_next_head(&self, head: AuditHead) -> Result<AuditHead> {
        let stored = &self.stored;
        let reason = if head.hash != stored.prev_hash {
            "MySQL audit previous hash mismatch"
        } else {
            let next = head.extended(&stored.received_at, &self.payload)?;
            if next.seq == stored.seq && next.hash == stored.hash {
                return Ok(next);
            }
            "MySQL audit chain mismatch"
        };
        Err(AuditChainMismatch {
            prefix: head,
            sequence: stored.seq,
            reason,
        }
        .into())
    }
}

pub(super) fn decode_row<T: mysql_async::prelude::FromRow>(row: Row) -> Result<T> {
    from_row_opt(row).map_err(|_| anyhow!("unexpected MySQL audit row"))
}

pub(super) type EventColumns = (i64, String, String, String, String, String);
pub(super) type ProjectedEventColumns = (
    i64,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<u8>,
    Option<String>,
    u8,
);

pub(super) fn decode_event(row: Row) -> Result<EncodedEvent> {
    decode_event_columns(decode_row(row)?)
}

async fn event_by_id(tx: &mut Transaction<'_>, id: &str) -> Result<Option<StoredEvent>> {
    tx.exec_first::<Row, _, _>(EVENT_BY_ID, (id,))
        .await
        .map_err(driver_error)?
        .map(|row| decode_event(row).map(|event| event.stored))
        .transpose()
}

pub(super) fn decode_event_columns(
    (seq, id, received_at, prev_hash, hash, payload): EventColumns,
) -> Result<EncodedEvent> {
    ensure!(payload.len() <= 131_072, "oversized MySQL audit event");
    let received = DateTime::parse_from_rfc3339(&received_at)
        .map_err(|_| anyhow!("invalid MySQL audit receipt timestamp"))?
        .with_timezone(&Utc);
    ensure!(
        received.to_rfc3339_opts(SecondsFormat::Millis, true) == received_at,
        "noncanonical MySQL audit receipt timestamp"
    );
    let event: Event =
        serde_json::from_str(&payload).map_err(|_| anyhow!("invalid stored audit event"))?;
    event
        .validate()
        .map_err(|_| anyhow!("invalid stored audit event"))?;
    ensure!(event.id == id, "MySQL event identity mismatch");
    Ok(EncodedEvent {
        stored: StoredEvent {
            seq,
            received_at,
            prev_hash,
            hash,
            event,
        },
        payload,
        received,
    })
}

async fn binding(
    tx: &mut Transaction<'_>,
    query: &str,
    expected: ExpectedAuditBinding<'_>,
) -> Result<Binding> {
    let row = tx
        .query_first::<Row, _>(query)
        .await
        .map_err(driver_error)?
        .context("MySQL audit schema was not prepared")?;
    Binding::decode(row, expected)
}

fn read_snapshot_options() -> TxOpts {
    let mut options = TxOpts::new();
    options
        .with_readonly(true)
        .with_isolation_level(IsolationLevel::RepeatableRead);
    options
}

async fn close_owned_connection(conn: Conn) -> Result<()> {
    conn.disconnect()
        .await
        .map_err(driver_error)
        .context("MySQL owned audit connection closure is uncertain")
}

async fn release_and_close_owned_connection(
    mut conn: Conn,
    ownership: OwnedAuditLock,
) -> Result<()> {
    let released = ownership.release(&mut conn).await;
    close_owned_connection(conn).await?;
    released
}

/// The verified head and its physical lock travel with the exact connection.
/// The handle has no lease recovery or authority to write.
struct RetainedOwnedAudit<'a> {
    store: &'a MysqlAuditStore,
    conn: Conn,
    ownership: OwnedAuditLock,
    head: AuditHead,
    // Keep ordinary operations on this Store serialized through disconnect.
    _confirmed: MutexGuard<'a, Confirmed>,
}

impl RetainedOwnedAudit<'_> {
    async fn close_verified(mut self) -> Result<AuditHead> {
        match self.confirm_retained_head().await {
            Ok(checked) => {
                release_and_close_owned_connection(self.conn, self.ownership).await?;
                checked?;
                Ok(self.head)
            }
            Err(error) => {
                close_owned_connection(self.conn).await?;
                Err(error)
            }
        }
    }

    /// Reconfirm the bound head in a new snapshot of the retained connection.
    /// The chain itself was replayed when this handle was constructed.
    /// The outer result confirms rollback before the inner check can be used.
    async fn confirm_retained_head(&mut self) -> Result<Result<()>> {
        let mut tx = self
            .conn
            .start_transaction(read_snapshot_options())
            .await
            .map_err(driver_error)?;
        let checked = async {
            self.ownership.verify(&mut tx).await?;
            let bound = binding(&mut tx, STATE, ExpectedAuditBinding::Legacy).await?;
            self.store.verify_binding(&bound)?;
            ensure!(
                bound.head == self.head,
                "MySQL owned audit head changed while the session was retained"
            );
            Ok(())
        }
        .await;
        tx.rollback().await.map_err(driver_error)?;
        Ok(checked)
    }
}

async fn require_transactional_schema(tx: &mut Transaction<'_>) -> Result<()> {
    // Keep the append and projection tables under the transaction's metadata locks.
    tx.query_drop("SELECT seq FROM ai_guard_audit_event WHERE seq=0")
        .await
        .map_err(driver_error)?;
    tx.query_drop("SELECT event_seq FROM ai_guard_audit_decision WHERE event_seq=0")
        .await
        .map_err(driver_error)?;
    for probe in [
        "SELECT event_seq FROM ai_guard_worker WHERE event_seq=0",
        "SELECT attempt_id FROM ai_guard_worker_attempt WHERE worker_id=X''",
        "SELECT event_seq FROM ai_guard_worker_mutation WHERE event_seq=0",
        "SELECT event_seq FROM ai_guard_worker_observation WHERE event_seq=0",
        "SELECT event_seq FROM ai_guard_worker_allocation WHERE event_seq=0",
        "SELECT genesis_seq FROM ai_guard_supervision_meta WHERE singleton=1",
        "SELECT event_seq FROM ai_guard_worker_supervision WHERE event_seq=0",
    ] {
        tx.query_drop(probe).await.map_err(driver_error)?;
    }
    let row = tx.query_first::<Row, _>(
        "SELECT COUNT(*), @@GLOBAL.innodb_flush_log_at_trx_commit FROM information_schema.TABLES \
         WHERE BINARY TABLE_SCHEMA = BINARY DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND ENGINE = 'InnoDB' \
         AND BINARY TABLE_NAME IN ('ai_guard_audit_state', 'ai_guard_audit_event', 'ai_guard_audit_decision',
             'ai_guard_worker', 'ai_guard_worker_attempt', 'ai_guard_worker_mutation',
             'ai_guard_worker_observation', 'ai_guard_worker_allocation', 'ai_guard_supervision_meta', 'ai_guard_worker_supervision')",
    ).await.map_err(driver_error)?.context("MySQL durability settings unavailable")?;
    let (tables, flush): (u64, u64) = decode_row(row)?;
    ensure!(
        tables == 10 && flush == 1,
        "MySQL audit requires durable InnoDB tables"
    );
    Ok(())
}

/// The verified creation anchor and current Review revision of a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedAuthorityStateV1 {
    pub anchor_seq: i64,
    pub anchor_hash: String,
    pub revision: u64,
}

/// The committed incarnation event and the revision it established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedIncarnationReceiptV1 {
    pub revision: u64,
    pub seq: i64,
    pub hash: String,
    pub replayed: bool,
}

pub struct MysqlAuditStore {
    options: Opts,
    database: String,
    username: String,
    tenant: String,
    namespace: String,
    redactor: Redactor,
    max_events: i64,
    capacity_policy: AuditCapacityPolicyV1,
    owned_source: Option<OwnedAuditSource>,
    confirmed: Mutex<Confirmed>,
    control_collision_candidates: BTreeMap<String, [u8; 32]>,
    known_control_collisions: ArcSwap<BTreeMap<[u8; 32], ControlCollision>>,
}

struct Confirmed {
    head: AuditHead,
    origin: Option<supervision::Witness>,
    connection: ConnectionState,
    /// The replay at the last verified head of an owned Store. Taken by each
    /// operation and put back only when it succeeds or keeps the session.
    replay: Option<Box<ChainReplay>>,
}

enum ConnectionState {
    Legacy,
    Pending,
    Retained(AuditConnection),
    Unavailable,
}

struct AuditConnection {
    conn: DedicatedSession,
    ownership: Option<OwnedAuditLock>,
}

impl AuditConnection {
    fn retain(self, confirmed: &mut Confirmed) {
        if self.ownership.is_some() {
            confirmed.connection = ConnectionState::Retained(self);
        }
    }
}

async fn require_ownership(
    ownership: Option<&OwnedAuditLock>,
    connection: &mut impl Queryable,
) -> Result<()> {
    if let Some(ownership) = ownership {
        ownership.verify(connection).await?;
    }
    Ok(())
}

/// Cumulative tenant and per-principal human read audit usage tracked across
/// verified chain replays so MySQL enforces the exact same human-read budgets
/// and control/identity reserve protection as SQLite (V12).
#[derive(Clone, Default)]
struct HumanReadUsage {
    tenant: AuditCapacityV1,
    principals: BTreeMap<String, AuditCapacityV1>,
}

impl HumanReadUsage {
    fn observe(&mut self, event: &Event, payload_bytes: u64) -> Result<()> {
        let record: HumanReadAuditV1 = serde_json::from_value(event.data.clone())?;
        record.principal.validate()?;
        let principal_key = record.principal.key()?;
        let cost = AuditCapacityV1 {
            events: 1,
            bytes: payload_bytes,
        };
        self.tenant = self.tenant.checked_add(cost)?;
        let entry = self.principals.entry(principal_key).or_default();
        *entry = entry.checked_add(cost)?;
        Ok(())
    }

    fn for_principal(&self, principal_key: &str) -> AuditCapacityV1 {
        self.principals
            .get(principal_key)
            .copied()
            .unwrap_or_default()
    }
}

/// The accumulators of one chain replay, kept by an owned Store at its last
/// verified head so that later operations verify only the rows after it.
/// Memory only; dropped with the session when the epoch closes.
#[derive(Clone)]
struct ChainReplay {
    head: AuditHead,
    decisions: decision::ProjectionReplay,
    legacy_worker_events: u64,
    supervised_worker_events: u64,
    boundary: Option<StoredEvent>,
    metadata: Option<supervision::Boundary>,
    identity: Option<identity::Replay>,
    workload: Option<workload::Replay>,
    broker_registry: Option<broker_registry::Replay>,
    control_time_floor: Option<DateTime<Utc>>,
    authority: Option<OwnedAuthoritySnapshotV1>,
    human_reads: HumanReadUsage,
}

impl ChainReplay {
    async fn open(tx: &mut Transaction<'_>) -> Result<Self> {
        Ok(Self {
            head: AuditHead::empty(),
            decisions: decision::ProjectionReplay::default(),
            legacy_worker_events: 0,
            supervised_worker_events: 0,
            boundary: None,
            metadata: supervision::metadata(tx).await?,
            identity: identity::Replay::open(tx).await?,
            workload: workload::Replay::open(tx).await?,
            broker_registry: broker_registry::Replay::open(tx).await?,
            control_time_floor: None,
            authority: None,
            human_reads: HumanReadUsage::default(),
        })
    }
}

/// An owned MySQL source changed outside its retained session: the head,
/// the last row or the payload bytes differ from what this Store verified
/// and committed. The epoch closes; reopen and verify the source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedSnapshotChanged;
impl fmt::Display for OwnedSnapshotChanged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "MySQL owned audit changed outside the retained session; reopen and verify the source",
        )
    }
}
impl std::error::Error for OwnedSnapshotChanged {}

struct VerifiedPrefix {
    head: AuditHead,
    boundary: Option<StoredEvent>,
    identity: Option<identity::Verified>,
    workload: Option<workload::Verified>,
    broker_registry: Option<broker_registry::Verified>,
    /// Review authority replayed from the creation anchor of an owned source.
    authority: Option<OwnedAuthoritySnapshotV1>,
    human_reads: HumanReadUsage,
}

type ReadObserver<'a> = dyn FnMut(&StoredEvent, &str) -> Result<()> + Send + 'a;

enum ReadProjection<'a> {
    ControlProjections,
    Quota(&'a QuotaPolicyV1),
    Operation(&'a str, &'a mut Option<MutationReceiptV1>),
    One(&'a str, &'a mut Option<WorkerV1>),
    Page {
        cursor: &'a str,
        limit: u32,
        workers: &'a mut Vec<WorkerV1>,
    },
    UsagePage {
        cursor: &'a str,
        limit: u32,
        allocations: &'a mut Vec<AllocationV1>,
    },
}

/// Presence includes inactive human bindings and historical workload digests.
/// A collision can only deny access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlCollision {
    Human,
    Workload,
    Both,
}

impl ControlCollision {
    fn from_presence(human: bool, workload: bool) -> Option<Self> {
        match (human, workload) {
            (true, false) => Some(Self::Human),
            (false, true) => Some(Self::Workload),
            (true, true) => Some(Self::Both),
            (false, false) => None,
        }
    }
}

/// A remembered collision is denial evidence. A cache miss establishes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnownControlCollision {
    Known(ControlCollision),
    Unknown,
}

impl VerifiedPrefix {
    fn control_projections(&self) -> Result<(&identity::Verified, &workload::Verified)> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(IdentityFailureV1::MigrationRequired)?;
        let workload = self
            .workload
            .as_ref()
            .ok_or(WorkloadFailureV1::MigrationRequired)?;
        Ok((identity, workload))
    }

    fn control_credential_presence(&self, digest: &[u8; 32]) -> Result<Option<ControlCollision>> {
        let (identity, workload) = self.control_projections()?;
        Ok(ControlCollision::from_presence(
            identity.has_local_credential_binding(digest),
            workload.has_historical_digest(digest),
        ))
    }
}

/// The authenticated technical credential collides with a human or workload
/// binding in the verified prefix of this very transaction. Nothing is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlGuardRefused(pub ControlCollision);

impl fmt::Display for ControlGuardRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("control credential is ambiguous with another identity class")
    }
}
impl std::error::Error for ControlGuardRefused {}

/// The required audit verification did not complete successfully.
#[derive(Debug)]
pub(crate) struct RequiredAuditVerificationFailed(String);

impl fmt::Display for RequiredAuditVerificationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl RequiredAuditVerificationFailed {
    pub(crate) fn tag(error: anyhow::Error, required: bool) -> anyhow::Error {
        if required {
            // Preserve the existing Store message and downcasts to the cause.
            let message = error.to_string();
            error.context(Self(message))
        } else {
            error
        }
    }
}

/// How an owned source treats a failed operation. Only a verified business
/// refusal keeps the dedicated session after its rollback; every other class
/// closes the epoch and a new, verified Store must reopen the source. Under the
/// exclusive source lock, a deadlock or a lock wait timeout means an unexpected
/// concurrent writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnedFailureClass {
    BusinessRefusal,
    ProofPending,
    VerificationFailed,
    CommitUncertain,
    Transport,
    AccessDenied,
    PrivilegeRefused,
    DuplicateKey,
    LockWaitTimeout,
    Deadlock,
    OtherServerCode,
    Unclassified,
}

/// The explicit table of MySQL server codes. Any code absent from it is
/// still a server failure and closes the epoch.
pub(crate) fn owned_server_code_class(code: u16) -> OwnedFailureClass {
    match code {
        1044 | 1045 | 1698 => OwnedFailureClass::AccessDenied,
        1142 | 1143 | 1227 | 1370 => OwnedFailureClass::PrivilegeRefused,
        1062 | 1586 => OwnedFailureClass::DuplicateKey,
        1205 => OwnedFailureClass::LockWaitTimeout,
        1213 => OwnedFailureClass::Deadlock,
        _ => OwnedFailureClass::OtherServerCode,
    }
}

/// Classify a failure of an owned operation. A SQL or transport failure
/// anywhere in the chain wins over a business refusal at its root or in its
/// context: `downcast_ref` covers every anyhow context layer and `chain` the
/// standard sources below them.
pub(crate) fn classify_owned_failure(
    error: &anyhow::Error,
    proof_pending: bool,
) -> OwnedFailureClass {
    if proof_pending {
        return OwnedFailureClass::ProofPending;
    }
    if error.is::<RequiredAuditVerificationFailed>() {
        return OwnedFailureClass::VerificationFailed;
    }
    let probe = error
        .downcast_ref::<MysqlProbeError>()
        .copied()
        .or_else(|| {
            error
                .chain()
                .find_map(|cause| cause.downcast_ref::<MysqlProbeError>().copied())
        });
    match probe {
        Some(MysqlProbeError::ServerRefused(code)) => return owned_server_code_class(code),
        Some(
            MysqlProbeError::TransportUnavailable
            | MysqlProbeError::TimedOut
            | MysqlProbeError::SessionMismatch
            | MysqlProbeError::InvalidConfiguration,
        ) => return OwnedFailureClass::Transport,
        None => {}
    }
    if error.downcast_ref::<mysql_async::Error>().is_some()
        || error.chain().any(|cause| cause.is::<mysql_async::Error>())
    {
        return OwnedFailureClass::OtherServerCode;
    }
    if error.downcast_ref::<CommitUncertain>().is_some()
        || error.chain().any(|cause| cause.is::<CommitUncertain>())
    {
        return OwnedFailureClass::CommitUncertain;
    }
    let cause = error.root_cause();
    let business = cause.is::<BatchConflict>()
        || cause.is::<ControlGuardRefused>()
        || matches!(
            cause.downcast_ref::<ControlFailure>(),
            Some(
                ControlFailure::Conflict
                    | ControlFailure::NotFound
                    | ControlFailure::InvalidRequest
            )
        )
        || matches!(
            cause.downcast_ref::<DecisionFailure>(),
            Some(
                DecisionFailure::Conflict
                    | DecisionFailure::ApprovalRequired
                    | DecisionFailure::InvalidRequest
            )
        )
        || matches!(
            cause.downcast_ref::<WorkloadFailureV1>(),
            Some(
                WorkloadFailureV1::Conflict
                    | WorkloadFailureV1::Unauthorized
                    | WorkloadFailureV1::InvalidRequest
            )
        )
        || cause.is::<IdentityFailureV1>()
        || cause.is::<HumanDiscoveryStale>()
        || cause.is::<OwnedHumanScanBudgetExceeded>()
        || matches!(
            cause.downcast_ref::<AuditCapacityFailureV1>(),
            Some(
                AuditCapacityFailureV1::OrdinaryWriteBudgetExhausted
                    | AuditCapacityFailureV1::HumanReadBudgetExhausted
                    | AuditCapacityFailureV1::HumanReadDisabled
                    | AuditCapacityFailureV1::WorkloadAuditBudgetExhausted
                    | AuditCapacityFailureV1::WorkloadAuditDisabled
            )
        );
    if business {
        OwnedFailureClass::BusinessRefusal
    } else {
        OwnedFailureClass::Unclassified
    }
}

/// A business refusal is eligible for rollback and session reuse only once
/// the transaction has verified its durable prefix and required authority.
fn is_verified_business_refusal(error: &anyhow::Error, proof_pending: bool) -> bool {
    classify_owned_failure(error, proof_pending) == OwnedFailureClass::BusinessRefusal
}

tokio::task_local! {
    static CONTROL_GUARD: [u8; 32];
}

/// Run one Store operation with the authenticated technical digest bound to
/// its write transaction. The collision check runs against the same verified
/// snapshot as the append, so a binding committed between an earlier presence
/// read and this write cannot be missed. A projection that cannot be verified
/// refuses the write.
pub async fn with_control_guard<F: std::future::Future>(
    digest: [u8; 32],
    operation: F,
) -> F::Output {
    CONTROL_GUARD.scope(digest, operation).await
}

enum Mutation<'a> {
    Initialize,
    InitializeSupervised,
    Append(Event),
    AppendBatch {
        events: Vec<(Event, String)>,
        receipts: &'a mut Vec<StoredEvent>,
    },
    AppendControl {
        event: Event,
        retirement_resume: bool,
    },
    Decide {
        request: &'a DecisionRequest,
        hash: String,
        proposed: Option<(Decision, Value)>,
    },
    Admit {
        admission: &'a AdmissionV1,
        input_hash: String,
        proposal: Option<worker::Proposal<'a>>,
    },
    AdmitSupervised {
        input: supervision_admission::Input,
        input_hash: String,
        proposal: Option<worker::Proposal<'a>>,
    },
    ChangeWorker {
        request: &'a WorkerMutationV1,
        input_hash: &'a str,
    },
    Workload(WorkloadChange),
    AppendIncarnation {
        operation_id: Uuid,
        input: OwnedIncarnationInputV1,
        expected_revision: u64,
    },
    OwnedHumanProfile {
        expected_revision: u64,
        principal: &'a PrincipalRefV1,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<HumanProfileSnapshotV1>,
    },
    OwnedHumanResources {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        after: &'a str,
        window: crate::identity::RegistryWindow<'a>,
        transient: &'a Redactor,
        request_id: &'a mut String,
        evaluated_at: &'a mut Option<String>,
        out: &'a mut Option<(Vec<HumanResourceItemV1>, String, bool)>,
    },
    OwnedHumanEvents {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        filter: &'a HumanEventFilterV1,
        after: i64,
        upper: Option<i64>,
        limit: usize,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<(Vec<HumanEventItemV1>, i64, i64, bool)>,
    },
    OwnedHumanConfigurationFacts {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<(i64, bool, Vec<String>)>,
    },
    OwnedHumanIntegrity {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<(Integrity, i64)>,
    },
    OwnedHumanQuota {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        policy: &'a QuotaPolicyV1,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<QuotaUsageV1>,
    },
    OwnedHumanSummary {
        expected_revision: u64,
        scope: &'a AuthorizedScopeV1,
        window: SummaryWindowV1,
        policy: &'a QuotaPolicyV1,
        transient: &'a Redactor,
        request_id: &'a mut String,
        out: &'a mut Option<(ContextModeV1, String, Option<String>, SummarySectionsV1)>,
    },
}

enum AppendKind<'a> {
    Ordinary,
    ControlDelivery {
        retirement_resume: bool,
    },
    Decision {
        request: &'a DecisionRequest,
        hash: String,
    },
    Worker(Box<ControlRecord>),
    SupervisedAdmission(Box<supervision_admission::Record>),
    IssueWorkload(Box<workload::Issuance>),
    RevokeWorkload(Box<workload::Revocation>),
    /// The authority before this incarnation; the event itself extends it.
    OwnedIncarnation(Box<OwnedAuthoritySnapshotV1>),
    /// Audited `control.identity.access` event for owned MySQL human reads,
    /// carrying the authenticated principal's canonical key for per-principal
    /// capacity accounting (V12).
    HumanRead(String),
}

enum PersistCapacity<'a> {
    Reserved(ReservedWrite),
    HumanRead {
        principal_key: &'a str,
        usage: &'a HumanReadUsage,
    },
}

fn build_human_read_event(
    projection: &crate::audit::identity::projection::Projection,
    principal: &PrincipalRefV1,
    scope: Option<&AuthorizedScopeV1>,
    action: &str,
    result_count: usize,
    transient: &Redactor,
) -> Result<(String, Event)> {
    let request_id = Uuid::new_v4().to_string();
    let record = HumanReadAuditV1 {
        version: 1,
        request_id: request_id.clone(),
        principal: principal.clone(),
        membership_id: scope.map(|s| s.membership_id().to_owned()),
        mode: scope.map(AuthorizedScopeV1::mode),
        membership_revision: scope.map(AuthorizedScopeV1::membership_revision),
        authorization_revision: projection.revision(),
        action: action.into(),
        result_count,
    };
    projection.verify_read_audit_with_rights(&record, true)?;
    let mut event = Event::new("control.identity.access");
    event.data = serde_json::to_value(&record)?;
    let raw = serde_json::to_value(&event)?;
    ensure!(
        transient.value(&raw) == raw,
        "human read audit identity requires redaction"
    );
    Ok((request_id, event))
}

struct PreparedWrite {
    stored: Option<StoredEvent>,
    head: AuditHead,
    replayed: bool,
}

struct PrepareState<'a> {
    origin: &'a mut Option<supervision::Witness>,
    replay: &'a mut Option<Box<ChainReplay>>,
    workload_clock: &'a mut Option<workload::ControlClock>,
    proof_pending: &'a mut bool,
    deadline: Instant,
}

impl MysqlAuditStore {
    pub fn new(
        endpoint: MysqlEndpoint<'_>,
        credentials: MysqlCredentials<'_>,
        tenant: &str,
        namespace: Uuid,
        redactor: Redactor,
        max_events: i64,
    ) -> Result<Self> {
        validate_tenant_id(tenant)?;
        ensure!(
            !namespace.is_nil() && max_events > 0,
            "invalid MySQL audit target or capacity"
        );
        let (options, _) = connect_options(&endpoint, credentials)?;
        Ok(Self {
            options: options.into(),
            database: endpoint.database.into(),
            username: endpoint.username.into(),
            tenant: tenant.into(),
            namespace: namespace.to_string(),
            redactor,
            max_events,
            capacity_policy: AuditCapacityPolicyV1::resolved(max_events as u64),
            owned_source: None,
            confirmed: Mutex::new(Confirmed {
                head: AuditHead::empty(),
                origin: None,
                connection: ConnectionState::Legacy,
                replay: None,
            }),
            control_collision_candidates: BTreeMap::new(),
            known_control_collisions: ArcSwap::from_pointee(BTreeMap::new()),
        })
    }

    /// Bind an unopened Store to the exact owned publication selected by the
    /// control. Startup verifies it after attaching redaction and collision
    /// candidates. That verification acquires the dedicated SQL session once.
    pub fn with_owned_source(mut self, request: MysqlOwnedPreparationRequest<'_>) -> Result<Self> {
        let confirmed = self.confirmed.get_mut();
        ensure!(
            confirmed.head.seq == 0 && matches!(&confirmed.connection, ConnectionState::Legacy),
            "MySQL owned source requires an unopened Store"
        );
        self.owned_source = Some(OwnedAuditSource::new(
            request,
            &self.tenant,
            Uuid::parse_str(&self.namespace)?,
            &self.database,
            &self.redactor,
        )?);
        confirmed.connection = ConnectionState::Pending;
        Ok(self)
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant
    }

    pub fn redactor_union(&self, additional: &Redactor) -> Redactor {
        self.redactor.union(additional)
    }

    pub fn redactor_covers(&self, additional: &Redactor) -> bool {
        self.redactor.covers(additional)
    }

    /// Attach a masking union before the first connection. Only an unverified
    /// instance can change its codec; a verified head is never rebound.
    pub fn with_additional_redaction(mut self, additional: &Redactor) -> Result<Self> {
        ensure!(
            self.confirmed.get_mut().head.seq == 0,
            "redaction cannot change after the audit prefix was verified"
        );
        self.redactor = self.redactor.union(additional);
        Ok(self)
    }

    pub fn capacity_policy(&self) -> &AuditCapacityPolicyV1 {
        &self.capacity_policy
    }

    pub fn with_capacity_policy(mut self, policy: AuditCapacityPolicyV1) -> Result<Self> {
        policy.validate(self.max_events as u64)?;
        self.capacity_policy = policy;
        Ok(self)
    }

    /// Track only the configured runner and viewer digests, before verifying this Store.
    /// After verification, a candidate change requires a new Store.
    pub fn with_control_collision_candidates(mut self, digests: &[[u8; 32]]) -> Result<Self> {
        self.set_control_collision_candidates(digests)?;
        Ok(self)
    }

    pub(crate) fn set_control_collision_candidates(&mut self, digests: &[[u8; 32]]) -> Result<()> {
        ensure!(
            digests.len() <= MAX_CONTROL_COLLISION_CANDIDATES
                && self.confirmed.get_mut().head.seq == 0,
            "invalid MySQL control collision candidate configuration"
        );
        self.control_collision_candidates = digests
            .iter()
            .map(|digest| (hex::encode(digest), *digest))
            .collect();
        Ok(())
    }

    fn genesis_data(&self) -> Value {
        json!({"format": "mysql-audit-v1", "tenant_id": self.tenant, "namespace_id": self.namespace})
    }

    fn require_genesis(&self, event: &Event) -> Result<()> {
        ensure!(
            event.kind == GENESIS
                && event.source == "mysql-storage"
                && event.provenance == "observed"
                && event.coverage == "observed"
                && event.data == self.genesis_data(),
            "MySQL audit genesis mismatch"
        );
        Ok(())
    }

    async fn connect(&self) -> Result<Conn> {
        let (connection, _) =
            open_verified(self.options.clone(), &self.database, &self.username).await?;
        Ok(connection)
    }

    /// Wait, within a bound, for the Store's single session. A timeout here
    /// is a retryable refusal: nothing was read or written, and the session
    /// and its epoch are kept.
    async fn lock_confirmed(&self) -> Result<MutexGuard<'_, Confirmed>> {
        self.lock_confirmed_within(DEADLINE).await
    }

    async fn lock_confirmed_within(&self, bound: Duration) -> Result<MutexGuard<'_, Confirmed>> {
        tokio::time::timeout(bound, self.confirmed.lock())
            .await
            .map_err(|_| OwnedStoreBusy.into())
    }

    /// Remove the owned session before any SQL I/O. If the operation is
    /// cancelled or authority cannot be proved, only a new Store can reopen.
    async fn take_connection(
        &self,
        confirmed: &mut Confirmed,
        startup: bool,
    ) -> Result<AuditConnection> {
        match std::mem::replace(&mut confirmed.connection, ConnectionState::Unavailable) {
            ConnectionState::Legacy => {
                confirmed.connection = ConnectionState::Legacy;
                Ok(AuditConnection {
                    conn: DedicatedSession::adopt(self.connect().await?),
                    ownership: None,
                })
            }
            ConnectionState::Pending if startup => {
                let source = self
                    .owned_source
                    .as_ref()
                    .context("MySQL owned source is missing")?;
                // Server-side waits share the Store deadline, so a cancelled
                // statement cannot retain the session and its lock beyond it.
                let mut conn =
                    DedicatedSession::owned(self.connect().await?, DEADLINE.as_secs()).await?;
                let ownership =
                    OwnedAuditLock::acquire(conn.conn()?, source.server(), &self.database).await?;
                Ok(AuditConnection {
                    conn,
                    ownership: Some(ownership),
                })
            }
            ConnectionState::Pending => {
                confirmed.connection = ConnectionState::Pending;
                anyhow::bail!("MySQL owned source has not completed startup verification")
            }
            ConnectionState::Retained(connection) => Ok(connection),
            ConnectionState::Unavailable => {
                anyhow::bail!(
                    "MySQL owned audit session is unavailable; restart and verify the source"
                )
            }
        }
    }

    fn expected_binding(&self) -> ExpectedAuditBinding<'_> {
        match &self.owned_source {
            Some(source) => ExpectedAuditBinding::Owned {
                version: source.version(),
                tenant: &self.tenant,
                namespace: &self.namespace,
            },
            None => ExpectedAuditBinding::Legacy,
        }
    }

    fn require_retained_head(&self, head: &AuditHead, confirmed: &AuditHead) -> Result<()> {
        ensure!(
            self.owned_source.is_none() || confirmed.seq == 0 || head == confirmed,
            OwnedSnapshotChanged
        );
        Ok(())
    }

    fn verify_binding(&self, bound: &Binding) -> Result<()> {
        ensure!(
            bound.tenant.as_deref() == Some(self.tenant.as_str())
                && bound.namespace.as_deref() == Some(self.namespace.as_str()),
            "MySQL audit binding mismatch"
        );
        Ok(())
    }

    /// Full verification of the bound chain from its first row: every link and
    /// payload, then every projection table.
    async fn verify_bound(
        &self,
        tx: &mut Transaction<'_>,
        bound: Binding,
        confirmed: &AuditHead,
        observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<VerifiedPrefix> {
        Ok(self.replay_bound(tx, bound, confirmed, observer).await?.0)
    }

    /// `verify_bound`, also returning for an owned Store the replay state at
    /// the verified head, from which its later operations resume.
    async fn replay_bound(
        &self,
        tx: &mut Transaction<'_>,
        bound: Binding,
        confirmed: &AuditHead,
        observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<(VerifiedPrefix, Option<ChainReplay>)> {
        self.verify_binding(&bound)?;
        let mut replay = ChainReplay::open(tx).await?;
        let mut retains_confirmed_prefix = confirmed.seq == 0;
        self.replay_rows(
            tx,
            &mut replay,
            None,
            confirmed,
            &mut retains_confirmed_prefix,
            observer,
        )
        .await?;
        replay.decisions.verify_count(tx).await?;
        ensure!(
            replay.head.seq > 0 && replay.head == bound.head,
            "MySQL audit head mismatch"
        );
        ensure!(
            retains_confirmed_prefix,
            "MySQL audit does not extend its confirmed prefix"
        );
        let retained = self.owned_source.is_some().then(|| replay.clone());
        Ok((self.finish_replay(tx, replay, true).await?, retained))
    }

    /// Delta verification of an owned Store under its source lock. The audit
    /// state row and the last row must still be exactly the confirmed head,
    /// which already includes this Store's own commits. Only the rows after
    /// the retained replay are read and verified, and the projections are
    /// finished in memory. Any change it cannot explain closes the epoch. An
    /// in-place change of an older row by another session with DML rights
    /// is not seen here: the next opening verifies the whole chain.
    async fn resume_bound(
        &self,
        tx: &mut Transaction<'_>,
        bound: Binding,
        confirmed: &AuditHead,
        retained: &mut ChainReplay,
    ) -> Result<VerifiedPrefix> {
        self.verify_binding(&bound)?;
        let last = tx
            .query_first::<Option<i64>, _>("SELECT MAX(seq) FROM ai_guard_audit_event")
            .await
            .map_err(driver_error)?
            .flatten();
        ensure!(
            bound.head == *confirmed
                && last == Some(confirmed.seq)
                && retained.head.seq <= confirmed.seq,
            OwnedSnapshotChanged
        );
        let mut next = retained.clone();
        let after = next.head.seq;
        let mut retains_confirmed_prefix = true;
        self.replay_rows(
            tx,
            &mut next,
            Some(after),
            confirmed,
            &mut retains_confirmed_prefix,
            None,
        )
        .await?;
        ensure!(
            next.head == *confirmed && retains_confirmed_prefix,
            OwnedSnapshotChanged
        );
        *retained = next.clone();
        self.finish_replay(tx, next, false).await
    }

    /// Decode, without verifying again, the rows up to a head that a full or
    /// delta verification has just proved, for a read that lists them.
    async fn observe_verified_rows(
        &self,
        tx: &mut Transaction<'_>,
        head: &AuditHead,
        observer: &mut ReadObserver<'_>,
    ) -> Result<()> {
        let mut result = tx
            .query_iter(EVENTS)
            .await
            .map_err(driver_error)
            .context("MySQL audit chain query failed")?;
        let mut last = 0;
        while let Some(row) = result.next().await.map_err(driver_error)? {
            let (seq, id, received, prev, hash, payload, _, _, _, _): ProjectedEventColumns =
                decode_row(row)?;
            let encoded = decode_event_columns((seq, id, received, prev, hash, payload))?;
            ensure!(encoded.stored.seq == last + 1, OwnedSnapshotChanged);
            last = encoded.stored.seq;
            observer(&encoded.stored, &encoded.payload)?;
        }
        result.drop_result().await.map_err(driver_error)?;
        ensure!(last == head.seq, OwnedSnapshotChanged);
        Ok(())
    }

    /// Replay the rows after `after` (all rows when `None`) into `replay`.
    async fn replay_rows(
        &self,
        tx: &mut Transaction<'_>,
        replay: &mut ChainReplay,
        after: Option<i64>,
        confirmed: &AuditHead,
        retains_confirmed_prefix: &mut bool,
        mut observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<()> {
        let ChainReplay {
            head,
            decisions,
            legacy_worker_events,
            supervised_worker_events,
            boundary,
            metadata,
            identity,
            workload,
            broker_registry,
            control_time_floor,
            authority,
            human_reads,
        } = replay;
        let query = match after {
            None => EVENTS.to_owned(),
            // The bound is this Store's own retained sequence, never input.
            Some(seq) => format!("{EVENTS_SELECT} WHERE e.seq > {seq} ORDER BY e.seq ASC"),
        };
        let mut result = tx
            .query_iter(query)
            .await
            .map_err(driver_error)
            .context("MySQL audit chain query failed")?;
        while let Some(row) = result.next().await.map_err(driver_error)? {
            let (
                seq,
                id,
                received,
                prev,
                hash,
                payload,
                request_id,
                phase,
                request_hash,
                worker_request,
            ): ProjectedEventColumns = decode_row(row)?;
            let encoded = decode_event_columns((seq, id, received, prev, hash, payload))?;
            *head = encoded.verify_next_head(head.clone())?;
            let anchor = self.owned_source.as_ref().filter(|_| head.seq == 2);
            if let Some(source) = anchor {
                source.require_anchor(&encoded, &self.redactor)?;
                // Review incarnations chain from this creation anchor.
                *authority = Some(OwnedAuthoritySnapshotV1::new(
                    source.source_id(),
                    AuthorityReceiptV1 {
                        seq: head.seq,
                        hash: head.hash.clone(),
                    },
                )?);
            }
            let EncodedEvent {
                stored,
                payload,
                received,
            } = encoded;
            if let Some(observer) = observer.as_deref_mut() {
                observer(&stored, &payload)?;
            }
            if head.seq == 1 || anchor.is_some() {
                if head.seq == 1 {
                    self.require_genesis(&stored.event)?;
                }
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
            } else if stored.event.kind == supervision_genesis::KIND {
                supervision_genesis::validate(&stored, &self.namespace)?;
                ensure!(
                    boundary.is_none()
                        && metadata
                            .as_ref()
                            .is_some_and(|marker| marker.matches(&stored))
                        && stored.event.coverage == "observed"
                        && request_id.is_none()
                        && phase.is_none()
                        && request_hash.is_none(),
                    "MySQL supervision boundary differs from its audit event"
                );
                *boundary = Some(stored);
            } else if stored.event.kind == worker::KIND {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                *legacy_worker_events += 1;
            } else if stored.event.kind == supervision_admission::KIND {
                ensure!(
                    boundary
                        .as_ref()
                        .is_some_and(|marker| stored.seq > marker.seq),
                    "MySQL supervised worker admission requires its prior boundary"
                );
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                *supervised_worker_events += 1;
            } else if workload::is_event(&stored.event.kind) {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                workload
                    .as_mut()
                    .context("MySQL workload event requires a prepared capability")?
                    .observe(&stored, &self.tenant, &self.namespace, *control_time_floor)?;
            } else if broker_registry::is_event(&stored.event.kind) {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                broker_registry
                    .as_mut()
                    .context("MySQL broker registry event requires a prepared capability")?
                    .observe(&stored, &self.tenant, &self.namespace, *control_time_floor)?;
            } else if identity::is_event(&stored.event.kind) {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                identity
                    .as_mut()
                    .context("MySQL identity event requires a prepared capability")?
                    .observe(&stored, &self.tenant, &self.namespace)?;
                if stored.event.kind == "control.identity.access" {
                    human_reads.observe(&stored.event, u64::try_from(payload.len())?)?;
                }
            } else if stored.event.kind == RETIREMENT_RESUME_EVENT_KIND {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                retirement_resume_record(&stored.event)?;
            } else if self.owned_source.is_some()
                && owned_authority::is_unsupported_control_event(&stored.event.kind)
            {
                // An owned MySQL tenant has no runner binding and no egress
                // policy yet; such an event has no verifier here.
                anyhow::bail!(owned_authority::UnsupportedOwnedProjection);
            } else if owned_mysql_authority::is_incarnation(&stored.event.kind) {
                ensure!(
                    request_id.is_none() && phase.is_none() && request_hash.is_none(),
                    DecisionFailure::AmbiguousHistory
                );
                authority
                    .as_mut()
                    .context("MySQL Review incarnation requires an owned creation anchor")?
                    .observe(&stored)?;
            } else {
                decisions.observe(stored, request_id, phase, request_hash, worker_request)?;
            }
            if workload.is_some() || broker_registry.is_some() {
                ensure!(received.timestamp() > 0, WorkloadFailureV1::InvalidRequest);
                *control_time_floor =
                    Some(control_time_floor.map_or(received, |floor| received.max(floor)));
            }
            if head.seq == confirmed.seq {
                *retains_confirmed_prefix = *head == *confirmed;
            }
        }
        result.drop_result().await.map_err(driver_error)?;
        Ok(())
    }

    /// Finish a replay into a verified prefix. A full verification compares
    /// every projection table; the owned delta path finishes in memory.
    async fn finish_replay(
        &self,
        tx: &mut Transaction<'_>,
        replay: ChainReplay,
        full: bool,
    ) -> Result<VerifiedPrefix> {
        let ChainReplay {
            head,
            decisions,
            legacy_worker_events,
            supervised_worker_events,
            boundary,
            metadata,
            identity,
            workload,
            broker_registry,
            control_time_floor,
            authority,
            human_reads,
        } = replay;
        ensure!(
            self.owned_source.is_none() || head.seq >= 2,
            "MySQL owned audit creation anchor is missing"
        );
        if let Some(authority) = &authority {
            owned_authority::require_projection(tx, authority).await?;
        }
        if let Some(source) = &self.owned_source {
            owned_authority::require_unused_projections(tx, source.version()).await?;
        }
        ensure!(
            boundary.is_some() == metadata.is_some(),
            "MySQL supervision boundary is missing"
        );
        ensure!(
            boundary.is_none() || legacy_worker_events == 0,
            "legacy worker execution crosses the MySQL supervision boundary"
        );
        if full {
            worker::verify_projections(
                tx,
                &self.namespace,
                legacy_worker_events + supervised_worker_events,
                decisions.worker_history(),
            )
            .await?;
        }
        let identity = match identity {
            Some(identity) if full => Some(
                identity
                    .verify(tx, &self.control_collision_candidates)
                    .await?,
            ),
            Some(identity) => Some(identity.trusted(&self.control_collision_candidates)?),
            None => None,
        };
        let workload = match workload {
            Some(workload) => {
                let floor =
                    control_time_floor.context("MySQL workload audit time floor is missing")?;
                Some(if full {
                    workload.verify(tx, floor).await?
                } else {
                    workload.trusted(floor)?
                })
            }
            None => None,
        };
        let broker_registry = match broker_registry {
            Some(registry) if full => Some(registry.verify(tx).await?),
            Some(registry) => Some(registry.trusted()),
            None => None,
        };
        let prefix = VerifiedPrefix {
            head,
            boundary,
            identity,
            workload,
            broker_registry,
            authority,
            human_reads,
        };
        if self.owned_source.is_some() {
            prefix.control_projections()?;
            ensure!(
                prefix.broker_registry.is_some(),
                "MySQL owned broker registry is missing"
            );
        }
        Ok(prefix)
    }

    async fn verify_bound_origin(
        &self,
        tx: &mut Transaction<'_>,
        bound: Binding,
        prior: Option<supervision::Witness>,
        head: &AuditHead,
        observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<(VerifiedPrefix, Option<supervision::Witness>)> {
        let (prefix, _, origin) = self
            .replay_bound_origin(tx, bound, prior, head, observer)
            .await?;
        Ok((prefix, origin))
    }

    async fn replay_bound_origin(
        &self,
        tx: &mut Transaction<'_>,
        bound: Binding,
        prior: Option<supervision::Witness>,
        head: &AuditHead,
        observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<(
        VerifiedPrefix,
        Option<ChainReplay>,
        Option<supervision::Witness>,
    )> {
        let (prefix, replay) = self.replay_bound(tx, bound, head, observer).await?;
        let origin = match prior {
            Some(prior) if prior.retained(tx, prefix.boundary.as_ref()).await? => Some(prior),
            _ => None,
        };
        Ok((prefix, replay, origin))
    }

    pub async fn verify(&self) -> Result<AuditHead> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        Ok(prefix.head)
    }

    /// Verify the bound audit and both control identity projections in the
    /// same read-only snapshot. This checks storage prerequisites for control.
    pub async fn verify_control_projections(&self) -> Result<AuditHead> {
        let startup = self
            .owned_source
            .as_ref()
            .map(|_| ReadProjection::ControlProjections);
        let (prefix, _, _) = self.read_verified(startup, None).await?;
        prefix
            .control_projections()
            .map_err(|error| RequiredAuditVerificationFailed::tag(error, true))?;
        Ok(prefix.head)
    }

    /// Closed operator preflight. The negotiated connection owns the lock
    /// during verification and closes before a successful receipt is returned.
    /// This produces no runtime authority and never updates the Store's cache.
    pub async fn verify_owned_origin(
        &self,
        server: Uuid,
        head_seq: i64,
        head_hash: &str,
    ) -> Result<AuditHead> {
        ensure!(
            self.owned_source.is_none() && !server.is_nil() && head_seq > 0,
            "invalid MySQL owned audit expectation"
        );
        crate::control::hash(head_hash)?;
        timeout_at(Instant::now() + DEADLINE, async {
            self.retain_owned_origin(server, head_seq, head_hash)
                .await?
                .close_verified()
                .await
        })
        .await
        .map_err(|_| MysqlProbeError::TimedOut)?
    }

    async fn retain_owned_origin(
        &self,
        server: Uuid,
        head_seq: i64,
        head_hash: &str,
    ) -> Result<RetainedOwnedAudit<'_>> {
        let confirmed = self.confirmed.lock().await;
        let mut conn = self.connect().await?;
        let ownership = match OwnedAuditLock::acquire(&mut conn, server, &self.database).await {
            Ok(ownership) => ownership,
            Err(error) => {
                close_owned_connection(conn).await?;
                return Err(error);
            }
        };
        let verified = self
            .verify_owned_snapshot(&mut conn, &ownership, head_seq, head_hash, &confirmed.head)
            .await;
        match verified {
            Ok(Ok(head)) => Ok(RetainedOwnedAudit {
                store: self,
                conn,
                ownership,
                head,
                _confirmed: confirmed,
            }),
            Ok(Err(error)) => {
                release_and_close_owned_connection(conn, ownership).await?;
                Err(error)
            }
            Err(error) => {
                close_owned_connection(conn).await?;
                Err(error)
            }
        }
    }

    /// The outer result confirms rollback before the inner check can be used.
    async fn verify_owned_snapshot(
        &self,
        conn: &mut Conn,
        ownership: &OwnedAuditLock,
        head_seq: i64,
        head_hash: &str,
        confirmed: &AuditHead,
    ) -> Result<Result<AuditHead>> {
        let mut tx = conn
            .start_transaction(read_snapshot_options())
            .await
            .map_err(driver_error)?;
        let verified = async {
            ownership.verify(&mut tx).await?;
            let bound = binding(&mut tx, STATE, ExpectedAuditBinding::Legacy).await?;
            require_transactional_schema(&mut tx).await?;
            let prefix = self.verify_bound(&mut tx, bound, confirmed, None).await?;
            prefix.control_projections()?;
            ensure!(
                prefix.head.seq == head_seq && prefix.head.hash == head_hash,
                "MySQL owned audit head differs from the expected head"
            );
            ownership.verify(&mut tx).await?;
            Ok(prefix.head)
        }
        .await;
        tx.rollback().await.map_err(driver_error)?;
        Ok(verified)
    }

    /// Report a row-level chain mismatch with the preceding checked prefix.
    /// Transport, schema, projection and confirmed-prefix failures remain errors.
    pub async fn integrity(&self) -> Result<Integrity> {
        let (head, error) = match self.verify().await {
            Ok(head) => (head, None),
            Err(error) => {
                let mismatch = error.downcast::<AuditChainMismatch>()?;
                let error = format!("integrity violation at sequence {}", mismatch.sequence);
                (mismatch.prefix, Some(error))
            }
        };
        Ok(Integrity {
            valid: error.is_none(),
            event_count: u64::try_from(head.seq).context("invalid MySQL audit sequence")?,
            head_hash: head.hash,
            error,
        })
    }

    /// The head of the verified tenant prefix for paging or export.
    pub async fn head(&self) -> Result<i64> {
        Ok(self.verify().await?.seq)
    }

    /// Read an audit page within a single verified MySQL snapshot.
    /// The caller remains responsible for authorization to read this tenant.
    pub async fn events(&self, query: &EventQuery) -> Result<Vec<StoredEvent>> {
        let mut selection = Selection::new(query)?;
        let mut observe = |stored: &StoredEvent, payload: &str| selection.inspect(stored, payload);
        self.read_verified(None, Some(&mut observe)).await?;
        Ok(selection.into_events())
    }

    /// Project the selected entity collection from one verified audit prefix.
    /// The caller must authorize the corresponding tenant read.
    pub async fn entities(&self, sandboxes: bool) -> Result<Vec<Value>> {
        let mut projection = entities::Projection::new(sandboxes);
        let mut observe = |stored: &StoredEvent, _: &str| {
            projection.observe(&stored.event);
            Ok(())
        };
        self.read_verified(None, Some(&mut observe)).await?;
        Ok(projection.finish())
    }

    /// Summarize entities and event counts at the same verified tenant head.
    /// A failed snapshot returns an error without publishing partial counts.
    pub async fn overview(&self) -> Result<Value> {
        let mut agents = entities::Projection::new(false);
        let mut sandboxes = entities::Projection::new(true);
        let mut counts = overview::EventCounts::default();
        let mut pending_requests = BTreeSet::new();
        let mut observe = |stored: &StoredEvent, _: &str| {
            let event = &stored.event;
            agents.observe(event);
            sandboxes.observe(event);
            counts.observe(event);

            // The verifier checks every decision's typed index and payload.
            // Keep only reviews without a later receipt for the same request.
            if event.kind == decision_codec::KIND
                && let Some(request_id) = event.data.get("request_id").and_then(Value::as_str)
                && let Some(decision) = &event.decision
            {
                match decision.outcome {
                    Outcome::Review => {
                        pending_requests.insert(request_id.to_owned());
                    }
                    Outcome::Allow | Outcome::Deny => {
                        pending_requests.remove(request_id);
                    }
                }
            }
            Ok(())
        };
        let (prefix, _, _) = self.read_verified(None, Some(&mut observe)).await?;
        counts.pending = i64::try_from(pending_requests.len())
            .context("MySQL review count exceeds audit range")?;
        Ok(counts.render(
            &agents.finish(),
            sandboxes.finish().len(),
            prefix.head.seq,
            true,
        ))
    }

    /// Presence includes inactive and expired bindings. Only a verified
    /// identity capability can establish absence.
    pub async fn has_local_credential_binding(&self, digest: &[u8; 32]) -> Result<bool> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let projection = prefix
            .identity
            .ok_or(IdentityFailureV1::MigrationRequired)?;
        Ok(projection.has_local_credential_binding(digest))
    }

    /// Presence covers the complete verified binding history, including
    /// rotated and revoked digests. An unprepared target cannot prove absence.
    pub async fn has_workload_credential_binding(&self, digest: &[u8; 32]) -> Result<bool> {
        Ok(self.workload_digest_binding(digest).await?.is_some())
    }

    /// Resolve the immutable historical owner in this tenant's verified prefix.
    pub async fn workload_digest_binding(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<WorkloadDigestOwnerV1>> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let projection = prefix
            .workload
            .ok_or(WorkloadFailureV1::MigrationRequired)?;
        projection.historical_digest_owner(digest)
    }

    /// Check both projections in a single fresh snapshot of this bound Store.
    /// Only two verified capabilities can establish absence.
    pub async fn verify_control_credential_presence(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<ControlCollision>> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        prefix.control_credential_presence(digest)
    }

    /// Look up a positive result from this Store's last fully verified read.
    /// A failed read leaves that result available.
    /// This opens no connection and does not wait on the transaction mutex.
    pub fn known_control_collision(&self, digest: &[u8; 32]) -> KnownControlCollision {
        self.known_control_collisions
            .load()
            .get(digest)
            .copied()
            .map_or(KnownControlCollision::Unknown, KnownControlCollision::Known)
    }

    fn publish_control_collisions(&self, prefix: &VerifiedPrefix) {
        if self.control_collision_candidates.is_empty() {
            return;
        }
        let (Some(identity), Some(workload)) = (&prefix.identity, &prefix.workload) else {
            return;
        };
        let collisions = self
            .control_collision_candidates
            .values()
            .filter_map(|digest| {
                ControlCollision::from_presence(
                    identity.knows_candidate(digest),
                    workload.has_historical_digest(digest),
                )
                .map(|collision| (*digest, collision))
            })
            .collect();
        self.known_control_collisions.store(Arc::new(collisions));
    }

    pub async fn worker_quota(&self, policy: &QuotaPolicyV1) -> Result<QuotaUsageV1> {
        policy.validate()?;
        let (_, usage, _) = self
            .read_verified(Some(ReadProjection::Quota(policy)), None)
            .await?;
        usage.context("MySQL worker quota is unavailable")
    }

    /// Read descriptive broker state from a verified administrative registry.
    pub async fn brokers_page(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<Vec<BrokerViewV1>> {
        require_broker((1..=100).contains(&limit))?;
        if let Some(cursor) = cursor {
            registry_uuid(cursor)?;
        }
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let registry = prefix
            .broker_registry
            .ok_or(BrokerRegistryFailureV1::MigrationRequired)?;
        registry.page(cursor.unwrap_or(""), limit)
    }

    /// Read the historical receipt for a supported worker operation in the verified prefix.
    pub async fn worker_operation(&self, id: &str) -> Result<Option<MutationReceiptV1>> {
        uuid(id)?;
        let mut receipt = None;
        self.read_verified(Some(ReadProjection::Operation(id, &mut receipt)), None)
            .await?;
        Ok(receipt)
    }

    /// Read the current worker from this tenant's verified audit snapshot.
    pub async fn worker(&self, id: &str) -> Result<Option<WorkerV1>> {
        uuid(id)?;
        let mut worker = None;
        self.read_verified(Some(ReadProjection::One(id, &mut worker)), None)
            .await?;
        Ok(worker)
    }

    /// Read up to `limit` workers ordered by canonical UUID after an exclusive cursor.
    pub async fn workers_page(&self, cursor: Option<&str>, limit: u32) -> Result<Vec<WorkerV1>> {
        invalid((1..=100).contains(&limit))?;
        if let Some(cursor) = cursor {
            uuid(cursor)?;
        }
        let mut workers = Vec::new();
        self.read_verified(
            Some(ReadProjection::Page {
                cursor: cursor.unwrap_or(""),
                limit,
                workers: &mut workers,
            }),
            None,
        )
        .await?;
        Ok(workers)
    }

    /// Read recorded allocations in attempt UUID order after an exclusive cursor.
    pub async fn worker_usage_page(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AllocationV1>> {
        invalid((1..=100).contains(&limit))?;
        if let Some(cursor) = cursor {
            uuid(cursor)?;
        }
        let mut allocations = Vec::new();
        self.read_verified(
            Some(ReadProjection::UsagePage {
                cursor: cursor.unwrap_or(""),
                limit,
                allocations: &mut allocations,
            }),
            None,
        )
        .await?;
        Ok(allocations)
    }

    async fn read_verified(
        &self,
        projection: Option<ReadProjection<'_>>,
        observer: Option<&mut ReadObserver<'_>>,
    ) -> Result<(VerifiedPrefix, Option<QuotaUsageV1>, bool)> {
        let mut proof_pending = true;
        // As for writes, the budget starts once the session is held.
        let mut confirmed = self.lock_confirmed().await?;
        let startup = matches!(&projection, Some(ReadProjection::ControlProjections));
        // Only an owned opening verifies the whole chain; it has its own bound.
        let budget = if startup && self.owned_source.is_some() {
            OPENING_DEADLINE
        } else {
            DEADLINE
        };
        let result = timeout_at(Instant::now() + budget, async {
            let verification_failure = |error| RequiredAuditVerificationFailed::tag(error, true);
            let prior = confirmed.origin.take();
            let mut retained = confirmed.replay.take();
            let mut connection = self
                .take_connection(&mut confirmed, startup)
                .await
                .map_err(verification_failure)?;
            let ownership = connection.ownership.as_ref();
            let conn = connection.conn.conn().map_err(verification_failure)?;
            require_ownership(ownership, conn)
                .await
                .map_err(verification_failure)?;
            let mut tx = conn
                .start_transaction(read_snapshot_options())
                .await
                .map_err(|error| verification_failure(driver_error(error).into()))?;
            let bound = binding(&mut tx, STATE, self.expected_binding())
                .await
                .map_err(verification_failure)?;
            self.require_retained_head(&bound.head, &confirmed.head)
                .map_err(verification_failure)?;
            require_transactional_schema(&mut tx)
                .await
                .map_err(verification_failure)?;
            if startup && let (Some(source), Some(ownership)) = (&self.owned_source, ownership) {
                // Each opening proves the exact owned catalogue under the
                // execution account, without foreign triggers, events or
                // routines, before replaying the chain.
                verify_runtime_structure(&mut tx, ownership, source.version(), &self.database)
                    .await
                    .map_err(verification_failure)?;
            }
            let (prefix, origin) = match retained.as_deref_mut() {
                Some(replay) if !startup => {
                    let prefix = self
                        .resume_bound(&mut tx, bound, &confirmed.head, replay)
                        .await
                        .map_err(verification_failure)?;
                    if let Some(observer) = observer {
                        self.observe_verified_rows(&mut tx, &prefix.head, observer)
                            .await
                            .map_err(verification_failure)?;
                    }
                    let origin = match prior {
                        Some(prior)
                            if prior
                                .retained(&mut tx, prefix.boundary.as_ref())
                                .await
                                .map_err(verification_failure)? =>
                        {
                            Some(prior)
                        }
                        _ => None,
                    };
                    (prefix, origin)
                }
                _ => {
                    let (prefix, replay, origin) = self
                        .replay_bound_origin(&mut tx, bound, prior, &confirmed.head, observer)
                        .await
                        .map_err(verification_failure)?;
                    retained = replay.map(Box::new);
                    (prefix, origin)
                }
            };
            proof_pending = false;
            let usage = match projection {
                Some(ReadProjection::Quota(policy)) => Some(worker::usage(&mut tx, policy).await?),
                Some(ReadProjection::Operation(id, receipt)) => {
                    *receipt = worker::operation_receipt(&mut tx, id).await?;
                    None
                }
                Some(ReadProjection::One(id, selected)) => {
                    *selected = worker::find(&mut tx, id).await?;
                    None
                }
                Some(ReadProjection::Page {
                    cursor,
                    limit,
                    workers,
                }) => {
                    *workers = worker::page(&mut tx, cursor, limit).await?;
                    None
                }
                Some(ReadProjection::UsagePage {
                    cursor,
                    limit,
                    allocations,
                }) => {
                    *allocations = worker::usage_page(&mut tx, cursor, limit).await?;
                    None
                }
                Some(ReadProjection::ControlProjections) | None => None,
            };
            require_ownership(ownership, &mut tx)
                .await
                .map_err(verification_failure)?;
            tx.rollback().await.map_err(|error| {
                RequiredAuditVerificationFailed::tag(
                    driver_error(error).into(),
                    self.owned_source.is_some(),
                )
            })?;
            let witnessed = origin.is_some();
            confirmed.head = prefix.head.clone();
            confirmed.origin = origin;
            confirmed.replay = retained;
            self.publish_control_collisions(&prefix);
            connection.retain(&mut confirmed);
            Ok((prefix, usage, witnessed))
        })
        .await;
        result.map_err(|_| {
            RequiredAuditVerificationFailed::tag(
                MysqlProbeError::TimedOut.into(),
                proof_pending || self.owned_source.is_some(),
            )
        })?
    }

    pub async fn initialize(&self) -> Result<StoredEvent> {
        self.write(Mutation::Initialize)
            .await?
            .0
            .context("MySQL audit genesis missing")
    }

    /// Establish a supervision boundary on a new, unbound, operator-prepared target.
    /// An initialized or restored target requires an independent recovery authority.
    pub async fn initialize_supervised(&self) -> Result<StoredEvent> {
        self.write(Mutation::InitializeSupervised)
            .await?
            .0
            .context("MySQL supervision genesis missing")
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Verified capabilities of this target. An operation is announced only
    /// when its MySQL port, replay and export are all implemented; the
    /// identity and workload projections are verified first. No operation of
    /// the broker supervision contract is ported to MySQL yet, so the
    /// answer is the empty set bound to the verified tenant and namespace.
    pub async fn control_capabilities(&self) -> Result<crate::control::ControlCapabilitiesV1> {
        self.verify_control_projections().await?;
        let capabilities = crate::control::ControlCapabilitiesV1 {
            version: 1,
            role: "runner".into(),
            tenant_id: self.tenant.clone(),
            control_namespace_uuid: Some(self.namespace.clone()),
            storage: crate::control::ControlStorageBackendV1::Mysql,
            operations: Vec::new(),
        };
        capabilities.validate()?;
        Ok(capabilities)
    }

    pub async fn supervision_origin(&self) -> Result<MysqlSupervisionOrigin> {
        let (prefix, _, retained) = self.read_verified(None, None).await?;
        Ok(MysqlSupervisionOrigin {
            boundary: prefix.boundary,
            fresh_origin_retained: retained,
        })
    }

    pub async fn append(&self, event: Event) -> Result<StoredEvent> {
        decision::require_ordinary(&event.kind)?;
        self.write(Mutation::Append(event))
            .await?
            .0
            .context("MySQL audit receipt missing")
    }

    /// Append ordinary events in one verified transaction and acknowledge in
    /// request order. Identical ids and payloads reuse their original receipt.
    pub async fn append_batch(&self, events: Vec<Event>) -> Result<Vec<StoredEvent>> {
        ensure!(
            !events.is_empty() && events.len() <= MAX_EVENT_BATCH,
            "event batch size is outside its bound"
        );
        let mut prepared = Vec::with_capacity(events.len());
        for event in events {
            decision::require_ordinary(&event.kind)?;
            let (event, payload) = prepare_event(&self.redactor, event)
                .map_err(|_| anyhow!("invalid MySQL audit event"))?;
            decision::require_ordinary(&event.kind)?;
            prepared.push((event, payload));
        }
        // The transaction fills this private collection. It is returned only
        // after the common write path confirms COMMIT.
        let mut receipts = Vec::with_capacity(prepared.len());
        self.write(Mutation::AppendBatch {
            events: prepared,
            receipts: &mut receipts,
        })
        .await?;
        Ok(receipts)
    }

    /// Trusted runner delivery. Callers must authenticate the runner before
    /// parsing the request and selecting this capacity class.
    pub async fn append_control_event(&self, event: Event) -> Result<StoredEvent> {
        ensure!(
            control_delivery_kind(&event.kind),
            "unsupported control delivery kind"
        );
        let retirement_resume = event.kind == RETIREMENT_RESUME_EVENT_KIND;
        if retirement_resume {
            retirement_resume_record(&event)?;
        }
        self.write(Mutation::AppendControl {
            event,
            retirement_resume,
        })
        .await?
        .0
        .context("MySQL control audit receipt missing")
    }

    /// The trusted control evaluates policy outside the storage transaction.
    /// Both lookup and insertion verify the current chain and the exact request.
    pub async fn decision(
        &self,
        request: &DecisionRequest,
        proposed: Option<(Decision, Value)>,
    ) -> Result<Option<StoredEvent>> {
        let hash = decision_codec::validate_request(request, &self.redactor)?;
        let (stored, _) = self
            .write(Mutation::Decide {
                request,
                hash,
                proposed,
            })
            .await?;
        Ok(stored)
    }

    /// Reserve V2 worker resources and its receipt before any broker action.
    pub async fn admit_worker(
        &self,
        admission: &AdmissionV1,
        policy: &Policy,
        fresh: Decision,
        jev: Value,
        quota: &QuotaPolicyV1,
    ) -> Result<AdmissionResultV1> {
        self.admission(
            admission,
            quota,
            Some(worker::Proposal {
                policy,
                fresh,
                jev,
                quota,
            }),
        )
        .await?
        .context("MySQL worker admission receipt is missing")
    }

    pub async fn replay_admission(
        &self,
        admission: &AdmissionV1,
        quota: &QuotaPolicyV1,
    ) -> Result<Option<AdmissionResultV1>> {
        self.admission(admission, quota, None).await
    }

    async fn admission(
        &self,
        admission: &AdmissionV1,
        quota: &QuotaPolicyV1,
        proposal: Option<worker::Proposal<'_>>,
    ) -> Result<Option<AdmissionResultV1>> {
        let input_hash = worker_admission::validate_input(admission, quota, &self.redactor)?;
        let (stored, replayed) = self
            .write(Mutation::Admit {
                admission,
                input_hash,
                proposal,
            })
            .await?;
        stored
            .map(|stored| {
                let record = worker::check_event(&stored.event)?;
                let mut receipt = worker_admission::admission_result(&stored, &record);
                receipt.replayed = replayed;
                Ok(receipt)
            })
            .transpose()
    }

    /// Reserve a worker under the supervision boundary established by this instance.
    pub async fn admit_supervised(
        &self,
        request: &SupervisedAdmissionV1,
        policy: &Policy,
        fresh: Decision,
        jev: Value,
        quota: &QuotaPolicyV1,
    ) -> Result<AdmissionResultV1> {
        self.supervised_admission(
            request,
            quota,
            Some(worker::Proposal {
                policy,
                fresh,
                jev,
                quota,
            }),
        )
        .await?
        .context("MySQL supervised admission receipt is missing")
    }

    pub async fn replay_supervised_admission(
        &self,
        request: &SupervisedAdmissionV1,
        quota: &QuotaPolicyV1,
    ) -> Result<Option<AdmissionResultV1>> {
        self.supervised_admission(request, quota, None).await
    }

    async fn supervised_admission(
        &self,
        request: &SupervisedAdmissionV1,
        quota: &QuotaPolicyV1,
        proposal: Option<worker::Proposal<'_>>,
    ) -> Result<Option<AdmissionResultV1>> {
        let input = supervision_admission::admission_input(request, quota)?;
        let input_hash = supervision_admission::validate_input(&input, &self.redactor)?;
        let (stored, replayed) = self
            .write(Mutation::AdmitSupervised {
                input,
                input_hash,
                proposal,
            })
            .await?;
        stored
            .map(|stored| {
                let record = supervision_admission::decode(&stored)?;
                supervision_admission::result(&stored, &record, replayed)
            })
            .transpose()
    }

    /// Commit a V2 worker transition and return its original or newly committed receipt.
    pub async fn mutate_worker(&self, request: &WorkerMutationV1) -> Result<MutationResultV1> {
        let input_hash = worker_transition::validate_input(request, &self.redactor)?;
        let (stored, replayed) = self
            .write(Mutation::ChangeWorker {
                request,
                input_hash: &input_hash,
            })
            .await?;
        let stored = stored.context("MySQL worker transition receipt is missing")?;
        let record = worker::check_event(&stored.event)?;
        if replayed {
            worker_transition::replay(request, &input_hash, &record, &stored)
        } else {
            worker_transition::committed_result(&stored, &record)
        }
    }

    /// Issue, rotate or renew a binding for a caller already authorized by trusted control.
    pub async fn issue_workload_binding(
        &self,
        input: &WorkloadBindingIssueV1,
    ) -> Result<WorkloadBindingReceiptV1> {
        input.validate()?;
        self.change_workload(WorkloadChange::Issue {
            input: input.clone(),
        })
        .await
    }

    /// Record one opening of an owned source as its next Review incarnation.
    /// `expected_revision` is the revision read before this opening. An exact
    /// replay after a lost acknowledgement returns the same receipt.
    pub async fn append_owned_incarnation(
        &self,
        epoch: &crate::human_authority::HumanSourcesWriteEpoch,
        token: &crate::human_authority::OwnedMysqlSourceToken,
        operation_id: Uuid,
        expected_revision: u64,
    ) -> Result<OwnedIncarnationReceiptV1> {
        // The retained owner, under its write epoch, supplies every recorded
        // fact; the caller only names the operation and the revision it read.
        epoch.validate_mysql_source(token)?;
        self.require_owned_binding(token.descriptor()?)?;
        let next = expected_revision
            .checked_add(1)
            .context("MySQL Review incarnation revision is outside its range")?;
        let closure = token.closure();
        let input = OwnedIncarnationInputV1 {
            closure_id: closure.closure_id,
            closure_revision: closure.closure_revision,
            closure_digest: closure.closure_digest.clone(),
            control_config_public_digest: closure.configuration.public_config_digest.clone(),
            owner_incarnation: token.incarnation(),
        };
        let (stored, replayed) = self
            .write(Mutation::AppendIncarnation {
                operation_id,
                input,
                expected_revision,
            })
            .await?;
        let stored = stored.context("MySQL Review incarnation receipt missing")?;
        epoch.validate_mysql_source(token)?;
        Ok(OwnedIncarnationReceiptV1 {
            revision: next,
            seq: stored.seq,
            hash: stored.hash,
            replayed,
        })
    }

    /// Check that this unopened or opened Store targets exactly the MySQL
    /// source of a retained closure: endpoint, canonical schema, server,
    /// format, source, installation, namespace and tenant.
    pub fn require_owned_binding(
        &self,
        descriptor: &crate::human_authority::HumanMysqlSourceDescriptorV1,
    ) -> Result<()> {
        let source = self
            .owned_source
            .as_ref()
            .context("MySQL owned binding requires an owned source")?;
        let namespace = Uuid::parse_str(&self.namespace)
            .map_err(|_| crate::human_authority::HumanAuthorityFailure::StorageBindingMismatch)?;
        descriptor.require_target(&crate::human_authority::MysqlSourceTargetV1 {
            tenant_id: &self.tenant,
            source_id: source.source_id(),
            installation_id: source.installation_id(),
            durable_namespace_id: namespace,
            required_format: u32::from(source.version()),
            server_uuid: source.server(),
            schema: &self.database,
            host: self.options.ip_or_hostname(),
            port: self.options.tcp_port(),
        })?;
        Ok(())
    }

    /// The creation anchor and Review revision recalculated from the verified
    /// chain, for the owner that records the next incarnation.
    pub async fn owned_authority_state(&self) -> Result<OwnedAuthorityStateV1> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let authority = prefix
            .authority
            .as_ref()
            .context("MySQL Review incarnation requires an owned source")?;
        Ok(OwnedAuthorityStateV1 {
            anchor_seq: authority.anchor().seq,
            anchor_hash: authority.anchor().hash.clone(),
            revision: authority.revision(),
        })
    }

    /// The Review incarnation revision recalculated from the verified chain.
    pub async fn owned_incarnation_revision(&self) -> Result<u64> {
        let (prefix, _, _) = self.read_verified(None, None).await?;
        Ok(prefix
            .authority
            .as_ref()
            .context("MySQL Review incarnation requires an owned source")?
            .revision())
    }

    /// Collect local human credential digests (`workload = false`) and
    /// historical workload digests (`workload = true`) together with the
    /// current identity authorization revision from one verified owned snapshot.
    pub(crate) async fn owned_visit_candidates(&self) -> Result<(u64, Vec<([u8; 32], bool)>)> {
        ensure!(
            self.owned_source.is_some(),
            "owned human candidates require an owned MySQL source"
        );
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let mut entries = Vec::new();
        let revision = if let Some(identity) = &prefix.identity {
            identity.projection().visit_local_digests(|digest| {
                entries.push((digest, false));
                Ok(())
            })?;
            identity.projection().revision()
        } else {
            0
        };
        if let Some(workload) = &prefix.workload {
            workload.visit_historical_digests(|digest| {
                entries.push((digest, true));
                Ok(())
            })?;
        }
        Ok((revision, entries))
    }

    /// Authenticate one local human credential digest on an owned MySQL source,
    /// failing closed with `HumanDiscoveryStale` if the identity revision drifted.
    pub(crate) async fn owned_authenticate_local_digest(
        &self,
        expected_revision: u64,
        digest: &[u8; 32],
    ) -> Result<Option<VerifiedLocalCredentialV1>> {
        ensure!(
            self.owned_source.is_some(),
            "owned local authentication requires an owned MySQL source"
        );
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let Some(identity) = &prefix.identity else {
            return Ok(None);
        };
        ensure!(
            identity.projection().revision() == expected_revision,
            HumanDiscoveryStale
        );
        identity
            .projection()
            .authenticate_local_digest(digest, Utc::now())
    }

    /// Read-only OIDC authentication membership snapshot on an owned MySQL
    /// source (`CDX-GUARD-013`), checking the verified identity projection and
    /// expected discovery revision before returning.
    pub(crate) async fn owned_authentication_membership_snapshot(
        &self,
        expected_revision: u64,
        principal: &PrincipalRefV1,
    ) -> Result<crate::audit::identity::AuthenticationMembershipSnapshotV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned authentication membership lookup requires an owned MySQL source"
        );
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let identity = prefix
            .identity
            .as_ref()
            .ok_or(IdentityFailureV1::ContextRevoked)?;
        ensure!(
            identity.projection().revision() == expected_revision,
            HumanDiscoveryStale
        );
        identity
            .projection()
            .authentication_membership_snapshot(principal, &self.tenant)
    }

    /// Authorize one human context selection on an owned MySQL source.
    pub(crate) async fn owned_authorize_human_context(
        &self,
        expected_revision: u64,
        principal: &PrincipalRefV1,
        membership_id: &str,
        revision: u64,
        mode: ContextModeV1,
    ) -> Result<AuthorizedScopeV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned context authorization requires an owned MySQL source"
        );
        let (prefix, _, _) = self.read_verified(None, None).await?;
        let identity = prefix
            .identity
            .as_ref()
            .ok_or(IdentityFailureV1::ContextRevoked)?;
        ensure!(
            identity.projection().revision() == expected_revision,
            HumanDiscoveryStale
        );
        identity.projection().authorize_human_context(
            principal,
            &self.tenant,
            membership_id,
            revision,
            mode,
        )
    }

    /// Read the authenticated human's profile snapshot on an owned MySQL source,
    /// appending a real `control.identity.access` (`identity`) audit event when
    /// the account is active.
    pub(crate) async fn owned_human_profile(
        &self,
        expected_revision: u64,
        principal: &PrincipalRefV1,
        transient: &Redactor,
    ) -> Result<HumanProfileSnapshotV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned human profile requires an owned MySQL source"
        );
        let mut request_id = String::new();
        let mut out = None;
        self.write(Mutation::OwnedHumanProfile {
            expected_revision,
            principal,
            transient,
            request_id: &mut request_id,
            out: &mut out,
        })
        .await?;
        out.context("owned MySQL human profile snapshot missing")
    }

    /// List authorized active resources on an owned MySQL source, appending a
    /// real `control.identity.access` (`resources`) audit event and returning
    /// its durable `HumanReadReceiptV1`.
    pub(crate) async fn owned_human_resources(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        after: &str,
        window: crate::identity::RegistryWindow<'_>,
        transient: &Redactor,
    ) -> Result<HumanStorePageV1<HumanResourceItemV1>> {
        ensure!(
            self.owned_source.is_some(),
            "owned human resources require an owned MySQL source"
        );
        crate::audit::human::validate_resource_page(after, window.limit)?;
        let mut request_id = String::new();
        let mut evaluated_at = None;
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanResources {
                expected_revision,
                scope,
                after,
                window,
                transient,
                request_id: &mut request_id,
                evaluated_at: &mut evaluated_at,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL human resources read receipt missing")?;
        let (items, after_resource, has_more) =
            out.context("owned MySQL human resources page missing")?;
        Ok(HumanStorePageV1 {
            evaluated_at,
            items,
            after_resource,
            after_event: 0,
            upper_event: 0,
            has_more,
            receipt: HumanReadReceiptV1 {
                request_id,
                audit_event_id: stored.event.id,
                received_at: stored.received_at,
            },
        })
    }

    /// Read authorized audit events (metadata view) on an owned MySQL source,
    /// appending a real `control.identity.access` (`events`/`event`) audit event
    /// and returning its durable `HumanReadReceiptV1`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn owned_human_events(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        filter: &HumanEventFilterV1,
        after: i64,
        upper: Option<i64>,
        limit: usize,
        transient: &Redactor,
    ) -> Result<HumanEventPollV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned human events require an owned MySQL source"
        );
        ensure!(
            (1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit)
                && after >= 0
                && !filter.export
                && !filter.stream
                && filter.view == HumanReadViewV1::Metadata,
            IdentityFailureV1::InvalidRequest
        );
        let mut request_id = String::new();
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanEvents {
                expected_revision,
                scope,
                filter,
                after,
                upper,
                limit,
                transient,
                request_id: &mut request_id,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL human events read receipt missing")?;
        let (items, after_event, upper_event, has_more) =
            out.context("owned MySQL human events page missing")?;
        Ok(HumanEventPollV1 {
            after_event,
            archived_through_seq: None,
            page: Some(HumanStorePageV1 {
                evaluated_at: None,
                items,
                after_resource: String::new(),
                after_event,
                upper_event,
                has_more,
                receipt: HumanReadReceiptV1 {
                    request_id,
                    audit_event_id: stored.event.id,
                    received_at: stored.received_at,
                },
            }),
        })
    }

    /// AUD-P5-AIGUARD-008: Read administrative configuration facts on an owned MySQL
    /// source with verified identity scope and audited `control.identity.access` receipt.
    pub(crate) async fn owned_human_configuration_facts(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        transient: &Redactor,
    ) -> Result<HumanConfigurationStoreFactsV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned human configuration requires an owned MySQL source"
        );
        let mut request_id = String::new();
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanConfigurationFacts {
                expected_revision,
                scope,
                transient,
                request_id: &mut request_id,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL configuration read receipt missing")?;
        let (store_format, human_rights_marker, declared_runtime_kinds) =
            out.context("owned MySQL configuration facts missing")?;
        Ok(HumanConfigurationStoreFactsV1 {
            store_format,
            human_rights_marker,
            declared_runtime_kinds,
            read_receipt: HumanReadReceiptV1 {
                request_id,
                audit_event_id: stored.event.id,
                received_at: stored.received_at,
            },
        })
    }

    /// AUD-P5-AIGUARD-008: Read verified audit chain integrity on an owned MySQL
    /// source with audited `control.identity.access` receipt.
    pub(crate) async fn owned_human_integrity(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        transient: &Redactor,
    ) -> Result<OwnedAuditIntegrity> {
        ensure!(
            self.owned_source.is_some(),
            "owned human audit integrity requires an owned MySQL source"
        );
        let mut request_id = String::new();
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanIntegrity {
                expected_revision,
                scope,
                transient,
                request_id: &mut request_id,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL integrity read receipt missing")?;
        let (integrity, stored_events) = out.context("owned MySQL integrity snapshot missing")?;
        Ok(OwnedAuditIntegrity::from_verified_mysql(
            self.tenant.clone(),
            integrity,
            stored_events,
            HumanReadReceiptV1 {
                request_id,
                audit_event_id: stored.event.id,
                received_at: stored.received_at,
            },
        ))
    }

    /// AUD-P5-AIGUARD-008: Read tenant worker quota on an owned MySQL source
    /// with verified `ReadWorkerRegistry` scope and audited read receipt.
    pub(crate) async fn owned_human_quota(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        frame: &HumanUsageFrameV1,
        policy: &QuotaPolicyV1,
        transient: &Redactor,
    ) -> Result<HumanQuotaV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned human quota requires an owned MySQL source"
        );
        policy.validate()?;
        let mut request_id = String::new();
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanQuota {
                expected_revision,
                scope,
                policy,
                transient,
                request_id: &mut request_id,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL quota read receipt missing")?;
        let usage = out.context("owned MySQL quota snapshot missing")?;
        Ok(HumanQuotaV1 {
            version: 1,
            context_id: frame.context_id().to_owned(),
            authorization_version: frame.authorization_version().to_owned(),
            evaluated_at: crate::broker_registry::format_time(Utc::now()),
            source: "tenant_worker_reservations".into(),
            quota: SummaryQuotaV1 {
                max_active_workers: usage.policy.max_active_workers.to_string(),
                max_cpu_millis: usage.policy.max_cpu_millis.to_string(),
                max_memory_bytes: usage.policy.max_memory_bytes.to_string(),
                held_workers: usage.held_workers.to_string(),
                held_cpu_millis: usage.held_cpu_millis.to_string(),
                held_memory_bytes: usage.held_memory_bytes.to_string(),
            },
            max_timeout_seconds: usage.policy.max_timeout_seconds.to_string(),
            read_receipt: HumanReadReceiptV1 {
                request_id,
                audit_event_id: stored.event.id,
                received_at: stored.received_at,
            },
        })
    }

    /// AUD-P5-AIGUARD-008: Read per-context 360° summary on an owned MySQL source
    /// using verified MySQL projections and honest `ProfileUnavailable` markers for
    /// SQLite-only sections.
    pub(crate) async fn owned_human_summary(
        &self,
        expected_revision: u64,
        scope: &AuthorizedScopeV1,
        frame: &HumanSummaryFrameV1,
        window: SummaryWindowV1,
        policy: &QuotaPolicyV1,
        transient: &Redactor,
    ) -> Result<HumanSummaryV1> {
        ensure!(
            self.owned_source.is_some(),
            "owned human summary requires an owned MySQL source"
        );
        policy.validate()?;
        let mut request_id = String::new();
        let mut out = None;
        let (stored, _) = self
            .write(Mutation::OwnedHumanSummary {
                expected_revision,
                scope,
                window,
                policy,
                transient,
                request_id: &mut request_id,
                out: &mut out,
            })
            .await?;
        let stored = stored.context("owned MySQL summary read receipt missing")?;
        let (mode, evaluated_at, from, sections) =
            out.context("owned MySQL summary snapshot missing")?;
        Ok(HumanSummaryV1 {
            version: 1,
            context_id: frame.context_id().to_owned(),
            authorization_version: frame.authorization_version().to_owned(),
            mode,
            evaluated_at: evaluated_at.clone(),
            period: SummaryPeriodV1 {
                window,
                from,
                to: evaluated_at,
            },
            consistency: "transaction_snapshot".into(),
            sections,
            read_receipt: HumanReadReceiptV1 {
                request_id,
                audit_event_id: stored.event.id,
                received_at: stored.received_at,
            },
        })
    }

    /// Revoke a binding for a caller already authorized by trusted control.
    pub async fn revoke_workload_binding(
        &self,
        input: &WorkloadBindingRevocationV1,
    ) -> Result<WorkloadBindingReceiptV1> {
        input.validate()?;
        self.change_workload(WorkloadChange::Revoke {
            input: input.clone(),
        })
        .await
    }

    /// Replays the tenant's verified MySQL event chain into the deterministic
    /// Kubernetes V2 session reservation and effect ledger.
    pub async fn kubernetes_session_ledger(
        &self,
    ) -> Result<super::kubernetes_session::MysqlKubernetesSessionLedger> {
        let events = self
            .events(&EventQuery {
                limit: Some(100_000),
                ..EventQuery::default()
            })
            .await?;
        super::kubernetes_session::MysqlKubernetesSessionLedger::replay(self.tenant_id(), &events)
    }

    /// Durably reserves a Kubernetes V2 session in the MySQL owned audit chain
    /// (format 14/15, zero runtime DDL, full quota & replay idempotency).
    pub async fn reserve_kubernetes_session(
        &self,
        intent: &crate::control::kubernetes_session::KubernetesSessionReservationIntentV2,
        policy: &crate::control::kubernetes_session::KubernetesSessionReservationPolicyV2,
        quota: &QuotaPolicyV1,
    ) -> Result<crate::control::kubernetes_session::KubernetesSessionReservationMutationResponseV2>
    {
        let ledger = self.kubernetes_session_ledger().await?;
        let ns_uuid = Uuid::parse_str(&self.namespace)
            .context("MySQL owned store control_namespace_uuid is not a valid UUID")?;
        match ledger.plan_reserve(self.tenant_id(), ns_uuid, intent, policy, quota)? {
            super::kubernetes_session::ReservePlan::Replay(resp) => Ok(*resp),
            super::kubernetes_session::ReservePlan::Append {
                event,
                snapshot,
                input_hash,
            } => {
                let stored = self.append_control_event(*event).await?;
                Ok(
                    crate::control::kubernetes_session::KubernetesSessionReservationMutationResponseV2 {
                        version: 2,
                        receipt: crate::control::kubernetes_session::KubernetesSessionReservationReceiptV2 {
                            version: 2,
                            operation: crate::control::kubernetes_session::KubernetesSessionReservationOperationV2::Reserve,
                            operation_id: intent.reservation_id().to_owned(),
                            input_hash,
                            control_namespace_uuid: self.namespace.to_string(),
                            audit_seq: stored.seq,
                            audit_hash: stored.hash,
                        },
                        snapshot: *snapshot,
                        replayed: false,
                    },
                )
            }
        }
    }

    /// Durably claims one Kubernetes V2 session effect step (`EmitOnce` / `ObserveOnly`).
    pub async fn claim_kubernetes_session_effect(
        &self,
        request: &crate::control::kubernetes_session::effects::KubernetesSessionEffectRequestV2,
        policy: Option<
            &crate::control::kubernetes_session::effects::KubernetesSessionEffectPolicyV2,
        >,
    ) -> Result<crate::control::kubernetes_session::effects::KubernetesSessionEffectClaimAckV2>
    {
        let ledger = self.kubernetes_session_ledger().await?;
        let ns_uuid = Uuid::parse_str(&self.namespace)
            .context("MySQL owned store control_namespace_uuid is not a valid UUID")?;
        match ledger.plan_claim_effect(self.tenant_id(), ns_uuid, request, policy, Utc::now())? {
            super::kubernetes_session::ClaimPlan::Replay(ack) => Ok(*ack),
            super::kubernetes_session::ClaimPlan::Append {
                event,
                issued_at,
                not_after,
                input_hash,
            } => {
                let stored = self.append_control_event(*event).await?;
                Ok(
                    crate::control::kubernetes_session::effects::KubernetesSessionEffectClaimAckV2 {
                        version: 1,
                        request: request.clone(),
                        disposition: crate::control::kubernetes_session::effects::KubernetesSessionEffectDispositionV2::EmitOnce,
                        issued_at,
                        not_after,
                        receipt: crate::control::kubernetes_session::effects::KubernetesSessionEffectReceiptV2 {
                            version: 1,
                            operation_id: request.operation_id.clone(),
                            input_hash,
                            control_namespace_uuid: self.namespace.to_string(),
                            audit_seq: stored.seq,
                            audit_hash: stored.hash,
                        },
                        replayed: false,
                    },
                )
            }
        }
    }

    /// Records the observed Kubernetes effect result durably in the MySQL audit chain.
    pub async fn record_kubernetes_session_effect_result(
        &self,
        result: &crate::control::kubernetes_session::effects::KubernetesSessionEffectResultV2,
    ) -> Result<crate::control::kubernetes_session::effects::KubernetesSessionEffectStateV2> {
        let mut ledger = self.kubernetes_session_ledger().await?;
        match ledger.plan_effect_result(self.tenant_id(), result)? {
            super::kubernetes_session::EffectStatePlan::Replay(state) => Ok(state),
            super::kubernetes_session::EffectStatePlan::Append { event } => {
                let stored = self.append_control_event(*event).await?;
                ledger.apply(self.tenant_id(), &stored)?;
                ledger.effect_state(&result.reservation_id)
            }
        }
    }

    /// Records an observed Pod terminal state by UID durably in the MySQL audit chain.
    pub async fn record_kubernetes_session_terminal(
        &self,
        terminal: &crate::control::kubernetes_session::effects::KubernetesSessionTerminalV2,
    ) -> Result<crate::control::kubernetes_session::effects::KubernetesSessionEffectStateV2> {
        let mut ledger = self.kubernetes_session_ledger().await?;
        match ledger.plan_terminal(self.tenant_id(), terminal)? {
            super::kubernetes_session::EffectStatePlan::Replay(state) => Ok(state),
            super::kubernetes_session::EffectStatePlan::Append { event } => {
                let stored = self.append_control_event(*event).await?;
                ledger.apply(self.tenant_id(), &stored)?;
                ledger.effect_state(&terminal.reservation_id)
            }
        }
    }

    /// Settles a completed Kubernetes V2 session durably, releasing tenant quota.
    pub async fn settle_kubernetes_session(
        &self,
        settlement: &crate::control::kubernetes_session::effects::KubernetesSessionSettlementV2,
    ) -> Result<crate::control::kubernetes_session::effects::KubernetesSessionEffectStateV2> {
        let mut ledger = self.kubernetes_session_ledger().await?;
        match ledger.plan_settle(self.tenant_id(), settlement)? {
            super::kubernetes_session::EffectStatePlan::Replay(state) => Ok(state),
            super::kubernetes_session::EffectStatePlan::Append { event } => {
                let stored = self.append_control_event(*event).await?;
                ledger.apply(self.tenant_id(), &stored)?;
                ledger.effect_state(&settlement.reservation_id)
            }
        }
    }

    async fn change_workload(&self, change: WorkloadChange) -> Result<WorkloadBindingReceiptV1> {
        let original = serde_json::to_value(&change)?;
        workload_valid(self.redactor.value(&original) == original)?;
        let (stored, replayed) = self.write(Mutation::Workload(change)).await?;
        let stored = stored.context("MySQL workload binding receipt is missing")?;
        workload::binding_receipt(&stored, replayed)
    }

    async fn write(&self, operation: Mutation<'_>) -> Result<(Option<StoredEvent>, bool)> {
        let initialize_supervised = matches!(&operation, Mutation::InitializeSupervised);
        let batch = matches!(&operation, Mutation::AppendBatch { .. });
        let owned = self.owned_source.is_some();
        let mut proof_pending = owned || CONTROL_GUARD.try_with(|_| ()).is_ok();
        // The operation budget starts once the session is held: waiting
        // behind another operation never consumes it or closes the epoch.
        let mut confirmed = self.lock_confirmed().await?;
        let deadline = Instant::now() + DEADLINE;
        let verification_failure =
            |error| RequiredAuditVerificationFailed::tag(error, proof_pending);
        let mut origin = confirmed.origin.take();
        let mut retained = confirmed.replay.take();
        let mut connection = timeout_at(deadline, self.take_connection(&mut confirmed, false))
            .await
            .map_err(|_| verification_failure(MysqlProbeError::TimedOut.into()))?
            .map_err(verification_failure)?;
        let ownership = connection.ownership.as_ref();
        let conn = connection.conn.conn().map_err(verification_failure)?;
        timeout_at(deadline, require_ownership(ownership, conn))
            .await
            .map_err(|_| verification_failure(MysqlProbeError::TimedOut.into()))?
            .map_err(verification_failure)?;
        let mut options = TxOpts::new();
        options
            .with_readonly(false)
            .with_isolation_level(IsolationLevel::RepeatableRead);
        let mut tx = timeout_at(deadline, conn.start_transaction(options))
            .await
            .map_err(|_| verification_failure(MysqlProbeError::TimedOut.into()))?
            .map_err(|error| verification_failure(driver_error(error).into()))?;
        // The prefix verifier holds full worker DTOs across awaits. Keep its
        // transaction state off the stack of nested callers.
        let preparation = Box::pin(async {
            let mut workload_clock = None;
            let prepared = self
                .prepare_transaction(
                    &mut tx,
                    operation,
                    &confirmed.head,
                    PrepareState {
                        origin: &mut origin,
                        replay: &mut retained,
                        workload_clock: &mut workload_clock,
                        proof_pending: &mut proof_pending,
                        deadline,
                    },
                )
                .await?;
            require_ownership(ownership, &mut tx)
                .await
                .map_err(|error| RequiredAuditVerificationFailed::tag(error, true))?;
            if let Some(clock) = workload_clock {
                clock.check_commit_time()?;
            }
            Ok::<_, anyhow::Error>(prepared)
        });
        let prepared = match timeout_at(deadline, preparation).await {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(error)) => {
                let proof_failed = error.is::<RequiredAuditVerificationFailed>();
                let retain = owned && is_verified_business_refusal(&error, proof_pending);
                match timeout_at(deadline, tx.rollback()).await {
                    Ok(Ok(())) => {
                        if let Some(ownership) = ownership
                            && retain
                        {
                            let conn = connection.conn.conn().map_err(|error| {
                                RequiredAuditVerificationFailed::tag(error, true)
                            })?;
                            timeout_at(deadline, ownership.verify(conn))
                                .await
                                .map_err(|_| {
                                    RequiredAuditVerificationFailed::tag(
                                        MysqlProbeError::TimedOut.into(),
                                        true,
                                    )
                                })?
                                .map_err(|error| {
                                    RequiredAuditVerificationFailed::tag(error, true)
                                })?;
                            confirmed.replay = retained;
                            connection.retain(&mut confirmed);
                        }
                        if !owned || retain {
                            confirmed.origin = origin;
                        }
                    }
                    Ok(Err(rollback)) if owned || batch => {
                        return Err(RequiredAuditVerificationFailed::tag(
                            driver_error(rollback).into(),
                            owned || proof_failed,
                        ));
                    }
                    Err(_) if owned || batch => {
                        return Err(RequiredAuditVerificationFailed::tag(
                            MysqlProbeError::TimedOut.into(),
                            owned || proof_failed,
                        ));
                    }
                    _ => {}
                }
                return Err(if owned && !retain {
                    error.context(RequiredAuditVerificationFailed(
                        "MySQL owned audit session is unavailable; reopen and verify the source"
                            .into(),
                    ))
                } else {
                    error
                });
            }
            Err(_) => {
                return Err(RequiredAuditVerificationFailed::tag(
                    MysqlProbeError::TimedOut.into(),
                    owned || proof_pending,
                ));
            }
        };
        if initialize_supervised {
            let boundary = prepared
                .stored
                .as_ref()
                .context("MySQL supervision genesis missing")?;
            origin = Some(
                timeout_at(deadline, supervision::Witness::capture(&mut tx, boundary))
                    .await
                    .map_err(|_| MysqlProbeError::TimedOut)??,
            );
        }
        // No acknowledgement leaves the transaction unless COMMIT completes.
        timeout_at(deadline, tx.commit())
            .await
            .map_err(|_| uncertain_commit(owned))?
            .map_err(|_| uncertain_commit(owned))?;
        confirmed.head = prepared.head;
        confirmed.origin = origin;
        // The replay stays at the head it verified; the next operation
        // verifies this commit's rows as its delta.
        confirmed.replay = retained;
        connection.retain(&mut confirmed);
        Ok((prepared.stored, prepared.replayed))
    }

    async fn prepare_transaction(
        &self,
        tx: &mut Transaction<'_>,
        operation: Mutation<'_>,
        confirmed: &AuditHead,
        state: PrepareState<'_>,
    ) -> Result<PreparedWrite> {
        let PrepareState {
            origin,
            replay,
            workload_clock,
            proof_pending,
            deadline,
        } = state;
        let prior = origin.take();
        let control_guard = CONTROL_GUARD.try_with(|digest| *digest).ok();
        let verification_failure =
            |error| RequiredAuditVerificationFailed::tag(error, *proof_pending);
        let bound = binding(tx, LOCK_STATE, self.expected_binding())
            .await
            .map_err(verification_failure)?;
        self.require_retained_head(&bound.head, confirmed)
            .map_err(verification_failure)?;
        require_transactional_schema(tx)
            .await
            .map_err(verification_failure)?;
        if bound.tenant.is_none() && bound.namespace.is_none() {
            let supervised = match operation {
                Mutation::Initialize => false,
                Mutation::InitializeSupervised => true,
                _ => {
                    return Err(verification_failure(anyhow!(
                        "MySQL audit binding mismatch"
                    )));
                }
            };
            return self
                .prepare_bootstrap(tx, bound.head, confirmed, supervised)
                .await;
        }
        let (prefix, retained) = match replay.as_deref_mut() {
            Some(chain) => {
                let prefix = self
                    .resume_bound(tx, bound, confirmed, chain)
                    .await
                    .map_err(verification_failure)?;
                let origin = match prior {
                    Some(prior)
                        if prior
                            .retained(tx, prefix.boundary.as_ref())
                            .await
                            .map_err(verification_failure)? =>
                    {
                        Some(prior)
                    }
                    _ => None,
                };
                (prefix, origin)
            }
            None => {
                let (prefix, chain, origin) = self
                    .replay_bound_origin(tx, bound, prior, confirmed, None)
                    .await
                    .map_err(verification_failure)?;
                *replay = chain.map(Box::new);
                (prefix, origin)
            }
        };
        *origin = retained;
        let collision = control_guard
            .map(|digest| prefix.control_credential_presence(&digest))
            .transpose()
            .map_err(verification_failure)?
            .flatten();
        *proof_pending = false;
        if let Some(collision) = collision {
            return Err(ControlGuardRefused(collision).into());
        }
        let mut head = prefix.head;
        let (event, kind) = match operation {
            Mutation::Initialize => {
                let row = tx
                    .query_first::<Row, _>(FIRST_EVENT)
                    .await
                    .map_err(driver_error)?
                    .context("MySQL audit genesis missing")?;
                return Ok(PreparedWrite {
                    stored: Some(decode_event(row)?.stored),
                    head,
                    replayed: true,
                });
            }
            Mutation::InitializeSupervised => return Err(ControlFailure::Conflict.into()),
            Mutation::Append(event) => (event, AppendKind::Ordinary),
            Mutation::AppendIncarnation {
                operation_id,
                input,
                expected_revision,
            } => {
                let authority = prefix
                    .authority
                    .as_ref()
                    .context("MySQL Review incarnation requires an owned source")?;
                if let Some(previous) = event_by_id(tx, &operation_id.to_string()).await? {
                    // A lost acknowledgement: the same opening is still current.
                    ensure!(
                        authority.current_is(&input)
                            && expected_revision.checked_add(1) == Some(authority.revision())
                            && authority.incarnation_receipt().is_some_and(|receipt| {
                                receipt.seq == previous.seq && receipt.hash == previous.hash
                            }),
                        ControlFailure::Conflict
                    );
                    return Ok(PreparedWrite {
                        stored: Some(previous),
                        head,
                        replayed: true,
                    });
                }
                ensure!(
                    authority.revision() == expected_revision,
                    ControlFailure::Conflict
                );
                let event = authority.next_event(
                    operation_id,
                    &input,
                    &AuthorityReceiptV1 {
                        seq: head.seq,
                        hash: head.hash.clone(),
                    },
                )?;
                (
                    event,
                    AppendKind::OwnedIncarnation(Box::new(authority.clone())),
                )
            }
            Mutation::AppendBatch { events, receipts } => {
                let initial_seq = head.seq;
                for (event, payload) in events {
                    let stored = if let Some(previous) = event_by_id(tx, &event.id).await? {
                        ensure!(
                            serde_json::to_string(&previous.event)? == payload,
                            BatchConflict
                        );
                        previous
                    } else {
                        self.persist_event(
                            tx,
                            &mut head,
                            event,
                            payload,
                            PersistCapacity::Reserved(ReservedWrite::Ordinary),
                            None,
                        )
                        .await?
                    };
                    receipts.push(stored);
                }
                let replayed = head.seq == initial_seq;
                if !replayed {
                    self.confirm_pending_head(tx, &head, confirmed, origin)
                        .await
                        .map_err(|error| {
                            RequiredAuditVerificationFailed::tag(error, self.owned_source.is_some())
                        })?;
                }
                return Ok(PreparedWrite {
                    stored: None,
                    head,
                    replayed,
                });
            }
            Mutation::AppendControl {
                event,
                retirement_resume,
            } => (event, AppendKind::ControlDelivery { retirement_resume }),
            Mutation::Decide {
                request,
                hash,
                proposed,
            } => {
                let existing = decision::lookup(tx, request, &hash).await?;
                let (None, Some((proposal, jev))) = (&existing, proposed) else {
                    return Ok(PreparedWrite {
                        replayed: existing.is_some(),
                        stored: existing,
                        head,
                    });
                };
                let event = decision_codec::build_event(request, &hash, proposal, jev)?;
                (event, AppendKind::Decision { request, hash })
            }
            Mutation::Admit {
                admission,
                input_hash,
                proposal,
            } => {
                ensure!(
                    prefix.boundary.is_none(),
                    ControlFailure::SupervisionInactive
                );
                let existing =
                    worker::lookup(tx, &admission.operation_id, "admit", &input_hash).await?;
                let (None, Some(proposal)) = (&existing, proposal) else {
                    return Ok(PreparedWrite {
                        replayed: existing.is_some(),
                        stored: existing,
                        head,
                    });
                };
                let record = worker::prepare(tx, admission, proposal, &self.namespace).await?;
                ensure!(
                    record.input_hash == input_hash,
                    "MySQL worker admission input differs"
                );
                let event = worker::event(&record)?;
                (event, AppendKind::Worker(Box::new(record)))
            }
            Mutation::AdmitSupervised {
                input,
                input_hash,
                proposal,
            } => {
                ensure!(prefix.boundary.is_some(), ControlFailure::MigrationRequired);
                let existing = worker::lookup(
                    tx,
                    input.operation_id(),
                    supervision_admission::ACTION,
                    &input_hash,
                )
                .await?;
                let (None, Some(proposal)) = (&existing, proposal) else {
                    return Ok(PreparedWrite {
                        replayed: existing.is_some(),
                        stored: existing,
                        head,
                    });
                };
                ensure!(origin.is_some(), ControlFailure::SupervisionInactive);
                let supervision_admission::Input::Admission(request) = &input else {
                    return Err(ControlFailure::InvalidRequest.into());
                };
                let worker =
                    worker::prepare(tx, &request.admission, proposal, &self.namespace).await?;
                let record = supervision_admission::Record::new(input, Some(worker));
                let (_, worker) = record.admission()?;
                let event = supervision_admission::event(
                    &record,
                    worker
                        .worker
                        .as_ref()
                        .map(|worker| worker.launch.session_id.as_str()),
                )?;
                (event, AppendKind::SupervisedAdmission(Box::new(record)))
            }
            Mutation::ChangeWorker {
                request,
                input_hash,
            } => {
                ensure!(
                    prefix.boundary.is_none(),
                    ControlFailure::SupervisionInactive
                );
                if let Some(stored) = worker::lookup(
                    tx,
                    &request.operation_id,
                    worker_transition::action(request),
                    input_hash,
                )
                .await?
                {
                    return Ok(PreparedWrite {
                        stored: Some(stored),
                        head,
                        replayed: true,
                    });
                }
                let previous = worker::load(tx, &request.worker_id).await?;
                let record = worker_transition::build_record(previous, request, input_hash.into())?;
                let event = worker::event(&record)?;
                (event, AppendKind::Worker(Box::new(record)))
            }
            Mutation::Workload(change) => {
                let verified = prefix
                    .workload
                    .ok_or(WorkloadFailureV1::MigrationRequired)?;
                let clock = verified.capture_control_time()?;
                if let Some(stored) = verified.replay(tx, &change).await? {
                    *workload_clock = Some(clock);
                    return Ok(PreparedWrite {
                        stored: Some(stored),
                        head,
                        replayed: true,
                    });
                }
                let next = head.seq.checked_add(1).context("audit sequence overflow")?;
                let planned = match &change {
                    WorkloadChange::Issue { input } => {
                        workload::validate_issue_worker(tx, &change, next).await?;
                        let (event, planned) = verified.plan_issue(&clock, input, next)?;
                        (event, AppendKind::IssueWorkload(Box::new(planned)))
                    }
                    WorkloadChange::Revoke { input } => {
                        let (event, planned) = verified.plan_revocation(&clock, input, next)?;
                        (event, AppendKind::RevokeWorkload(Box::new(planned)))
                    }
                };
                *workload_clock = Some(clock);
                planned
            }
            Mutation::OwnedHumanProfile {
                expected_revision,
                principal,
                transient,
                request_id,
                out,
            } => {
                let Some(identity) = &prefix.identity else {
                    *out = Some(HumanProfileSnapshotV1 {
                        account: None,
                        memberships: vec![],
                        authorization_revision: None,
                        human_rights_marker: false,
                        native_event_content: false,
                    });
                    return Ok(PreparedWrite {
                        stored: None,
                        head,
                        replayed: false,
                    });
                };
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let snapshot = projection.human_profile_snapshot(principal)?;
                let has_account = snapshot.account.is_some();
                *out = Some(snapshot);
                if !has_account {
                    return Ok(PreparedWrite {
                        stored: None,
                        head,
                        replayed: false,
                    });
                }
                let (req_id, event) =
                    build_human_read_event(projection, principal, None, "identity", 1, transient)?;
                *request_id = req_id;
                (event, AppendKind::HumanRead(principal.key()?))
            }
            Mutation::OwnedHumanResources {
                expected_revision,
                scope,
                after,
                window,
                transient,
                request_id,
                evaluated_at,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                *evaluated_at = window.evaluation_time();
                let (current, items, position, has_more) = projection.human_resources_page(
                    scope,
                    &self.tenant,
                    after,
                    window,
                    transient,
                )?;
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    "resources",
                    items.len(),
                    transient,
                )?;
                *request_id = req_id;
                *out = Some((items, position, has_more));
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
            Mutation::OwnedHumanEvents {
                expected_revision,
                scope,
                filter,
                after,
                upper,
                limit,
                transient,
                request_id,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let current = projection.revalidate_scope(scope, &self.tenant)?;
                projection.check_event_filter(&current, filter)?;
                let upper = upper.unwrap_or(head.seq);
                ensure!(upper >= after, IdentityFailureV1::InvalidRequest);
                const OWNED_EVENT_BATCH: usize = 128;
                let scan_deadline = owned_events_scan_deadline(deadline);
                let mut items = Vec::new();
                let mut position = after;
                let mut bytes = 0usize;
                let mut has_more = false;
                if let Some(event_id) = &filter.event_id {
                    let rows: Vec<Row> = tx
                        .exec(
                            "SELECT seq,event_id,received_at,prev_hash,hash,payload \
                             FROM ai_guard_audit_event \
                             WHERE seq>? AND seq<=? AND event_id=? ORDER BY seq ASC LIMIT 2",
                            (after, upper, event_id.as_str()),
                        )
                        .await
                        .map_err(driver_error)?;
                    for row in rows {
                        let stored = decode_event(row)?.stored;
                        let Some(resource) = projection.authorized_event_resource(
                            &current,
                            &stored.event,
                            filter,
                        )?
                        else {
                            continue;
                        };
                        if items.len() == limit {
                            has_more = true;
                            break;
                        }
                        let event = stored.event;
                        let resource_display_name =
                            Some(crate::identity::format_resource_display_name(&resource));
                        let data_workspace_id = event
                            .data
                            .get("data_workspace_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        let data_workspace_slug = event
                            .data
                            .get("data_workspace_slug")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned);
                        let item = HumanEventItemV1 {
                            metadata: HumanEventMetadataV1 {
                                id: event.id,
                                timestamp: event.timestamp,
                                received_at: stored.received_at,
                                kind: event.kind,
                                source: safe_source(&event.source),
                                provenance: event.provenance,
                                coverage: event.coverage,
                                resource,
                                actor_display_name: None,
                                resource_display_name,
                                data_workspace_id,
                                data_workspace_slug,
                                decision: event.decision.as_ref().map(|d| d.outcome.clone()),
                            },
                            content: None,
                        };
                        let item: HumanEventItemV1 =
                            serde_json::from_value(transient.value(&serde_json::to_value(&item)?))?;
                        let size = serde_json::to_vec(&item)?.len();
                        if bytes.checked_add(size).is_none_or(|total| {
                            total > HUMAN_MAX_PAGE_BYTES - HUMAN_PAGE_ENVELOPE_RESERVE
                        }) {
                            ensure!(
                                !items.is_empty(),
                                "authorized event exceeds page byte limit"
                            );
                            has_more = true;
                            break;
                        }
                        bytes += size;
                        items.push(item);
                        position = stored.seq;
                    }
                } else {
                    let mut cursor = after;
                    'scan: while cursor < upper {
                        if Instant::now() >= scan_deadline {
                            if !items.is_empty() || cursor > after {
                                position = cursor;
                                has_more = true;
                                break;
                            }
                            return Err(OwnedHumanScanBudgetExceeded.into());
                        }
                        let rows: Vec<Row> = tx
                            .exec(
                                "SELECT seq,event_id,received_at,prev_hash,hash,payload \
                                 FROM ai_guard_audit_event \
                                 WHERE seq>? AND seq<=? ORDER BY seq ASC LIMIT ?",
                                (cursor, upper, OWNED_EVENT_BATCH as u64),
                            )
                            .await
                            .map_err(driver_error)?;
                        if rows.is_empty() {
                            break;
                        }
                        let full_batch = rows.len() == OWNED_EVENT_BATCH;
                        for row in rows {
                            let stored = decode_event(row)?.stored;
                            cursor = stored.seq;
                            let Some(resource) = projection.authorized_event_resource(
                                &current,
                                &stored.event,
                                filter,
                            )?
                            else {
                                continue;
                            };
                            if items.len() == limit {
                                has_more = true;
                                break 'scan;
                            }
                            let event = stored.event;
                            let resource_display_name =
                                Some(crate::identity::format_resource_display_name(&resource));
                            let data_workspace_id = event
                                .data
                                .get("data_workspace_id")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned);
                            let data_workspace_slug = event
                                .data
                                .get("data_workspace_slug")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned);
                            let item = HumanEventItemV1 {
                                metadata: HumanEventMetadataV1 {
                                    id: event.id,
                                    timestamp: event.timestamp,
                                    received_at: stored.received_at,
                                    kind: event.kind,
                                    source: safe_source(&event.source),
                                    provenance: event.provenance,
                                    coverage: event.coverage,
                                    resource,
                                    actor_display_name: None,
                                    resource_display_name,
                                    data_workspace_id,
                                    data_workspace_slug,
                                    decision: event.decision.as_ref().map(|d| d.outcome.clone()),
                                },
                                content: None,
                            };
                            let item: HumanEventItemV1 = serde_json::from_value(
                                transient.value(&serde_json::to_value(&item)?),
                            )?;
                            let size = serde_json::to_vec(&item)?.len();
                            if bytes.checked_add(size).is_none_or(|total| {
                                total > HUMAN_MAX_PAGE_BYTES - HUMAN_PAGE_ENVELOPE_RESERVE
                            }) {
                                ensure!(
                                    !items.is_empty(),
                                    "authorized event exceeds page byte limit"
                                );
                                has_more = true;
                                break 'scan;
                            }
                            bytes += size;
                            items.push(item);
                            position = stored.seq;
                        }
                        if !full_batch {
                            break;
                        }
                    }
                }
                let action = if filter.event_id.is_some() {
                    "event"
                } else {
                    "events"
                };
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    action,
                    items.len(),
                    transient,
                )?;
                let after_event = if has_more { position } else { upper };
                *request_id = req_id;
                *out = Some((items, after_event, upper, has_more));
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
            Mutation::OwnedHumanConfigurationFacts {
                expected_revision,
                scope,
                transient,
                request_id,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let current = projection.revalidate_scope(scope, &self.tenant)?;
                if current.mode() != ContextModeV1::Administration
                    || !current.has_capability(HumanCapabilityV1::ReadConfiguration)
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                let mut runtime_kinds: BTreeSet<String> = BTreeSet::new();
                if let Some(brokers) = &prefix.broker_registry
                    && let Ok(page) = brokers.page("", 100)
                {
                    for broker in page {
                        for auth in broker.broker.authorities {
                            if let Ok(Value::String(kind)) = serde_json::to_value(auth.runtime_kind)
                            {
                                runtime_kinds.insert(kind);
                            }
                        }
                    }
                }
                let store_format: i64 = self
                    .owned_source
                    .as_ref()
                    .map(|src| i64::from(src.version()))
                    .unwrap_or(15);
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    "configuration",
                    1,
                    transient,
                )?;
                *request_id = req_id;
                *out = Some((store_format, true, runtime_kinds.into_iter().collect()));
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
            Mutation::OwnedHumanIntegrity {
                expected_revision,
                scope,
                transient,
                request_id,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let current = projection.revalidate_scope(scope, &self.tenant)?;
                if current.mode() != ContextModeV1::Administration
                    || !current.has_capability(HumanCapabilityV1::ReadConfiguration)
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                let event_count = u64::try_from(head.seq).unwrap_or(0);
                let integrity = Integrity {
                    valid: true,
                    event_count,
                    head_hash: head.hash.clone(),
                    error: None,
                };
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    "integrity",
                    1,
                    transient,
                )?;
                *request_id = req_id;
                *out = Some((integrity, head.seq));
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
            Mutation::OwnedHumanQuota {
                expected_revision,
                scope,
                policy,
                transient,
                request_id,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let current = projection.revalidate_scope(scope, &self.tenant)?;
                if current.mode() != ContextModeV1::Administration
                    || !current.has_capability(HumanCapabilityV1::ReadWorkerRegistry)
                {
                    return Err(IdentityFailureV1::PermissionDenied.into());
                }
                let usage = worker::usage(tx, policy).await?;
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    "quota",
                    1,
                    transient,
                )?;
                *request_id = req_id;
                *out = Some(usage);
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
            Mutation::OwnedHumanSummary {
                expected_revision,
                scope,
                window,
                policy,
                transient,
                request_id,
                out,
            } => {
                let identity = prefix
                    .identity
                    .as_ref()
                    .ok_or(IdentityFailureV1::ContextRevoked)?;
                let projection = identity.projection();
                ensure!(
                    projection.revision() == expected_revision,
                    HumanDiscoveryStale
                );
                let current = projection.revalidate_scope(scope, &self.tenant)?;
                let administration = current.mode() == ContextModeV1::Administration;
                let has = |cap| current.has_capability(cap);
                let metadata = has(HumanCapabilityV1::ReadMetadata)
                    || (administration && has(HumanCapabilityV1::ReadTenantMetadata));
                let workers = administration && has(HumanCapabilityV1::ReadWorkerRegistry);
                let brokers = administration && has(HumanCapabilityV1::ReadBrokerRegistry);
                let members = administration && has(HumanCapabilityV1::ReadMemberships);
                let now = Utc::now();
                let evaluated_at = crate::broker_registry::format_time(now);
                let from = window
                    .duration()
                    .map(|span| crate::broker_registry::format_time(now - span));

                let resources_sec = if metadata {
                    let window_reg = crate::identity::RegistryWindow {
                        limit: HUMAN_MAX_PAGE_ITEMS,
                        search: None,
                    };
                    let (_, items, _, _) = projection.human_resources_page(
                        &current,
                        &self.tenant,
                        "",
                        window_reg,
                        transient,
                    )?;
                    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
                    for item in items {
                        if let Ok(Value::String(label)) = serde_json::to_value(item.resource.kind) {
                            *counts.entry(label).or_insert(0) += 1;
                        }
                    }
                    let by_kind: SummaryCountsV1 = counts
                        .into_iter()
                        .map(|(k, v)| (k, v.to_string()))
                        .collect();
                    SummarySectionV1::Ready {
                        coverage: SummaryCoverageV1::AuthorizedSelection,
                        data: SummaryResourcesV1 { by_kind },
                    }
                } else {
                    SummarySectionV1::NotGranted
                };

                let brokers_sec = if !brokers {
                    SummarySectionV1::NotGranted
                } else if let Some(reg) = &prefix.broker_registry {
                    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
                    if let Ok(page) = reg.page("", 100) {
                        for b in page {
                            if let Ok(Value::String(label)) = serde_json::to_value(b.state) {
                                *counts.entry(label).or_insert(0) += 1;
                            }
                        }
                    }
                    let by_state: SummaryCountsV1 = counts
                        .into_iter()
                        .map(|(k, v)| (k, v.to_string()))
                        .collect();
                    SummarySectionV1::Ready {
                        coverage: SummaryCoverageV1::CompleteRegistry,
                        data: SummaryBrokersV1 { by_state },
                    }
                } else {
                    SummarySectionV1::Unavailable {
                        code: SummaryUnavailableV1::ProfileUnavailable,
                    }
                };

                let quota_sec = if !workers {
                    SummarySectionV1::NotGranted
                } else {
                    let usage = worker::usage(tx, policy).await?;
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
                };

                let sections = SummarySectionsV1 {
                    resources: resources_sec,
                    decisions: if metadata {
                        SummarySectionV1::Unavailable {
                            code: SummaryUnavailableV1::ProfileUnavailable,
                        }
                    } else {
                        SummarySectionV1::NotGranted
                    },
                    workers: if workers {
                        SummarySectionV1::Unavailable {
                            code: SummaryUnavailableV1::ProfileUnavailable,
                        }
                    } else {
                        SummarySectionV1::NotGranted
                    },
                    brokers: brokers_sec,
                    quota: quota_sec,
                    usage: if workers {
                        SummarySectionV1::Unavailable {
                            code: SummaryUnavailableV1::ProfileUnavailable,
                        }
                    } else {
                        SummarySectionV1::NotGranted
                    },
                    attention: if workers || brokers {
                        SummarySectionV1::Unavailable {
                            code: SummaryUnavailableV1::ProfileUnavailable,
                        }
                    } else {
                        SummarySectionV1::NotGranted
                    },
                    memberships: if members {
                        SummarySectionV1::Unavailable {
                            code: SummaryUnavailableV1::ProfileUnavailable,
                        }
                    } else {
                        SummarySectionV1::NotGranted
                    },
                };
                let ready = [
                    matches!(sections.resources, SummarySectionV1::Ready { .. }),
                    matches!(sections.brokers, SummarySectionV1::Ready { .. }),
                    matches!(sections.quota, SummarySectionV1::Ready { .. }),
                ]
                .into_iter()
                .filter(|r| *r)
                .count();
                let (req_id, event) = build_human_read_event(
                    projection,
                    current.principal(),
                    Some(&current),
                    "summary",
                    ready,
                    transient,
                )?;
                *request_id = req_id;
                *out = Some((current.mode(), evaluated_at, from, sections));
                (event, AppendKind::HumanRead(current.principal().key()?))
            }
        };
        let original = matches!(
            &kind,
            AppendKind::IssueWorkload(_)
                | AppendKind::RevokeWorkload(_)
                | AppendKind::OwnedIncarnation(_)
                | AppendKind::HumanRead(_)
        )
        .then(|| serde_json::to_value(&event))
        .transpose()?;
        let (event, payload) = prepare_event(&self.redactor, event)
            .map_err(|_| anyhow!("invalid MySQL audit event"))?;
        if let Some(original) = original {
            let unchanged = serde_json::to_value(&event)? == original;
            if matches!(
                &kind,
                AppendKind::OwnedIncarnation(_) | AppendKind::HumanRead(_)
            ) {
                ensure!(
                    unchanged,
                    "MySQL owned control event would change under redaction"
                );
            } else {
                workload_valid(unchanged)?;
            }
        }
        let (decision_key, capacity_class) = match &kind {
            AppendKind::Ordinary => {
                decision::require_ordinary(&event.kind)?;
                (None, PersistCapacity::Reserved(ReservedWrite::Ordinary))
            }
            AppendKind::ControlDelivery { retirement_resume } => {
                ensure!(
                    control_delivery_kind(&event.kind),
                    "control delivery kind changed during preparation"
                );
                if *retirement_resume {
                    retirement_resume_record(&event)?;
                }
                (None, PersistCapacity::Reserved(ReservedWrite::Control))
            }
            AppendKind::Decision { request, hash } => {
                let expected = decision::DecisionKey::from_request(request, hash);
                ensure!(
                    decision::DecisionKey::from_event(&event)? == expected,
                    DecisionFailure::InvalidRequest
                );
                (
                    Some(expected),
                    PersistCapacity::Reserved(ReservedWrite::Control),
                )
            }
            AppendKind::Worker(record) => {
                worker::require_prepared_event(&event, record, &self.redactor)?;
                (None, PersistCapacity::Reserved(ReservedWrite::Control))
            }
            AppendKind::SupervisedAdmission(record) => {
                supervision_admission::require_prepared(&event, record, &self.redactor)?;
                (None, PersistCapacity::Reserved(ReservedWrite::Control))
            }
            AppendKind::IssueWorkload(_) => {
                (None, PersistCapacity::Reserved(ReservedWrite::Control))
            }
            AppendKind::RevokeWorkload(_) => (
                None,
                PersistCapacity::Reserved(ReservedWrite::IdentityMaintenance),
            ),
            AppendKind::OwnedIncarnation(_) => {
                ensure!(
                    owned_mysql_authority::is_incarnation(&event.kind),
                    "MySQL Review incarnation kind changed during preparation"
                );
                (None, PersistCapacity::Reserved(ReservedWrite::Control))
            }
            AppendKind::HumanRead(principal_key) => {
                ensure!(
                    event.kind == "control.identity.access",
                    "MySQL human read audit kind changed during preparation"
                );
                (
                    None,
                    PersistCapacity::HumanRead {
                        principal_key: principal_key.as_str(),
                        usage: &prefix.human_reads,
                    },
                )
            }
        };
        if let Some(previous) = event_by_id(tx, &event.id).await? {
            ensure!(
                serde_json::to_string(&previous.event)? == payload,
                "event id conflict"
            );
            return Ok(PreparedWrite {
                stored: Some(previous),
                head,
                replayed: true,
            });
        }
        let received_at = workload_clock
            .as_mut()
            .map(workload::ControlClock::append_time)
            .transpose()?;
        let stored = self
            .persist_event(tx, &mut head, event, payload, capacity_class, received_at)
            .await?;
        if let Some(key) = decision_key {
            key.persist(tx, head.seq).await?;
        }
        match &kind {
            AppendKind::Worker(record) => worker::persist(tx, record, head.seq).await?,
            AppendKind::SupervisedAdmission(record) => {
                worker::persist_supervised(tx, record, &stored).await?;
            }
            AppendKind::IssueWorkload(issue) => {
                issue.persist(tx, stored.seq).await?;
            }
            AppendKind::RevokeWorkload(revocation) => {
                revocation.persist(tx, stored.seq).await?;
            }
            AppendKind::OwnedIncarnation(before) => {
                let mut after = before.as_ref().clone();
                after.observe(&stored)?;
                owned_authority::persist(tx, before, &after).await?;
            }
            _ => {}
        }
        self.confirm_pending_head(tx, &head, confirmed, origin)
            .await
            .map_err(|error| {
                RequiredAuditVerificationFailed::tag(error, self.owned_source.is_some())
            })?;
        Ok(PreparedWrite {
            stored: Some(stored),
            head,
            replayed: false,
        })
    }

    async fn confirm_pending_head(
        &self,
        tx: &mut Transaction<'_>,
        head: &AuditHead,
        confirmed: &AuditHead,
        origin: &mut Option<supervision::Witness>,
    ) -> Result<()> {
        tx.exec_drop(
            "UPDATE ai_guard_audit_state SET head_seq=?,head_hash=?,payload_bytes=? WHERE singleton=1",
            (head.seq, &head.hash, head.payload_bytes),
        )
        .await
        .map_err(driver_error)?;
        let persisted = binding(tx, STATE, self.expected_binding()).await?;
        if self.owned_source.is_some() {
            // Owned delta path: this transaction appended exactly these rows
            // after a verified head; the next operation verifies them.
            let last = tx
                .query_first::<Option<i64>, _>("SELECT MAX(seq) FROM ai_guard_audit_event")
                .await
                .map_err(driver_error)?
                .flatten();
            ensure!(
                persisted.head == *head && last == Some(head.seq),
                "MySQL audit persistence differs from prepared event"
            );
            return Ok(());
        }
        let prior = origin.take();
        let (durable, retained) = self
            .verify_bound_origin(tx, persisted, prior, confirmed, None)
            .await?;
        ensure!(
            &durable.head == head,
            "MySQL audit persistence differs from prepared event"
        );
        *origin = retained;
        Ok(())
    }

    async fn prepare_bootstrap(
        &self,
        tx: &mut Transaction<'_>,
        mut head: AuditHead,
        confirmed: &AuditHead,
        supervised: bool,
    ) -> Result<PreparedWrite> {
        ensure!(
            confirmed.seq == 0,
            "MySQL audit does not extend its confirmed prefix"
        );
        ensure!(
            head == AuditHead::empty(),
            "MySQL initialization requires the unbound schema"
        );
        ensure!(
            tx.query_first::<Row, _>("SELECT seq FROM ai_guard_audit_event LIMIT 1")
                .await
                .map_err(driver_error)?
                .is_none(),
            "MySQL initialization requires an empty audit"
        );
        ensure!(
            tx.query_first::<i64, _>("SELECT event_seq FROM ai_guard_audit_decision LIMIT 1")
                .await
                .map_err(driver_error)?
                .is_none(),
            "MySQL initialization requires an empty decision index"
        );
        worker::require_empty(tx).await?;
        ensure!(
            supervision::metadata(tx).await?.is_none(),
            "MySQL initialization requires empty supervision metadata"
        );
        let mut event = Event::new(GENESIS);
        event.source = "mysql-storage".into();
        event.data = self.genesis_data();
        let (event, payload) = prepare_event(&self.redactor, event)
            .map_err(|_| anyhow!("invalid MySQL audit genesis"))?;
        self.require_genesis(&event)?;
        let genesis = self
            .persist_event(
                tx,
                &mut head,
                event,
                payload,
                PersistCapacity::Reserved(ReservedWrite::Control),
                None,
            )
            .await?;
        let stored = if supervised {
            let event = supervision_genesis::event(&self.namespace, genesis.seq, &genesis.hash)?;
            let original = event.data.clone();
            let (event, payload) = prepare_event(&self.redactor, event)
                .map_err(|_| anyhow!("invalid MySQL supervision genesis"))?;
            ensure!(event.data == original, ControlFailure::InvalidRequest);
            let boundary = self
                .persist_event(
                    tx,
                    &mut head,
                    event,
                    payload,
                    PersistCapacity::Reserved(ReservedWrite::Control),
                    None,
                )
                .await?;
            supervision::persist(tx, &boundary).await?;
            boundary
        } else {
            genesis
        };
        tx.exec_drop(
            "UPDATE ai_guard_audit_state SET tenant_id=?,namespace_id=?,head_seq=?,head_hash=?,payload_bytes=? WHERE singleton=1",
            (&self.tenant, &self.namespace, head.seq, &head.hash, head.payload_bytes),
        ).await.map_err(driver_error)?;
        let persisted = binding(tx, STATE, ExpectedAuditBinding::Legacy).await?;
        let durable = self.verify_bound(tx, persisted, confirmed, None).await?;
        ensure!(
            durable.head == head,
            "MySQL audit persistence differs from prepared event"
        );
        Ok(PreparedWrite {
            stored: Some(stored),
            head,
            replayed: false,
        })
    }

    async fn persist_event(
        &self,
        tx: &mut Transaction<'_>,
        head: &mut AuditHead,
        event: Event,
        payload: String,
        capacity_class: PersistCapacity<'_>,
        received_at: Option<DateTime<Utc>>,
    ) -> Result<StoredEvent> {
        ensure!(
            head.seq < self.max_events,
            "audit capacity exhausted; preserve audit and contact operator"
        );
        let received_at = received_at
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let next = head.extended(&received_at, &payload)?;
        let prev_hash = std::mem::replace(head, next).hash;
        let physical = AuditCapacityV1 {
            events: self.max_events as u64,
            bytes: PHYSICAL_BYTES,
        };
        let next_total = AuditCapacityV1 {
            events: u64::try_from(head.seq).context("invalid MySQL audit sequence")?,
            bytes: head.payload_bytes,
        };
        let cost = AuditCapacityV1 {
            events: 1,
            bytes: u64::try_from(payload.len()).context("invalid MySQL payload length")?,
        };
        match capacity_class {
            PersistCapacity::Reserved(class) => {
                self.capacity_policy
                    .admit_write(physical, next_total, class)?;
            }
            PersistCapacity::HumanRead {
                principal_key,
                usage,
            } => {
                let next_tenant = usage.tenant.checked_add(cost)?;
                let next_principal = usage.for_principal(principal_key).checked_add(cost)?;
                self.capacity_policy.admit_human_read(
                    physical,
                    next_total,
                    next_tenant,
                    next_principal,
                )?;
            }
        }
        tx.exec_drop("INSERT INTO ai_guard_audit_event (seq,event_id,received_at,prev_hash,hash,payload) VALUES (?,?,?,?,?,?)",
                     (head.seq, &event.id, &received_at, &prev_hash, &head.hash, &payload)).await.map_err(driver_error)?;
        Ok(StoredEvent {
            seq: head.seq,
            received_at,
            prev_hash,
            hash: head.hash.clone(),
            event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_epoch_retains_only_verified_business_refusals() {
        for refusal in [
            anyhow::Error::new(ControlGuardRefused(ControlCollision::Human)),
            BatchConflict.into(),
            ControlFailure::NotFound.into(),
            DecisionFailure::Conflict.into(),
            WorkloadFailureV1::Unauthorized.into(),
            AuditCapacityFailureV1::OrdinaryWriteBudgetExhausted.into(),
        ] {
            assert!(is_verified_business_refusal(&refusal, false));
            assert!(!is_verified_business_refusal(&refusal, true));
            let failed_proof = RequiredAuditVerificationFailed::tag(refusal, true);
            assert!(!is_verified_business_refusal(&failed_proof, false));
        }

        for unknown in [
            anyhow::Error::new(MysqlProbeError::ServerRefused(1205))
                .context(ControlFailure::Conflict),
            MysqlProbeError::TransportUnavailable.into(),
            DecisionFailure::AmbiguousHistory.into(),
            WorkloadFailureV1::ClockRegression.into(),
            ControlFailure::MigrationRequired.into(),
            anyhow!("unclassified storage failure"),
            CommitUncertain.into(),
        ] {
            assert!(!is_verified_business_refusal(&unknown, false));
        }
    }

    #[test]
    fn owned_epoch_closes_on_a_sql_failure_anywhere_in_the_error_chain() {
        // Access, duplicate key, privilege, lock wait timeout and deadlock.
        for code in [1045, 1062, 1142, 1205, 1213] {
            let server = MysqlProbeError::ServerRefused(code);
            for error in [
                anyhow::Error::new(server).context(ControlFailure::Conflict),
                anyhow::Error::new(ControlFailure::Conflict).context(server),
                anyhow::Error::new(WorkloadFailureV1::Conflict)
                    .context(server)
                    .context("MySQL workload projection"),
                anyhow::Error::new(DecisionFailure::Conflict).context(CommitUncertain),
            ] {
                assert!(
                    !is_verified_business_refusal(&error, false),
                    "server code {code} must close the epoch"
                );
            }
        }
        for transport in [
            MysqlProbeError::TransportUnavailable,
            MysqlProbeError::TimedOut,
        ] {
            let error = anyhow::Error::new(BatchConflict).context(transport);
            assert!(!is_verified_business_refusal(&error, false));
        }
        let business = anyhow::Error::new(ControlFailure::Conflict).context("MySQL worker");
        assert!(is_verified_business_refusal(&business, false));
    }

    #[test]
    fn every_owned_failure_class_but_a_verified_refusal_closes_the_epoch() {
        use OwnedFailureClass::*;
        for (code, class) in [
            (1044, AccessDenied),
            (1045, AccessDenied),
            (1698, AccessDenied),
            (1142, PrivilegeRefused),
            (1143, PrivilegeRefused),
            (1227, PrivilegeRefused),
            (1370, PrivilegeRefused),
            (1062, DuplicateKey),
            (1586, DuplicateKey),
            (1205, LockWaitTimeout),
            (1213, Deadlock),
            (1146, OtherServerCode),
            (3024, OtherServerCode),
        ] {
            assert_eq!(owned_server_code_class(code), class, "server code {code}");
            let error = anyhow::Error::new(ControlFailure::Conflict)
                .context(MysqlProbeError::ServerRefused(code));
            assert_eq!(classify_owned_failure(&error, false), class);
            assert!(!is_verified_business_refusal(&error, false));
        }
        let conflict = || anyhow::Error::new(ControlFailure::Conflict);
        for (error, pending, class) in [
            (conflict(), false, BusinessRefusal),
            (conflict(), true, ProofPending),
            (
                RequiredAuditVerificationFailed::tag(conflict(), true),
                false,
                VerificationFailed,
            ),
            (
                conflict().context(super::CommitUncertain),
                false,
                CommitUncertain,
            ),
            (
                conflict().context(MysqlProbeError::TransportUnavailable),
                false,
                Transport,
            ),
            (
                anyhow::Error::new(MysqlProbeError::TimedOut),
                false,
                Transport,
            ),
            (anyhow!("unclassified storage failure"), false, Unclassified),
        ] {
            assert_eq!(classify_owned_failure(&error, pending), class);
            assert_eq!(
                is_verified_business_refusal(&error, pending),
                class == BusinessRefusal
            );
        }
    }

    #[test]
    fn the_owned_binding_refuses_any_swapped_target_or_identity() -> Result<()> {
        use crate::human_authority::{
            HumanAuthorityMarkerReceiptV1, HumanMysqlSourceDescriptorV1, MysqlSourceBindingV1,
        };
        let namespace = Uuid::from_u128(1);
        let request = MysqlOwnedPreparationRequest {
            tenant_id: "tenant-a",
            namespace_id: namespace,
            schema_version: 15,
            server_uuid: Uuid::from_u128(2),
            operation_id: Uuid::from_u128(3),
            installation_id: Uuid::from_u128(4),
            source_id: Uuid::from_u128(5),
        };
        let store = MysqlAuditStore::new(
            MysqlEndpoint {
                host: "db.internal",
                port: 3306,
                database: "tenant_a",
                username: "gateway_a",
            },
            MysqlCredentials {
                password: "fixture-password",
                ca_pem: b"-----BEGIN CERTIFICATE-----\n",
                client_identity: None,
            },
            "tenant-a",
            namespace,
            Redactor::new(Vec::new()),
            100,
        )?
        .with_owned_source(request)?;
        let exact = HumanMysqlSourceDescriptorV1 {
            source_id: Uuid::from_u128(5),
            installation_id: Uuid::from_u128(4),
            durable_namespace_id: namespace,
            tenant_id: "tenant-a".into(),
            storage_binding: MysqlSourceBindingV1 {
                server_uuid: Uuid::from_u128(2),
                schema: "tenant_a".into(),
                host: "DB.internal".into(),
                port: 3306,
            },
            required_format: 15,
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: 2,
                hash: "a".repeat(64),
            },
        };
        store.require_owned_binding(&exact)?;
        for change in 0..9 {
            let mut descriptor = exact.clone();
            match change {
                0 => descriptor.storage_binding.host = "db2.internal".into(),
                1 => descriptor.storage_binding.port = 3307,
                2 => descriptor.storage_binding.schema = "tenant_b".into(),
                3 => descriptor.storage_binding.server_uuid = Uuid::from_u128(9),
                4 => descriptor.required_format = 14,
                5 => descriptor.source_id = Uuid::from_u128(6),
                6 => descriptor.installation_id = Uuid::from_u128(7),
                7 => descriptor.durable_namespace_id = Uuid::from_u128(8),
                _ => descriptor.tenant_id = "tenant-b".into(),
            }
            assert!(
                store.require_owned_binding(&descriptor).is_err(),
                "change {change} must be refused"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_owned_startup_leaves_the_store_closed_without_retrying() -> Result<()> {
        let namespace = Uuid::from_u128(1);
        let store = MysqlAuditStore::new(
            MysqlEndpoint {
                host: "127.0.0.1",
                port: 1,
                database: "audit_a",
                username: "fixture_writer",
            },
            MysqlCredentials {
                password: "fixture-password",
                ca_pem: b"-----BEGIN CERTIFICATE-----\n",
                client_identity: None,
            },
            "tenant_a",
            namespace,
            Redactor::new(Vec::new()),
            100,
        )?
        .with_owned_source(MysqlOwnedPreparationRequest {
            tenant_id: "tenant_a",
            namespace_id: namespace,
            schema_version: 14,
            server_uuid: Uuid::from_u128(2),
            operation_id: Uuid::from_u128(3),
            installation_id: Uuid::from_u128(4),
            source_id: Uuid::from_u128(5),
        })?;
        // The first startup attempt reaches the closed port and fails.
        let failed = store
            .verify_control_projections()
            .await
            .err()
            .context("startup unexpectedly succeeded")?;
        assert!(failed.is::<RequiredAuditVerificationFailed>());
        assert!(matches!(
            &store.confirmed.lock().await.connection,
            ConnectionState::Unavailable
        ));
        // No later call, including a second startup, opens a new session.
        for error in [
            store.verify_control_projections().await.err(),
            store.head().await.err(),
            store.append(Event::new("qa.mysql.owned")).await.err(),
        ] {
            assert_eq!(
                error
                    .context("operation unexpectedly completed")?
                    .to_string(),
                "MySQL owned audit session is unavailable; restart and verify the source"
            );
        }
        Ok(())
    }

    #[test]
    fn owned_commit_uncertainty_requires_reopening_before_reconciliation() {
        let owned = uncertain_commit(true);
        assert!(owned.is::<CommitUncertain>());
        assert!(owned.is::<RequiredAuditVerificationFailed>());
        assert_eq!(
            owned.to_string(),
            "MySQL owned audit commit outcome is unknown; reopen and verify the source before reconciling the same operation"
        );

        let legacy = uncertain_commit(false);
        assert!(legacy.is::<CommitUncertain>());
        assert!(!legacy.is::<RequiredAuditVerificationFailed>());
        assert_eq!(legacy.to_string(), CommitUncertain.to_string());
    }

    #[tokio::test]
    async fn owned_audit_refuses_operations_before_startup_and_after_loss() -> Result<()> {
        let namespace = Uuid::from_u128(1);
        let store = MysqlAuditStore::new(
            MysqlEndpoint {
                host: "127.0.0.1",
                port: 1,
                database: "audit_a",
                username: "fixture_writer",
            },
            MysqlCredentials {
                password: "fixture-password",
                ca_pem: b"-----BEGIN CERTIFICATE-----\n",
                client_identity: None,
            },
            "tenant_a",
            namespace,
            Redactor::new(Vec::new()),
            100,
        )?
        .with_owned_source(MysqlOwnedPreparationRequest {
            tenant_id: "tenant_a",
            namespace_id: namespace,
            schema_version: 15,
            server_uuid: Uuid::from_u128(2),
            operation_id: Uuid::from_u128(3),
            installation_id: Uuid::from_u128(4),
            source_id: Uuid::from_u128(5),
        })?;

        for error in [
            store.verify().await.err(),
            store.append(Event::new("qa.mysql.owned")).await.err(),
        ] {
            assert_eq!(
                error
                    .context("operation unexpectedly completed")?
                    .to_string(),
                "MySQL owned source has not completed startup verification"
            );
        }
        // An operation queued behind a held session is refused retryably,
        // before any SQL and without touching the session or its epoch.
        let held = store.confirmed.lock().await;
        let busy = store
            .lock_confirmed_within(Duration::from_millis(20))
            .await
            .err()
            .context("a held session must refuse the queued operation")?;
        assert!(busy.is::<OwnedStoreBusy>());
        assert!(!busy.is::<RequiredAuditVerificationFailed>());
        assert!(matches!(&held.connection, ConnectionState::Pending));
        drop(held);
        drop(
            store
                .lock_confirmed_within(Duration::from_millis(20))
                .await?,
        );

        let mut confirmed = store.confirmed.lock().await;
        assert!(matches!(&confirmed.connection, ConnectionState::Pending));
        // Exercise the closed state without needing a SQL session in this test.
        confirmed.connection = ConnectionState::Unavailable;
        drop(confirmed);

        for error in [
            store.verify_control_projections().await.err(),
            store.verify().await.err(),
            store.append(Event::new("qa.mysql.owned")).await.err(),
        ] {
            assert_eq!(
                error
                    .context("operation unexpectedly completed")?
                    .to_string(),
                "MySQL owned audit session is unavailable; restart and verify the source"
            );
        }
        Ok(())
    }

    #[test]
    fn audit_binding_keeps_the_selected_format_and_scope() -> Result<()> {
        let namespace = "00000000-0000-0000-0000-000000000001";
        let head = AuditHead {
            seq: 3,
            hash: "a".repeat(64),
            payload_bytes: 512,
        };
        let columns = |version, tenant: Option<&str>, namespace: Option<&str>| {
            (
                version,
                tenant.map(str::to_owned),
                namespace.map(str::to_owned),
                head.seq,
                head.hash.clone(),
                head.payload_bytes,
            )
        };
        let owned = |version| ExpectedAuditBinding::Owned {
            version,
            tenant: "tenant_a",
            namespace,
        };
        let owned_mismatch = "MySQL owned publication binding mismatch";
        for (required, expected, mismatch) in [
            (
                Some(1),
                ExpectedAuditBinding::Legacy,
                "unsupported MySQL audit schema version",
            ),
            (Some(14), owned(14), owned_mismatch),
            (Some(15), owned(15), owned_mismatch),
            (None, owned(1), owned_mismatch),
        ] {
            for version in [1, 14, 15, 16] {
                let result = Binding::from_columns(
                    columns(version, Some("tenant_a"), Some(namespace)),
                    expected,
                );
                assert_eq!(result.is_ok(), required == Some(version));
                match result {
                    Ok(binding) => assert_eq!(binding.head, head),
                    Err(error) => assert_eq!(error.to_string(), mismatch),
                }
            }
        }

        let initial = AuditHead::empty();
        let unbound = Binding::from_columns(
            (
                1,
                None,
                None,
                initial.seq,
                initial.hash.clone(),
                initial.payload_bytes,
            ),
            ExpectedAuditBinding::Legacy,
        )?;
        assert!(unbound.tenant.is_none() && unbound.namespace.is_none());
        assert_eq!(unbound.head, initial);

        for (tenant, namespace) in [
            (None, None),
            (Some("tenant_b"), Some(namespace)),
            (
                Some("tenant_a"),
                Some("00000000-0000-0000-0000-000000000002"),
            ),
        ] {
            let error = Binding::from_columns(columns(14, tenant, namespace), owned(14))
                .err()
                .expect("owned binding must match the configured scope");
            assert_eq!(error.to_string(), owned_mismatch);
        }
        Ok(())
    }

    #[test]
    fn audit_link_mismatch_preserves_the_verified_prefix_and_sequence() -> Result<()> {
        let head = AuditHead {
            seq: 1,
            hash: "a".repeat(64),
            payload_bytes: 128,
        };
        let received = "2026-11-25T00:00:01.000Z";
        let mut event = Event::new("qa.mysql.integrity");
        event.timestamp = "2026-11-25T00:00:00.000Z".into();
        let (event, payload) = prepare_event(&Redactor::new(Vec::new()), event)?;
        let next_hash = digest(2, received, &head.hash, &payload);

        for (sequence, previous, hash, reason) in [
            (
                2,
                "b".repeat(64),
                next_hash.clone(),
                "MySQL audit previous hash mismatch",
            ),
            (
                3,
                head.hash.clone(),
                next_hash,
                "MySQL audit chain mismatch",
            ),
            (
                2,
                head.hash.clone(),
                "c".repeat(64),
                "MySQL audit chain mismatch",
            ),
        ] {
            let row = decode_event_columns((
                sequence,
                event.id.clone(),
                received.into(),
                previous,
                hash,
                payload.clone(),
            ))?;
            let error = row
                .verify_next_head(head.clone())
                .expect_err("divergent audit link must be refused");
            let mismatch = error.downcast::<AuditChainMismatch>()?;
            assert_eq!(mismatch.prefix, head);
            assert_eq!(mismatch.sequence, sequence);
            assert_eq!(mismatch.to_string(), reason);
        }
        Ok(())
    }

    #[test]
    fn v11_owned_events_scan_deadline_precedes_outer_deadline_and_cutoff_retains_session() {
        let now = Instant::now();
        let outer = now + DEADLINE;
        let scan = owned_events_scan_deadline(outer);
        assert!(
            scan < outer,
            "inner scan deadline must strictly precede outer transaction deadline"
        );
        assert_eq!(outer.duration_since(scan), OWNED_EVENT_SCAN_MARGIN);

        // Scan budget exhaustion (without any SQL/transport timeout) is a
        // verified business refusal so rollback retains the owned session.
        let cutoff: anyhow::Error = OwnedHumanScanBudgetExceeded.into();
        assert_eq!(
            classify_owned_failure(&cutoff, false),
            OwnedFailureClass::BusinessRefusal
        );
        assert!(is_verified_business_refusal(&cutoff, false));
        assert!(!is_verified_business_refusal(&cutoff, true));
        // Genuine transport timeout STILL closes the epoch.
        let transport: anyhow::Error = MysqlProbeError::TimedOut.into();
        assert_eq!(
            classify_owned_failure(&transport, false),
            OwnedFailureClass::Transport
        );
    }

    #[test]
    fn v12_and_hardening26_human_read_usage_enforces_reserves_and_classifies_all_capacity_refusals()
    -> Result<()> {
        // Hardening #26: all AuditCapacityFailureV1 variants classify as BusinessRefusal
        // once proof_pending is false (and ProofPending while unverified).
        for variant in [
            AuditCapacityFailureV1::OrdinaryWriteBudgetExhausted,
            AuditCapacityFailureV1::HumanReadBudgetExhausted,
            AuditCapacityFailureV1::HumanReadDisabled,
            AuditCapacityFailureV1::WorkloadAuditBudgetExhausted,
            AuditCapacityFailureV1::WorkloadAuditDisabled,
        ] {
            let err: anyhow::Error = variant.into();
            assert_eq!(
                classify_owned_failure(&err, false),
                OwnedFailureClass::BusinessRefusal,
                "{variant:?} must not poison owned MySQL session"
            );
            assert_eq!(
                classify_owned_failure(&err, true),
                OwnedFailureClass::ProofPending,
                "{variant:?} before verification must stay ProofPending"
            );
        }

        // V12: HumanReadUsage tracks tenant and per-principal cumulative reads
        // and enforces human_reads_enabled(), human_principal, human_tenant,
        // and control_reserve + identity_reserve protection.
        let max_events = 16u64;
        let policy = AuditCapacityPolicyV1::resolved(max_events);
        // For max_events=16: human_tenant=8, human_principal=2, control_reserve=4, identity_reserve=2
        // => non-reserve ceiling = 10.
        let physical = AuditCapacityV1 {
            events: max_events,
            bytes: PHYSICAL_BYTES,
        };
        let principal_a = PrincipalRefV1::HumanLocal {
            installation_id: Uuid::new_v4().to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let principal_b = PrincipalRefV1::HumanLocal {
            installation_id: Uuid::new_v4().to_string(),
            account_id: Uuid::new_v4().to_string(),
        };
        let key_a = principal_a.key()?;
        let key_b = principal_b.key()?;

        let read_event = |principal: &PrincipalRefV1| -> Result<(Event, u64)> {
            let mut ev = Event::new("control.identity.access");
            ev.data = serde_json::to_value(HumanReadAuditV1 {
                version: 1,
                request_id: Uuid::new_v4().to_string(),
                principal: principal.clone(),
                membership_id: None,
                mode: None,
                membership_revision: None,
                authorization_revision: 1,
                action: "identity".into(),
                result_count: 1,
            })?;
            let bytes = serde_json::to_vec(&ev)?.len() as u64;
            Ok((ev, bytes))
        };

        let mut usage = HumanReadUsage::default();
        let mut total = AuditCapacityV1 {
            events: 4,
            bytes: 1024,
        };
        for _ in 0..2 {
            let (ev, bytes) = read_event(&principal_a)?;
            let cost = AuditCapacityV1 { events: 1, bytes };
            policy.admit_human_read(
                physical,
                total.checked_add(cost)?,
                usage.tenant.checked_add(cost)?,
                usage.for_principal(&key_a).checked_add(cost)?,
            )?;
            usage.observe(&ev, bytes)?;
            total = total.checked_add(cost)?;
        }
        // Third read by principal_a exceeds human_principal (2).
        let (_, bytes) = read_event(&principal_a)?;
        let cost = AuditCapacityV1 { events: 1, bytes };
        let err = policy
            .admit_human_read(
                physical,
                total.checked_add(cost)?,
                usage.tenant.checked_add(cost)?,
                usage.for_principal(&key_a).checked_add(cost)?,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AuditCapacityFailureV1>(),
            Some(&AuditCapacityFailureV1::HumanReadBudgetExhausted)
        );
        // Principal B can still read within its own share while total <= 10.
        policy.admit_human_read(
            physical,
            total.checked_add(cost)?,
            usage.tenant.checked_add(cost)?,
            usage.for_principal(&key_b).checked_add(cost)?,
        )?;
        // Once total reaches the non-reserve ceiling (10 = 16 - 4 - 2), even
        // a fresh principal is refused so control_reserve remains intact!
        let at_ceiling = AuditCapacityV1 {
            events: 10,
            bytes: total.bytes,
        };
        let err = policy
            .admit_human_read(
                physical,
                at_ceiling.checked_add(cost)?,
                usage.tenant.checked_add(cost)?,
                usage.for_principal(&key_b).checked_add(cost)?,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AuditCapacityFailureV1>(),
            Some(&AuditCapacityFailureV1::HumanReadBudgetExhausted)
        );
        // Meanwhile a Control write still fits inside control_reserve (11 <= 14)!
        policy.admit_write(
            physical,
            at_ceiling.checked_add(cost)?,
            ReservedWrite::Control,
        )?;

        // Tiny store with human_reads_enabled() == false fails closed with HumanReadDisabled.
        let tiny_policy = AuditCapacityPolicyV1::resolved(4);
        assert!(!tiny_policy.human_reads_enabled());
        let err = tiny_policy
            .admit_human_read(
                AuditCapacityV1 {
                    events: 4,
                    bytes: PHYSICAL_BYTES,
                },
                AuditCapacityV1 { events: 2, bytes },
                cost,
                cost,
            )
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<AuditCapacityFailureV1>(),
            Some(&AuditCapacityFailureV1::HumanReadDisabled)
        );
        Ok(())
    }
}
