//! E2 starts directly after the policy genesis on a newly created tenant.
use super::*;
use crate::broker_registry::{format_time, parse_time};

const KIND: &str = "control.egress_flow.genesis";
const CONTRACT: &str = "owned_egress_flow_v1";
const POLICY_KIND: &str = "control.egress_policy.genesis";
const EVENT_BYTES: usize = 16_384;

#[derive(Serialize)]
struct Genesis {
    version: u32,
    format: u32,
    feature_contract: &'static str,
    installation_id: Uuid,
    tenant_id: String,
    source_id: Uuid,
    namespace: Uuid,
    first_receipt: AuthorityReceiptV1,
    source_anchor: AuthorityReceiptV1,
    policy_genesis: AuthorityReceiptV1,
    previous_seq: i64,
    previous_hash: String,
    limits: Source16EgressLimitsV1,
}

impl Genesis {
    fn expected(
        db: &Connection,
        first: &AuthorityReceiptV1,
        limits: Source16EgressLimitsV1,
        authority: review_authority::AuthoritySnapshot,
    ) -> anyhow::Result<Self> {
        limits.validate()?;
        let (creation, initial) = read_creation(db)?.context("missing native tenant origin")?;
        anyhow::ensure!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))? == 16
                && &initial == first
                && creation.profile == FreshTenantProfile::Store16(limits)
                && authority.anchor.format == 16
                && authority.anchor.first_receipt.as_ref() == Some(first)
                && authority.anchor.installation_id == creation.installation_id
                && authority.anchor.tenant_id == creation.tenant_id
                && authority.anchor.source_id == creation.source_id,
            "E2 genesis differs from the initial tenant authority"
        );
        let policy_id = genesis_event_id(POLICY_KIND, 2, 14, None, None, Some(first))?;
        let (policy, projected_policy_limits) = db.query_row(
            "SELECT e.seq,e.received_at,e.prev_hash,e.hash,e.payload,m.limits_json
             FROM egress_policy_meta m JOIN events e ON e.seq=m.genesis_seq AND e.hash=m.genesis_hash
             WHERE m.singleton=1 AND m.version=1 AND e.id=?1 AND e.kind=?2
               AND length(CAST(e.payload AS BLOB))<=?3 AND length(CAST(m.limits_json AS BLOB))<=?3",
            params![policy_id.to_string(), POLICY_KIND, EVENT_BYTES as i64],
            |row| Ok((row_event(row)?, row.get::<_, String>(5)?)),
        )?;
        egress::marker(&policy.event)?;
        verify_native_event_bytes(db, &policy)?;
        let data = &policy.event.data;
        let policy_limits: egress::EgressStoreLimitsV1 =
            serde_json::from_value(data["limits"].clone())?;
        anyhow::ensure!(
            policy.event.kind == POLICY_KIND
                && policy.event.id == policy_id.to_string()
                && data["format"] == 16
                && projected_policy_limits == serde_json::to_string(&policy_limits)?
                && authority.anchor_receipt.seq.checked_add(1) == Some(policy.seq)
                && policy.prev_hash == authority.anchor_receipt.hash
                && data["first_receipt"] == serde_json::to_value(first)?
                && data["source_anchor"] == serde_json::to_value(&authority.anchor_receipt)?
                && data["previous_seq"] == authority.anchor_receipt.seq
                && data["previous_hash"] == policy.prev_hash
                && data["tenant_id"] == creation.tenant_id
                && data["source_id"] == creation.source_id.to_string()
                && data["namespace"] == authority.anchor.durable_namespace_id.to_string(),
            "E2 genesis differs from the initial tenant policy"
        );
        Ok(Self {
            version: 2,
            format: 16,
            feature_contract: CONTRACT,
            installation_id: creation.installation_id,
            tenant_id: creation.tenant_id,
            source_id: creation.source_id,
            namespace: authority.anchor.durable_namespace_id,
            first_receipt: initial,
            source_anchor: authority.anchor_receipt,
            previous_seq: policy.seq,
            previous_hash: policy.hash.clone(),
            policy_genesis: AuthorityReceiptV1 {
                seq: policy.seq,
                hash: policy.hash,
            },
            limits,
        })
    }

    fn event(&self, at: chrono::DateTime<chrono::Utc>) -> anyhow::Result<Event> {
        Ok(Event {
            id: genesis_event_id(KIND, 2, 15, None, None, Some(&self.first_receipt))?.to_string(),
            timestamp: format_time(at),
            kind: KIND.into(),
            source: "gateway".into(),
            provenance: "observed".into(),
            coverage: "native".into(),
            session_id: None,
            project_id: None,
            sandbox_id: None,
            agent_id: None,
            parent_agent_id: None,
            correlation_id: None,
            trace_id: None,
            command: None,
            decision: None,
            result: None,
            data: serde_json::to_value(self)?,
        })
    }
}

fn initial_authority(db: &Connection) -> anyhow::Result<review_authority::AuthoritySnapshot> {
    let authority = review_authority::replay(db)?;
    anyhow::ensure!(
        authority.incarnation_revision() == 0,
        "native E2 installation already has an Owner incarnation"
    );
    Ok(authority)
}

pub(super) fn initialize(
    store: &Store,
    tx: &Transaction<'_>,
    origin: &FreshTenantOrigin,
    limits: Source16EgressLimitsV1,
    clock: &workload::AuthorizedControlTimeV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    let first = origin.first_receipt();
    let genesis = Genesis::expected(tx, first, limits, initial_authority(tx)?)?;
    anyhow::ensure!(
        tx.transaction_state(Some("main"))? == rusqlite::TransactionState::Write
            && genesis.tenant_id == store.tenant_id()
            && audit_head(tx)? == (genesis.previous_seq, genesis.previous_hash.clone()),
        "E2 genesis requires the initial policy head under the tenant writer"
    );
    let event = genesis.event(clock.at())?;
    let expected = serde_json::to_string(&event)?;
    let (event, payload) = store.prepare_event(event)?;
    anyhow::ensure!(
        payload == expected && payload.len() <= EVENT_BYTES,
        "native E2 genesis changed during audit preparation"
    );
    let stored = store.append_authorized_in_transaction(tx, event, payload, clock)?;
    tx.execute(
        "INSERT INTO egress_flow_meta(singleton,version,feature_contract,genesis_seq,genesis_hash,limits_json)
         VALUES(1,1,?1,?2,?3,?4)",
        params![CONTRACT, stored.seq, stored.hash, serde_json::to_string(&limits)?],
    )?;
    tx.execute(
        "INSERT INTO egress_channel_meta(singleton,version,feature_contract,genesis_seq,genesis_hash)
         VALUES(1,1,?1,?2,?3)",
        params![CONTRACT, stored.seq, stored.hash],
    )?;
    verify_initial(tx, first, limits)
}

/// Return the immutable E2 receipt at its original sequence. The caller must
/// separately replay the later flow, channel and context records.
pub(in crate::audit) fn verify_prefix(
    db: &Connection,
    first: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    let genesis = Genesis::expected(db, first, limits, review_authority::replay(db)?)?;
    verify_genesis(db, &genesis)
}

fn verify_genesis(db: &Connection, genesis: &Genesis) -> anyhow::Result<AuthorityReceiptV1> {
    let seq = genesis
        .previous_seq
        .checked_add(1)
        .context("native E2 genesis sequence exhausted")?;
    let mut query = db.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload,id,kind FROM events
         WHERE seq=?1 AND kind=?2 AND NOT EXISTS(
             SELECT 1 FROM events WHERE (seq<>?1 AND lower(kind)=?2)
                OR (seq<?1 AND (lower(kind) GLOB 'control.egress_flow.*'
                             OR lower(kind) GLOB 'control.egress_channel.*'
                             OR lower(kind) GLOB 'control.egress_context.*'
                             OR lower(kind) IN ('control.egress_flow','control.egress_channel','control.egress_context'))))",
    )?;
    let mut rows = query.query(params![seq, KIND])?;
    let row = rows
        .next()?
        .context("missing or misplaced native E2 genesis")?;
    let payload = row.get_ref(4)?.as_str()?;
    anyhow::ensure!(payload.len() <= EVENT_BYTES, "oversized native E2 genesis");
    let stored = row_event(row)?;
    let timestamp = parse_time(&stored.event.timestamp)?;
    workload::validate_control_time_floor(db, timestamp, Some(stored.seq))?;
    let expected = genesis.event(timestamp)?;
    anyhow::ensure!(
        row.get_ref(5)?.as_str()? == expected.id
            && row.get_ref(6)?.as_str()? == KIND
            && payload == serde_json::to_string(&expected)?
            && timestamp <= parse_time(&stored.received_at)?
            && stored.seq == seq
            && stored.prev_hash == genesis.previous_hash
            && stored.hash == digest(stored.seq, &stored.received_at, &stored.prev_hash, payload)
            && rows.next()?.is_none(),
        "native E2 genesis differs from its expected audit prefix"
    );
    let receipt = AuthorityReceiptV1 {
        seq: stored.seq,
        hash: stored.hash,
    };
    let exact: bool = db.query_row(
        "SELECT (SELECT count(*) FROM egress_flow_meta)=1
            AND (SELECT count(*) FROM egress_channel_meta)=1
            AND EXISTS(SELECT 1 FROM egress_flow_meta f JOIN egress_channel_meta c USING(singleton)
                       WHERE f.singleton=1 AND f.version=1 AND c.version=1
                         AND f.feature_contract=?1 AND c.feature_contract=?1
                         AND f.genesis_seq=?2 AND c.genesis_seq=?2
                         AND f.genesis_hash=?3 AND c.genesis_hash=?3 AND f.limits_json=?4)",
        params![
            CONTRACT,
            receipt.seq,
            receipt.hash,
            serde_json::to_string(&genesis.limits)?
        ],
        |row| row.get(0),
    )?;
    anyhow::ensure!(exact, "native E2 metadata differs from its genesis");
    Ok(receipt)
}

/// The completed installation still ends at this receipt, before its first
/// Owner incarnation or any flow or channel activity.
pub(super) fn verify_initial(
    db: &Connection,
    first: &AuthorityReceiptV1,
    limits: Source16EgressLimitsV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    let genesis = Genesis::expected(db, first, limits, initial_authority(db)?)?;
    let receipt = verify_genesis(db, &genesis)?;
    anyhow::ensure!(
        audit_head(db)? == (receipt.seq, receipt.hash.clone()),
        "native E2 installation no longer ends at its genesis"
    );
    anyhow::ensure!(
        !control16_catalog::has_projected_activity(db)?,
        "native E2 installation already contains flow data"
    );
    Ok(receipt)
}
