use super::*;
#[cfg(test)]
use crate::control::egress_flow::{PolicyHeadV1, PolicyPairV1, ValidateV1};
use rusqlite::types::Value as Sql;

#[cfg(all(test, unix))]
#[path = "replay/emission_policy_tests.rs"]
pub(super) mod emission_policy_tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Head {
    pub(super) policy: WirePolicy,
    pub(super) epoch: u64,
    pub(super) state: EgressPolicyStateV1,
    pub(super) event_seq: i64,
}
#[derive(Default)]
pub(super) struct Projection {
    pub(super) genesis: Option<(Genesis, i64, String)>,
    pub(super) revisions: BTreeMap<(EgressPolicySelectorV1, u64), (WirePolicy, i64)>,
    pub(super) heads: BTreeMap<EgressPolicySelectorV1, Head>,
    pub(super) operations: BTreeMap<uuid::Uuid, (String, String, String, i64)>,
    pub(super) snapshot_bytes: usize,
}
pub(in crate::audit) fn marker(event: &Event) -> anyhow::Result<()> {
    event.validate()?;
    ensure(
        event.source == "gateway"
            && event.provenance == "observed"
            && event.coverage == "native"
            && event.command.is_none()
            && event.decision.is_none()
            && event.result.is_none()
            && event.project_id.is_none()
            && event.sandbox_id.is_none()
            && event.agent_id.is_none()
            && event.parent_agent_id.is_none()
            && event.correlation_id.is_none()
            && event.trace_id.is_none(),
    )?;
    match event.kind.as_str() {
        GENESIS_KIND => {
            let g: Genesis = serde_json::from_value(event.data.clone())?;
            ensure(
                (g.format == 15 || (g.format == 16 && g.first_receipt.is_some()))
                    && !g.source_id.is_nil()
                    && !g.namespace.is_nil()
                    && g.previous_seq > 0
                    && event.id == g.event_id()?.to_string()
                    && event.data == serde_json::to_value(&g)?
                    && event.session_id.is_none(),
            )?;
            g.limits.validate()?;
            crate::tenancy::validate_tenant_id(&g.tenant_id)?;
        }
        REPLACE_KIND | REVOKE_KIND => {
            let record: MutationRecord = serde_json::from_value(event.data.clone())?;
            record.validate(&record.tenant_id)?;
            ensure(
                event.kind == record.change.kind() && event.id == record.change.id().to_string(),
            )?;
            let session = match record.change.selector() {
                EgressPolicySelectorV1::Tenant => None,
                EgressPolicySelectorV1::Session(id) => Some(id.as_str()),
            };
            ensure(event.session_id.as_deref() == session)?;
        }
        _ => return Err(EgressStoreFailure::Integrity.into()),
    }
    ensure(serde_json::to_vec(event)?.len() <= EVENT_BYTES)
}

pub(super) fn require15(db: &Connection) -> anyhow::Result<()> {
    if fresh_tenant::inherited_format(db)? == 15 {
        Ok(())
    } else {
        Err(EgressStoreFailure::MigrationRequired.into())
    }
}

/// Current identity projection only. Absence is a successful exact lookup;
/// malformed payloads and database failures are never converted to absence.
/// Historical policy replay deliberately retains its event-prefix scan below.
pub(super) fn current_session_grant(
    db: &Connection,
    resource: &crate::identity::ResourceRefV1,
) -> anyhow::Result<Option<crate::identity::ResourceGrantV1>> {
    identity::json_row(
        db,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource.key()?,
    )
}

/// A real identity Session resource, selected only inside this Store.
/// Historical replay reads its last typed identity mutation before the policy.
pub(super) fn require_session(
    db: &Connection,
    selector: &EgressPolicySelectorV1,
    before_seq: Option<i64>,
    tenant: &str,
    organization_scope: Option<&str>,
    require_active: bool,
) -> anyhow::Result<()> {
    use crate::identity::{IdentityChangeV1, ResourceGrantV1, ResourceKindV1, ResourceRefV1};
    let EgressPolicySelectorV1::Session(id) = selector else {
        return Ok(());
    };
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: id.clone(),
    };
    let grant: Option<ResourceGrantV1> = if let Some(before) = before_seq {
        let mut query=db.prepare("SELECT payload FROM events WHERE kind='control.identity.mutation' AND seq<?1 ORDER BY seq DESC")?;
        let mut found = None;
        for row in query.query_map([before], |r| r.get::<_, String>(0))? {
            let event: Event = serde_json::from_str(&row?)?;
            ensure(event.kind == "control.identity.mutation")?;
            let record = identity::projection::Record::decode_replay(&event.data)?;
            if let IdentityChangeV1::ResourceGrant { grant, .. } = record.mutation.change
                && grant.resource == resource
            {
                ensure(grant.tenant_id == tenant)?;
                found = Some(grant);
                break;
            }
        }
        found
    } else {
        current_session_grant(db, &resource)?
    };
    let grant = grant.ok_or(EgressStoreFailure::Permission)?;
    grant.validate()?;
    let active_ok = !require_active || grant.active;
    let org_ok = organization_scope.is_none_or(|scope| grant.organization_scope == scope);
    if active_ok && org_ok && grant.tenant_id == tenant && grant.resource == resource {
        Ok(())
    } else {
        Err(EgressStoreFailure::Permission.into())
    }
}

/// Descriptive check for a pre-context E2 refusal on the caller's validated
/// native Store snapshot. The caller verifies E1, identity and audit integrity
/// in this transaction. The last policy and Session changes before the refusal
/// determine whether that context existed at the supplied observation time.
pub(in crate::audit) fn policy_context_unavailable_at(
    db: &Connection,
    session_id: &str,
    at: chrono::DateTime<chrono::Utc>,
    before_seq: i64,
) -> anyhow::Result<bool> {
    Ok(native_policy_receipts_at(db, session_id, at, before_seq)?.is_none())
}

/// Exact E1 writer receipts in tenant, session order, selected on the native
/// read transaction whose audit and application ledgers the caller verified.
/// A reduction does not require either policy to remain active.
#[cfg(test)]
pub(in crate::audit) fn emission_policy_receipts_at(
    phase: crate::audit::control::channel_origin::EmissionPolicyPrefix<'_, '_>,
) -> anyhow::Result<(EgressPolicyReceiptV1, EgressPolicyReceiptV1)> {
    let (at, before) = phase.boundary();
    published_policy_receipts_at(
        phase.transaction(),
        phase.context().session_id.as_str(),
        &phase.context().policy,
        at,
        before,
    )
}

#[cfg(test)]
pub(super) fn published_policy_receipts_at(
    db: &Transaction<'_>,
    session_id: &str,
    expected: &PolicyPairV1,
    at: chrono::DateTime<chrono::Utc>,
    before_seq: i64,
) -> anyhow::Result<(EgressPolicyReceiptV1, EgressPolicyReceiptV1)> {
    expected.validate()?;
    let selected = native_policy_receipts_at(db, session_id, at, before_seq)?;
    ensure(db.transaction_state(Some("main"))? == rusqlite::TransactionState::Read)?;
    let receipts = selected.ok_or(EgressStoreFailure::Permission)?;
    match_policy_receipts(db, &receipts, expected)?;
    Ok(receipts)
}

#[cfg(test)]
fn match_policy_receipts(
    db: &Connection,
    (tenant, session): &(EgressPolicyReceiptV1, EgressPolicyReceiptV1),
    expected: &PolicyPairV1,
) -> anyhow::Result<()> {
    let matches = |receipt: &EgressPolicyReceiptV1, head: &PolicyHeadV1| {
        receipt.revision() == head.revision
            && receipt.after_epoch() == head.epoch
            && receipt.policy_digest() == head.digest.as_str()
    };
    ensure(matches(tenant, &expected.tenant) && matches(session, &expected.session))?;
    // The audit selects the heads. Their immutable operation entries must
    // still contain the exact receipts published by the E1 writer.
    let mut statement = db.prepare(
        "SELECT EXISTS(SELECT 1 FROM egress_policy_operations
         WHERE operation_id=?1 AND event_seq=?2 AND action='replace' AND CAST(receipt_json AS BLOB)=?3)",
    )?;
    for receipt in [tenant, session] {
        ensure(statement.query_row(
            params![
                receipt.operation_id().to_string(),
                receipt.event_seq(),
                receipt.canonical_bytes()?
            ],
            |row| row.get(0),
        )?)?;
    }
    Ok(())
}

fn checked_policy_event(row: &rusqlite::Row<'_>) -> anyhow::Result<StoredEvent> {
    let raw = row.get_ref(4)?.as_str()?;
    ensure(raw.len() <= EVENT_BYTES)?;
    let stored = row_event(row)?;
    ensure(
        stored.event.id == row.get_ref(5)?.as_str()?
            && stored.event.kind == row.get_ref(6)?.as_str()?
            && serde_json::to_string(&stored.event)? == raw
            && event_codec::digest(stored.seq, &stored.received_at, &stored.prev_hash, raw)
                == stored.hash,
    )?;
    marker(&stored.event)?;
    Ok(stored)
}

fn native_policy_receipts_at(
    db: &Connection,
    session_id: &str,
    at: chrono::DateTime<chrono::Utc>,
    before_seq: i64,
) -> anyhow::Result<Option<(EgressPolicyReceiptV1, EgressPolicyReceiptV1)>> {
    valid(!db.is_autocommit() && before_seq > 0)?;
    valid(db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))? == 16)?;
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    // A missing portion of the prefix cannot establish the absence of a policy.
    ensure(db.query_row(
        "SELECT COUNT(*)=?1-1 AND MIN(seq) IS 1 FROM events WHERE seq<?1",
        [before_seq],
        |r| r.get(0),
    )?)?;
    let mut query = db.prepare(POLICY_PREFIX)?;
    let mut rows = query.query(params![0_i64, before_seq])?;
    let first = checked_policy_event(rows.next()?.ok_or(EgressStoreFailure::Integrity)?)?;
    ensure(first.event.kind == GENESIS_KIND)?;
    let genesis: Genesis = serde_json::from_value(first.event.data)?;
    ensure(
        genesis.format == 16
            && genesis.tenant_id == tenant
            && genesis.previous_seq.checked_add(1) == Some(first.seq)
            && genesis.previous_hash == first.prev_hash,
    )?;
    require_genesis_anchor_order(&genesis, first.seq)?;
    fresh_tenant::verify_first_receipt(
        db,
        genesis
            .first_receipt
            .as_ref()
            .ok_or(EgressStoreFailure::Integrity)?,
    )?;
    policy_receipts_from_rows(db, &genesis, session_id, at, before_seq, &mut rows)
}

const POLICY_PREFIX: &str = "SELECT seq,received_at,prev_hash,hash,payload,id,kind FROM events
    WHERE seq>?1 AND seq<?2 AND (lower(kind) GLOB 'control.egress_policy.*' OR lower(kind)='control.egress_policy')
    ORDER BY seq LIMIT 1000002";

// The cursor starts just after the validated genesis on this connection.
// Keep at most the two selected receipts, even on long histories.
fn policy_receipts_from_rows(
    db: &Connection,
    genesis: &Genesis,
    session_id: &str,
    at: chrono::DateTime<chrono::Utc>,
    before_seq: i64,
    rows: &mut rusqlite::Rows<'_>,
) -> anyhow::Result<Option<(EgressPolicyReceiptV1, EgressPolicyReceiptV1)>> {
    let session = EgressPolicySelectorV1::session(session_id)?;
    let at_ms = u64::try_from(at.timestamp_millis())?;
    let mut tenant_head = None;
    let mut session_head = None;
    let mut mutations = 0usize;
    while let Some(row) = rows.next()? {
        mutations += 1;
        ensure(mutations <= 1_000_000)?;
        let stored = checked_policy_event(row)?;
        ensure(stored.event.kind != GENESIS_KIND)?;
        let record: MutationRecord = serde_json::from_value(stored.event.data.clone())?;
        ensure(
            record.tenant_id == genesis.tenant_id
                && record.actor.source_id == genesis.source_id
                && serde_json::to_value(&record)? == stored.event.data,
        )?;
        let head = match record.change.selector() {
            EgressPolicySelectorV1::Tenant => &mut tenant_head,
            scoped if scoped == &session => &mut session_head,
            _ => continue,
        };
        *head = match &record.change {
            Change::Replace { policy, .. } if policy.active_at(at_ms) => {
                Some(EgressPolicyReceiptV1::from_event(&stored, &record, policy))
            }
            Change::Replace { .. } | Change::Revoke { .. } => None,
        };
    }
    match require_session(
        db,
        &session,
        Some(before_seq),
        &genesis.tenant_id,
        None,
        true,
    ) {
        Ok(()) => Ok(tenant_head.zip(session_head)),
        Err(error) if error.downcast_ref() == Some(&EgressStoreFailure::Permission) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Projection {
    pub(super) fn limits(&self) -> anyhow::Result<&EgressStoreLimitsV1> {
        Ok(&self
            .genesis
            .as_ref()
            .ok_or(EgressStoreFailure::Integrity)?
            .0
            .limits)
    }
    pub(super) fn active(&self) -> usize {
        self.heads
            .values()
            .filter(|h| h.state == EgressPolicyStateV1::Active)
            .count()
    }
    pub(super) fn ceiling(&self, change: &Change) -> anyhow::Result<Option<Ceiling>> {
        match change {
            Change::Replace {
                selector: EgressPolicySelectorV1::Session(_),
                policy,
                tenant_ceiling,
                ..
            } => {
                let tenant = self
                    .heads
                    .get(&EgressPolicySelectorV1::Tenant)
                    .ok_or(EgressStoreFailure::Conflict)?;
                cas(tenant.state == EgressPolicyStateV1::Active)?;
                policy.within(&tenant.policy)?;
                let current = Ceiling {
                    revision: tenant.policy.revision(),
                    epoch: tenant.epoch,
                    digest: tenant.policy.digest().into(),
                };
                cas(tenant_ceiling.as_ref() == Some(&current))?;
                Ok(Some(current))
            }
            _ => Ok(None),
        }
    }
    pub(super) fn preflight(&self, record: &MutationRecord, at: u64) -> anyhow::Result<Head> {
        record.validate(
            &self
                .genesis
                .as_ref()
                .ok_or(EgressStoreFailure::Integrity)?
                .0
                .tenant_id,
        )?;
        let old = self.heads.get(record.change.selector());
        let expected = old.map_or((0, 0), |h| (h.policy.revision(), h.epoch));
        cas(record.change.expected() == expected
            && !self.operations.contains_key(&record.change.id()))?;
        ensure(record.tenant_ceiling == self.ceiling(&record.change)?)?;
        let (policy, state, bytes, revisions, active) = match &record.change {
            Change::Replace { policy, .. } => {
                cas(policy.active_at(at))?;
                let bytes = self
                    .snapshot_bytes
                    .checked_add(bounded_json(policy, POLICY_BYTES)?.len())
                    .ok_or(EgressStoreFailure::Capacity)?;
                let active = self.active()
                    + usize::from(old.is_none_or(|h| h.state != EgressPolicyStateV1::Active));
                (
                    policy.clone(),
                    EgressPolicyStateV1::Active,
                    bytes,
                    self.revisions.len() + 1,
                    active,
                )
            }
            Change::Revoke { .. } => {
                let old = old.ok_or(EgressStoreFailure::Conflict)?;
                cas(old.state == EgressPolicyStateV1::Active)?;
                // Revoke is still admitted after session end or old expiry.
                (
                    old.policy.clone(),
                    EgressPolicyStateV1::RevokeRequested,
                    self.snapshot_bytes,
                    self.revisions.len(),
                    self.active()
                        .checked_sub(1)
                        .ok_or(EgressStoreFailure::Integrity)?,
                )
            }
        };
        self.limits()?
            .admits(self.operations.len() + 1, revisions, active, bytes)?;
        Ok(Head {
            policy,
            epoch: record.after_epoch,
            state,
            event_seq: 0,
        })
    }
    fn apply(
        &mut self,
        db: &Connection,
        stored: &StoredEvent,
        record: MutationRecord,
    ) -> anyhow::Result<()> {
        let at = u64::try_from(
            chrono::DateTime::parse_from_rfc3339(&stored.received_at)?.timestamp_millis(),
        )?;
        let mut next = self.preflight(&record, at)?;
        require_session(
            db,
            record.change.selector(),
            Some(stored.seq),
            &record.tenant_id,
            Some(&record.actor.organization_scope),
            matches!(record.change, Change::Replace { .. }),
        )?;
        let genesis = &self
            .genesis
            .as_ref()
            .ok_or(EgressStoreFailure::Integrity)?
            .0;
        ensure(record.actor.source_id == genesis.source_id)?;
        verify_historical_actor(db, stored.seq, &record.actor, &record.tenant_id)?;
        next.event_seq = stored.seq;
        let receipt = EgressPolicyReceiptV1::from_event(stored, &record, &next.policy);
        let receipt = bounded_json(&receipt, RECEIPT_BYTES)?;
        if matches!(record.change, Change::Replace { .. }) {
            self.snapshot_bytes = self
                .snapshot_bytes
                .checked_add(bounded_json(&next.policy, POLICY_BYTES)?.len())
                .ok_or(EgressStoreFailure::Capacity)?;
            ensure(
                self.revisions
                    .insert(
                        (record.change.selector().clone(), next.policy.revision()),
                        (next.policy.clone(), stored.seq),
                    )
                    .is_none(),
            )?;
        }
        self.heads.insert(record.change.selector().clone(), next);
        self.operations.insert(
            record.change.id(),
            (
                record.change.action().into(),
                record.input_hash,
                receipt,
                stored.seq,
            ),
        );
        Ok(())
    }
}

/// Verify that the historical nominative operator held an active account and an
/// active membership granting `ApproveEgress` on this tenant right before the
/// recorded policy event. Descriptive evidence only; never manufactures a live
/// credential or authority.
fn verify_historical_actor(
    db: &Connection,
    before: i64,
    actor: &OperatorActor,
    tenant: &str,
) -> anyhow::Result<()> {
    use crate::identity::{HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, MembershipV1};

    let mut accounts: BTreeMap<String, HumanAccountV1> = BTreeMap::new();
    let mut memberships: BTreeMap<String, MembershipV1> = BTreeMap::new();
    let mut query = db.prepare(
        "SELECT payload FROM events WHERE seq<?1 AND kind='control.identity.mutation' ORDER BY seq",
    )?;
    for row in query.query_map([before], |r| r.get::<_, String>(0))? {
        let event: Event = serde_json::from_str(&row?)?;
        ensure(event.kind == "control.identity.mutation")?;
        let record = identity::projection::Record::decode_replay(&event.data)?;
        match record.mutation.change {
            IdentityChangeV1::Account { account, .. } => {
                accounts.insert(account.principal.key()?, account);
            }
            IdentityChangeV1::Membership { membership, .. } => {
                memberships.insert(membership.membership_id.clone(), membership);
            }
            _ => {}
        }
    }
    let account = accounts
        .get(&actor.principal.key()?)
        .ok_or(EgressStoreFailure::Integrity)?;
    let membership = memberships
        .get(&actor.membership_id)
        .ok_or(EgressStoreFailure::Integrity)?;
    ensure(
        account.active
            && account.principal == actor.principal
            && membership.active
            && membership.principal == actor.principal
            && membership.tenant_id == tenant
            && membership.organization_scope == actor.organization_scope
            && membership.revision == actor.membership_revision
            && membership
                .capabilities
                .contains(&HumanCapabilityV1::ApproveEgress),
    )
}

pub(super) fn replay(db: &Connection) -> anyhow::Result<Projection> {
    if fresh_tenant::inherited_format(db)? != 15 {
        return Err(EgressStoreFailure::MigrationRequired.into());
    }
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let authority = review_authority::replay(db)?;
    let mut projection = Projection::default();
    // This family did not exist in legacy histories. Select its ASCII case
    // variants too; the closed marker then rejects every noncanonical name.
    // Inherited families deliberately retain their separate canonical GLOB.
    let mut statement=db.prepare("SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE lower(kind) GLOB 'control.egress_policy.*' ORDER BY seq")?;
    for row in statement.query_map([], row_event)? {
        let stored = row?;
        marker(&stored.event)?;
        if stored.event.kind == GENESIS_KIND {
            ensure(projection.genesis.is_none())?;
            let g: Genesis = serde_json::from_value(stored.event.data.clone())?;
            if g.first_receipt.is_some() {
                fresh_tenant::verify_native_event_bytes(db, &stored)?;
            }
            require_genesis_anchor_order(&g, stored.seq)?;
            ensure(
                g.first_receipt == authority.anchor.first_receipt
                    && (g.first_receipt.is_none() || g.format == authority.anchor.format)
                    && g.tenant_id == tenant
                    && g.source_id == authority.anchor.source_id
                    && g.namespace == authority.anchor.durable_namespace_id
                    && g.source_anchor == authority.anchor_receipt
                    && g.previous_seq.checked_add(1) == Some(stored.seq)
                    && g.previous_hash == stored.prev_hash,
            )?;
            projection.genesis = Some((g, stored.seq, stored.hash));
        } else {
            let record: MutationRecord = serde_json::from_value(stored.event.data.clone())?;
            record.validate(&tenant)?;
            projection.apply(db, &stored, record)?;
        }
    }
    ensure(projection.genesis.is_some())?;
    verify_rows(db, &projection)?;
    Ok(projection)
}
pub(super) fn require_genesis_anchor_order(
    genesis: &Genesis,
    genesis_seq: i64,
) -> anyhow::Result<()> {
    // Format15 extends the committed14 prefix; its referenced original anchor
    // must already be in that prefix. No source receipt can point forward.
    ensure(
        genesis.source_anchor.seq > 0
            && genesis.source_anchor.seq <= genesis.previous_seq
            && genesis.previous_seq.checked_add(1) == Some(genesis_seq),
    )
}
/// Active native E1 egress policy resolved from Store15/Store16 for one
/// session at a checked control timestamp, with its effective expiry ceiling.
#[derive(Clone, Debug)]
pub(in crate::audit) struct ActiveEgressPolicyV1 {
    pub(in crate::audit) snapshot: crate::control::egress_decision::EgressPolicySnapshot,
    pub(in crate::audit) expires_at_ms: i64,
}

/// Evaluation state of the native E1 egress policy pair (tenant ceiling +
/// session policy) at one checked control timestamp.
#[derive(Clone, Debug)]
pub(in crate::audit) enum EgressPolicyEvalStateV1 {
    Active(ActiveEgressPolicyV1),
    Expired,
    Inactive,
}

/// Resolve the effective native E1 egress policy for `session_id` at `now`
/// inside the caller's checked Store15/Store16 transaction.
pub(in crate::audit) fn evaluate_current_egress_policy(
    db: &Connection,
    session_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<EgressPolicyEvalStateV1> {
    let at_ms = u64::try_from(now.timestamp_millis()).map_err(|_| EgressStoreFailure::Integrity)?;
    let projection = replay(db)?;
    let Some(tenant) = projection.heads.get(&EgressPolicySelectorV1::Tenant) else {
        return Ok(EgressPolicyEvalStateV1::Inactive);
    };
    let selector = EgressPolicySelectorV1::session(session_id)?;
    let Some(session) = projection.heads.get(&selector) else {
        return Ok(EgressPolicyEvalStateV1::Inactive);
    };
    if tenant.state != EgressPolicyStateV1::Active
        || session.state != EgressPolicyStateV1::Active
        || session.policy.within(&tenant.policy).is_err()
    {
        return Ok(EgressPolicyEvalStateV1::Inactive);
    }
    let effective_expires_ms = session
        .policy
        .expires_at_ms()
        .min(tenant.policy.expires_at_ms());
    if at_ms >= effective_expires_ms {
        return Ok(EgressPolicyEvalStateV1::Expired);
    }
    if !tenant.policy.active_at(at_ms) || !session.policy.active_at(at_ms) {
        return Ok(EgressPolicyEvalStateV1::Inactive);
    }
    let core = session.policy.core()?;
    let digest = crate::egress::ids::DigestV1::parse(session.policy.digest())
        .map_err(|_| EgressStoreFailure::Integrity)?;
    let expires_at_ms =
        i64::try_from(effective_expires_ms).map_err(|_| EgressStoreFailure::Integrity)?;
    Ok(EgressPolicyEvalStateV1::Active(ActiveEgressPolicyV1 {
        snapshot: crate::control::egress_decision::EgressPolicySnapshot::from_store15(
            core.revision(),
            digest,
            core.destinations().to_vec(),
        ),
        expires_at_ms,
    }))
}

/// Whether the current E1 egress policy projection on a Store15/Store16 source
/// admits a mediated broker-proxy launch for `session_id` at `now`.
/// Requires active, unexpired Tenant AND Session policies with the session
/// policy still within the tenant ceiling. Returns `(tenant_digest, session_digest)`
/// when admitted, or `None` when absent, revoked, expired, or drifted outside
/// the tenant ceiling.
pub(in crate::audit) fn current_egress_policy_admits(
    db: &Connection,
    session_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<Option<(String, String)>> {
    let at_ms = u64::try_from(now.timestamp_millis()).map_err(|_| EgressStoreFailure::Integrity)?;
    let projection = replay(db)?;
    let Some(tenant) = projection.heads.get(&EgressPolicySelectorV1::Tenant) else {
        return Ok(None);
    };
    let selector = EgressPolicySelectorV1::session(session_id)?;
    let Some(session) = projection.heads.get(&selector) else {
        return Ok(None);
    };
    if tenant.state != EgressPolicyStateV1::Active
        || session.state != EgressPolicyStateV1::Active
        || !tenant.policy.active_at(at_ms)
        || !session.policy.active_at(at_ms)
        || session.policy.within(&tenant.policy).is_err()
    {
        return Ok(None);
    }
    Ok(Some((
        tenant.policy.digest().to_owned(),
        session.policy.digest().to_owned(),
    )))
}

pub(in crate::audit) fn validate(db: &Connection) -> anyhow::Result<()> {
    let format = fresh_tenant::inherited_format(db)?;
    if format == 15 {
        replay(db).map(|_| ())
    } else {
        let count: i64 = db.query_row(
            "SELECT count(*) FROM events WHERE lower(kind) GLOB 'control.egress_policy.*'",
            [],
            |r| r.get(0),
        )?;
        ensure(count == 0)
    }
}

fn text(v: impl Into<String>) -> Sql {
    Sql::Text(v.into())
}
fn number(v: u64) -> anyhow::Result<Sql> {
    Ok(Sql::Integer(i64::try_from(v)?))
}
fn compare_rows(a: &[Sql], b: &[Sql]) -> std::cmp::Ordering {
    for (a, b) in a.iter().zip(b) {
        let order = match (a, b) {
            (Sql::Integer(a), Sql::Integer(b)) => a.cmp(b),
            (Sql::Text(a), Sql::Text(b)) => a.cmp(b),
            (Sql::Null, Sql::Null) => std::cmp::Ordering::Equal,
            // Exact projections never contain mixed/blob/real columns. This
            // fallback is only an ordering for malformed rows before refusal.
            _ => format!("{a:?}").cmp(&format!("{b:?}")),
        };
        if order != std::cmp::Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}
fn rows(db: &Connection, sql: &str, columns: usize) -> anyhow::Result<Vec<Vec<Sql>>> {
    Ok(db
        .prepare(sql)?
        .query_map([], |r| {
            (0..columns)
                .map(|i| r.get(i))
                .collect::<rusqlite::Result<Vec<_>>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}
fn expected_rows(projection: &Projection) -> anyhow::Result<[Vec<Vec<Sql>>; 5]> {
    let (g, seq, hash) = projection
        .genesis
        .as_ref()
        .ok_or(EgressStoreFailure::Integrity)?;
    let meta = vec![vec![
        Sql::Integer(1),
        Sql::Integer(1),
        Sql::Integer(*seq),
        text(hash),
        text(serde_json::to_string(&g.limits)?),
    ]];
    let mut revisions = Vec::new();
    let mut heads = Vec::new();
    let mut reservations = Vec::new();
    let mut operations = Vec::new();
    for ((selector, revision), (policy, seq)) in &projection.revisions {
        let (kind, id) = selector.sql();
        revisions.push(vec![
            text(kind),
            text(id),
            number(*revision)?,
            text(bounded_json(policy, POLICY_BYTES)?),
            text(policy.digest()),
            Sql::Integer(*seq),
        ]);
    }
    for (selector, head) in &projection.heads {
        let (kind, id) = selector.sql();
        heads.push(vec![
            text(kind),
            text(id),
            number(head.policy.revision())?,
            number(head.epoch)?,
            text(head.state.sql()),
            Sql::Integer(head.event_seq),
        ]);
        if head.state == EgressPolicyStateV1::Active {
            reservations.push(vec![
                text(kind),
                text(id),
                Sql::Integer(1),
                Sql::Integer(EVENT_BYTES as i64),
            ]);
        }
    }
    for (id, (action, hash, receipt, seq)) in &projection.operations {
        operations.push(vec![
            text(id.to_string()),
            text(action),
            text(hash),
            text(receipt),
            Sql::Integer(*seq),
        ]);
    }
    // Enum order is not SQLite lexical order (session sorts before tenant).
    for collection in [
        &mut revisions,
        &mut heads,
        &mut operations,
        &mut reservations,
    ] {
        collection.sort_by(|a, b| compare_rows(a, b));
    }
    Ok([meta, revisions, heads, operations, reservations])
}
pub(super) fn verify_rows(db: &Connection, projection: &Projection) -> anyhow::Result<()> {
    let expected = expected_rows(projection)?;
    for(index,(query,count))in [
        ("SELECT singleton,version,genesis_seq,genesis_hash,limits_json FROM egress_policy_meta",5),
        ("SELECT scope_kind,scope_id,revision,policy_json,policy_digest,event_seq FROM egress_policy_revisions",6),
        ("SELECT scope_kind,scope_id,revision,epoch,state,event_seq FROM egress_policy_heads",6),
        ("SELECT operation_id,action,input_hash,receipt_json,event_seq FROM egress_policy_operations",5),
        ("SELECT scope_kind,scope_id,events,bytes FROM egress_policy_reservations",4),
    ].into_iter().enumerate() {
        let mut actual=rows(db,query,count)?;actual.sort_by(|a,b|compare_rows(a,b));ensure(actual==expected[index])?;
    }
    projection.limits()?.admits(
        projection.operations.len(),
        projection.revisions.len(),
        projection.active(),
        projection.snapshot_bytes,
    )
}

pub(super) fn write_head(
    db: &Connection,
    selector: &EgressPolicySelectorV1,
    head: &Head,
) -> anyhow::Result<()> {
    let (kind, id) = selector.sql();
    let changed=db.execute("INSERT INTO egress_policy_heads(scope_kind,scope_id,revision,epoch,state,event_seq) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(scope_kind,scope_id) DO UPDATE SET revision=excluded.revision,epoch=excluded.epoch,state=excluded.state,event_seq=excluded.event_seq",params![kind,id,i64::try_from(head.policy.revision())?,i64::try_from(head.epoch)?,head.state.sql(),head.event_seq])?;
    ensure(changed == 1)
}
