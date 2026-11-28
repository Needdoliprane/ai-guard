use super::*;

pub(super) fn prepare(
    store: &Store,
    genesis: &Genesis,
    clock: &workload::AuthorizedControlTimeV1,
) -> anyhow::Result<(Event, String)> {
    let mut event = Event::new(GENESIS_KIND);
    event.id = genesis.event_id()?.to_string();
    event.timestamp = crate::broker_registry::format_time(clock.at());
    event.coverage = "native".into();
    event.data = serde_json::to_value(genesis)?;
    marker(&event)?;
    let original = serde_json::to_value(&event)?;
    let (event, payload) = store.prepare_event(event)?;
    ensure(serde_json::to_value(&event)? == original && payload.len() <= EVENT_BYTES)?;
    Ok((event, payload))
}

pub(super) fn append(
    store: &Store,
    tx: &Transaction<'_>,
    prepared: (Event, String),
    clock: &workload::AuthorizedControlTimeV1,
    limits: &EgressStoreLimitsV1,
) -> anyhow::Result<StoredEvent> {
    let (event, payload) = prepared;
    let stored = store.append_authorized_in_transaction(tx, event, payload, clock)?;
    ensure(tx.execute("INSERT INTO egress_policy_meta(singleton,version,genesis_seq,genesis_hash,limits_json) VALUES(1,1,?1,?2,?3)",
        params![stored.seq, stored.hash, serde_json::to_string(limits)?])? == 1)?;
    Ok(stored)
}

pub(in crate::audit) fn initialize_fresh(
    store: &Store,
    tx: &Transaction<'_>,
    origin: &fresh_tenant::FreshTenantOrigin,
    clock: &workload::AuthorizedControlTimeV1,
) -> anyhow::Result<()> {
    let source = review_authority::replay(tx)?;
    ensure(source.anchor.first_receipt.as_ref() == Some(origin.first_receipt()))?;
    let (previous_seq, previous_hash) = audit_head(tx)?;
    let genesis = Genesis {
        version: 2,
        from_format: None,
        format: source.anchor.format,
        migration_id: None,
        first_receipt: Some(origin.first_receipt().clone()),
        tenant_id: store.tenant_id().into(),
        source_id: source.anchor.source_id,
        namespace: source.anchor.durable_namespace_id,
        source_anchor: source.anchor_receipt,
        previous_seq,
        previous_hash,
        limits: EgressStoreLimitsV1::default(),
    };
    let prepared = prepare(store, &genesis, clock)?;
    append(store, tx, prepared, clock, &genesis.limits)?;
    Ok(())
}
