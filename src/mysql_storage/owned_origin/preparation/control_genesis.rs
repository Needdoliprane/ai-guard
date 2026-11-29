//! Publish and verify the required control projections of a fresh owned source.

use super::publication::insert_event;
use crate::{
    audit::event_codec::prepare_event,
    model::{Event, StoredEvent},
    mysql_storage::{audit::AuditHead, broker_registry, driver_error, identity, workload},
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use mysql_async::{Transaction, prelude::Queryable};
use serde_json::json;

const IDENTITY_GENESIS: &str = "control.identity.genesis";
const WORKLOAD_GENESIS: &str = "control.workload.genesis";
const BROKER_GENESIS: &str = "control.broker_registry.genesis";
const ORIGIN_END: i64 = 2;
pub(super) const FRESH_HEAD: i64 = 5;

pub(super) async fn seed(
    tx: &mut Transaction<'_>,
    head: &mut AuditHead,
    tenant: &str,
    namespace: &str,
    redactor: &Redactor,
) -> Result<()> {
    ensure!(
        head.seq == ORIGIN_END,
        "MySQL control genesis requires the creation anchor"
    );
    for (kind, version, marker) in [
        (
            IDENTITY_GENESIS,
            4,
            "INSERT INTO ai_guard_identity_meta
             (singleton,authorization_revision,genesis_seq,genesis_hash) VALUES (1,0,?,?)",
        ),
        (
            WORKLOAD_GENESIS,
            1,
            "INSERT INTO ai_guard_workload_meta
             (singleton,genesis_seq,genesis_hash) VALUES (1,?,?)",
        ),
        (
            BROKER_GENESIS,
            1,
            "INSERT INTO ai_guard_broker_registry_meta
             (singleton,genesis_seq,genesis_hash) VALUES (1,?,?)",
        ),
    ] {
        let mut event = Event::new(kind);
        event.data = json!({
            "version": version,
            "control_namespace_uuid": namespace,
            "previous_seq": head.seq,
            "previous_hash": head.hash,
        });
        if kind != IDENTITY_GENESIS {
            event.data["tenant_id"] = json!(tenant);
        }
        let expected = serde_json::to_value(&event)?;
        let (event, payload) = prepare_event(redactor, event)?;
        ensure!(
            serde_json::to_value(&event)? == expected,
            "MySQL control genesis would change under redaction"
        );
        insert_event(tx, head, &event, &payload).await?;
        tx.exec_drop(marker, (head.seq, &head.hash))
            .await
            .map_err(driver_error)?;
    }
    Ok(())
}

pub(super) struct Replay {
    identity: identity::Replay,
    workload: workload::Replay,
    broker: broker_registry::Replay,
}

impl Replay {
    pub(super) async fn open(tx: &mut Transaction<'_>) -> Result<Self> {
        Ok(Self {
            identity: identity::Replay::open(tx)
                .await?
                .context("MySQL owned identity projection is missing")?,
            workload: workload::Replay::open(tx)
                .await?
                .context("MySQL owned workload projection is missing")?,
            broker: broker_registry::Replay::open(tx)
                .await?
                .context("MySQL owned broker registry projection is missing")?,
        })
    }

    pub(super) fn observe(
        &mut self,
        stored: &StoredEvent,
        tenant: &str,
        namespace: &str,
        time_floor: DateTime<Utc>,
    ) -> Result<()> {
        let kind = stored.event.kind.as_str();
        if let Some(expected) = match stored.seq {
            3 => Some(IDENTITY_GENESIS),
            4 => Some(WORKLOAD_GENESIS),
            FRESH_HEAD => Some(BROKER_GENESIS),
            _ => None,
        } {
            ensure!(
                kind == expected,
                "MySQL owned control genesis order differs"
            );
        }
        if identity::is_event(kind) {
            self.identity.observe(stored, tenant, namespace)?;
        } else if workload::is_event(kind) {
            self.workload
                .observe(stored, tenant, namespace, Some(time_floor))?;
        } else if broker_registry::is_event(kind) {
            self.broker
                .observe(stored, tenant, namespace, Some(time_floor))?;
        }
        Ok(())
    }

    pub(super) async fn verify(
        self,
        tx: &mut Transaction<'_>,
        time_floor: DateTime<Utc>,
    ) -> Result<()> {
        // Operator inspection has no runtime credential set. The gateway
        // must still supply and verify its collision candidates at admission.
        self.identity.verify(tx, &Default::default()).await?;
        self.workload.verify(tx, time_floor).await?;
        self.broker.verify(tx).await?;
        Ok(())
    }
}
