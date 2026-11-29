//! Descriptive reporter validation for flow records. Shared runner recovery
//! bindings have been removed in V1; only broker reporters are admitted.
use super::{AuthorityReceiptV1, MAX_HISTORY, SuffixFailure};
use crate::audit::row_event;
use crate::control::egress_flow::{EVENT_BYTES, IdV1};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};

fn require(matches: bool) -> anyhow::Result<()> {
    anyhow::ensure!(matches, SuffixFailure::FlowHistoryMismatch);
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "reporter", rename_all = "snake_case", deny_unknown_fields)]
enum BrokerReporter {
    Broker {
        credential_id: IdV1,
        binding_revision: u64,
        grant_revision: u64,
    },
}

pub(super) fn verify(tx: &Transaction<'_>, genesis: &AuthorityReceiptV1) -> anyhow::Result<()> {
    let mut query = tx.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload,id,kind FROM events
         WHERE seq>?1 AND lower(kind) GLOB 'control.egress_flow.*' ORDER BY seq",
    )?;
    let mut rows = query.query([genesis.seq])?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        count += 1;
        anyhow::ensure!(count <= MAX_HISTORY, SuffixFailure::IncompleteHistory);
        let raw = row.get_ref(4)?.as_str()?;
        require(raw.len() <= EVENT_BYTES)?;
        let stored = row_event(row)?;
        require(
            raw == serde_json::to_string(&stored.event)?
                && row.get_ref(5)?.as_str()? == stored.event.id
                && row.get_ref(6)?.as_str()? == stored.event.kind,
        )?;
        let reporter = &stored.event.data["reporter"];
        match reporter.get("reporter").and_then(serde_json::Value::as_str) {
            Some("broker") => {
                let broker: BrokerReporter = serde_json::from_value(reporter.clone())?;
                let BrokerReporter::Broker {
                    binding_revision,
                    grant_revision,
                    ..
                } = &broker;
                let revisions = 1..=i64::MAX as u64;
                require(
                    revisions.contains(binding_revision)
                        && revisions.contains(grant_revision)
                        && &serde_json::to_value(&broker)? == reporter,
                )?;
            }
            _ => return Err(SuffixFailure::FlowHistoryMismatch.into()),
        }
    }
    Ok(())
}
