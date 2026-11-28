//! A catalog starts either at installation or at its historical schema change.
use super::{FreshTenantOrigin, verify_genesis_origin};
use crate::audit::AuthorityReceiptV1;
use crate::model::StoredEvent;
use anyhow::Context;
use rusqlite::{Connection, Transaction};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

#[cfg(test)]
mod tests;

/// Preserve field uniqueness while the original SQLite payload is available.
pub(in crate::audit) fn read_markers(
    db: &Connection,
    kind: &str,
) -> anyhow::Result<Vec<StoredEvent>> {
    let mut statement = db.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind=?1 ORDER BY seq LIMIT 2",
    )?;
    let mut rows = statement.query([kind])?;
    let mut markers = Vec::new();
    while let Some(row) = rows.next()? {
        let payload = row.get_ref(4)?.as_str()?;
        anyhow::ensure!(
            payload.len() <= 128 * 1024,
            "catalog marker exceeds the audit event limit"
        );
        markers.push(StoredEvent {
            seq: row.get(0)?,
            received_at: row.get(1)?,
            prev_hash: row.get(2)?,
            hash: row.get(3)?,
            event: serde_json::from_value(crate::json::decode_unique(payload.as_bytes(), 8)?)?,
        });
    }
    Ok(markers)
}

pub(in crate::audit) struct CatalogOrigin<const PREVIOUS_SCHEMA: u32> {
    first_receipt: Option<AuthorityReceiptV1>,
}

impl<const PREVIOUS_SCHEMA: u32> CatalogOrigin<PREVIOUS_SCHEMA> {
    pub(in crate::audit) fn migrated() -> Self {
        Self {
            first_receipt: None,
        }
    }

    pub(in crate::audit) fn fresh(
        tx: &Transaction<'_>,
        origin: &FreshTenantOrigin,
        kind: &str,
    ) -> anyhow::Result<Self> {
        let catalog = Self {
            first_receipt: Some(origin.first_receipt().clone()),
        };
        catalog.verify(tx)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE kind=?1)",
            [kind],
            |row| row.get(0),
        )?;
        anyhow::ensure!(!exists, "catalog genesis already recorded");
        Ok(catalog)
    }

    pub(in crate::audit) fn verify(&self, db: &Connection) -> anyhow::Result<()> {
        if self.first_receipt.is_some() {
            let schema = super::inherited_format(db)?;
            anyhow::ensure!(
                schema == 15,
                "native catalog requires the owned tenant profile"
            );
        }
        verify_genesis_origin(db, self.first_receipt.as_ref())
            .context("catalog origin differs from the durable tenant origin")
    }

    pub(in crate::audit) fn encode(&self, marker: impl Serialize) -> anyhow::Result<Value> {
        let mut data = serde_json::to_value(marker)?;
        let fields = data.as_object_mut().context("expected a catalog marker")?;
        match &self.first_receipt {
            Some(receipt) => fields.insert("first_receipt".into(), serde_json::to_value(receipt)?),
            None => fields.insert("from_schema".into(), PREVIOUS_SCHEMA.into()),
        };
        Ok(data)
    }

    pub(in crate::audit) fn decode<T: DeserializeOwned>(data: &Value) -> anyhow::Result<(T, Self)> {
        let mut data = data.clone();
        let fields = data.as_object_mut().context("expected a catalog marker")?;
        let first_receipt = match (fields.remove("from_schema"), fields.remove("first_receipt")) {
            (Some(schema), None) if schema.as_u64() == Some(u64::from(PREVIOUS_SCHEMA)) => None,
            (None, Some(receipt)) => {
                let receipt: AuthorityReceiptV1 = serde_json::from_value(receipt)?;
                anyhow::ensure!(receipt.seq == 1, "expected the first tenant audit receipt");
                crate::control::hash(&receipt.hash)?;
                Some(receipt)
            }
            _ => anyhow::bail!("expected one exact catalog origin"),
        };
        Ok((serde_json::from_value(data)?, Self { first_receipt }))
    }
}
