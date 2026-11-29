//! The Review authority projection of an owned MySQL source.
//!
//! `review_authority_meta` stays empty until the first incarnation. Each
//! incarnation then rewrites its single row from the authority recalculated
//! from the chain, in the transaction that appends the incarnation event.
use super::{audit::decode_row, driver_error};
use crate::audit::owned_mysql_authority::{OwnedAuthorityRowV1, OwnedAuthoritySnapshotV1};
use anyhow::{Context, Result, ensure};
use mysql_async::{Row, Transaction, prelude::Queryable};

/// Bound on the snapshot read back from the projection.
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024;
const MISMATCH: &str = "MySQL Review authority projection differs from the verified audit chain";

type ProjectionColumns = (
    u8,
    Vec<u8>,
    i64,
    Vec<u8>,
    Option<i64>,
    Option<Vec<u8>>,
    i64,
    Option<Vec<u8>>,
    Vec<u8>,
);

fn matches(columns: &ProjectionColumns, expected: &OwnedAuthorityRowV1) -> bool {
    let (singleton, source, anchor_seq, anchor_hash, seq, hash, revision, json, snapshot) = columns;
    *singleton == 1
        && source.as_slice() == expected.source_id.as_bytes()
        && *anchor_seq == expected.anchor_seq
        && anchor_hash.as_slice() == expected.anchor_hash.as_bytes()
        && *seq == Some(expected.incarnation_seq)
        && hash.as_deref() == Some(expected.incarnation_hash.as_bytes())
        && *revision == expected.incarnation_revision
        && json.as_deref() == Some(expected.snapshot_json.as_bytes())
        && snapshot.as_slice() == expected.snapshot_hash.as_bytes()
}

/// Compare the projection with the authority replayed in the same snapshot.
pub(super) async fn require_projection(
    tx: &mut Transaction<'_>,
    replayed: &OwnedAuthoritySnapshotV1,
) -> Result<()> {
    let rows: Vec<Row> = tx
        .exec(
            "SELECT singleton,source_id,anchor_seq,anchor_hash,incarnation_seq,incarnation_hash, \
                    incarnation_revision, \
                    CASE WHEN OCTET_LENGTH(snapshot_json) <= ? THEN snapshot_json END, \
                    snapshot_hash \
             FROM review_authority_meta ORDER BY singleton LIMIT 2",
            (MAX_SNAPSHOT_BYTES,),
        )
        .await
        .map_err(driver_error)?;
    let rows = rows
        .into_iter()
        .map(decode_row::<ProjectionColumns>)
        .collect::<Result<Vec<_>>>()?;
    match (replayed.row()?, rows.as_slice()) {
        (None, []) => Ok(()),
        (Some(expected), [row]) => {
            ensure!(matches(row, &expected), MISMATCH);
            Ok(())
        }
        _ => anyhow::bail!(MISMATCH),
    }
}

/// Write the projection for the incarnation just appended at `after`.
/// The first incarnation inserts the row; a later one replaces its
/// predecessor only if the stored row still names that predecessor.
pub(super) async fn persist(
    tx: &mut Transaction<'_>,
    before: &OwnedAuthoritySnapshotV1,
    after: &OwnedAuthoritySnapshotV1,
) -> Result<()> {
    let row = after
        .row()?
        .context("MySQL Review incarnation projection is missing")?;
    let values = (
        row.source_id.as_str(),
        row.anchor_seq,
        row.anchor_hash.as_str(),
        row.incarnation_seq,
        row.incarnation_hash.as_str(),
        row.incarnation_revision,
        row.snapshot_json.as_str(),
        row.snapshot_hash.as_str(),
    );
    match before.incarnation_receipt() {
        None => {
            tx.exec_drop(
                "INSERT INTO review_authority_meta \
                 (singleton,source_id,anchor_seq,anchor_hash,incarnation_seq,incarnation_hash, \
                  incarnation_revision,snapshot_json,snapshot_hash) \
                 VALUES (1,?,?,?,?,?,?,?,?)",
                values,
            )
            .await
            .map_err(driver_error)?;
        }
        Some(previous) => {
            let (source, anchor_seq, anchor_hash, seq, hash, revision, json, snapshot) = values;
            tx.exec_drop(
                "UPDATE review_authority_meta SET incarnation_seq=?,incarnation_hash=?, \
                 incarnation_revision=?,snapshot_json=?,snapshot_hash=? \
                 WHERE singleton=1 AND source_id=? AND anchor_seq=? AND anchor_hash=? \
                 AND incarnation_seq=? AND incarnation_hash=?",
                (
                    seq,
                    hash,
                    revision,
                    json,
                    snapshot,
                    source,
                    anchor_seq,
                    anchor_hash,
                    previous.seq,
                    previous.hash.as_str(),
                ),
            )
            .await
            .map_err(driver_error)?;
            ensure!(tx.affected_rows() == 1, MISMATCH);
        }
    }
    require_projection(tx, after).await
}

#[cfg(test)]
mod tests {
    use super::{OwnedAuthorityRowV1, ProjectionColumns, matches};

    #[test]
    fn the_projection_row_must_equal_the_replayed_authority() {
        let expected = OwnedAuthorityRowV1 {
            source_id: "00000000-0000-0000-0000-000000000004".into(),
            anchor_seq: 2,
            anchor_hash: "a".repeat(64),
            incarnation_seq: 6,
            incarnation_hash: "b".repeat(64),
            incarnation_revision: 1,
            snapshot_json: "{}".into(),
            snapshot_hash: "c".repeat(64),
        };
        let exact: ProjectionColumns = (
            1,
            expected.source_id.clone().into_bytes(),
            2,
            expected.anchor_hash.clone().into_bytes(),
            Some(6),
            Some(expected.incarnation_hash.clone().into_bytes()),
            1,
            Some(b"{}".to_vec()),
            expected.snapshot_hash.clone().into_bytes(),
        );
        assert!(matches(&exact, &expected));
        let mut divergent = Vec::new();
        for change in 0..7 {
            let mut row = exact.clone();
            match change {
                0 => row.0 = 2,
                1 => row.2 = 3,
                2 => row.4 = None,
                3 => row.5 = Some("d".repeat(64).into_bytes()),
                4 => row.6 = 2,
                5 => row.7 = None,
                _ => row.8 = "e".repeat(64).into_bytes(),
            }
            divergent.push(row);
        }
        assert!(divergent.iter().all(|row| !matches(row, &expected)));
    }
}
