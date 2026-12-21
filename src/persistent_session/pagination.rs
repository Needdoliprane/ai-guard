//! Keyset pagination and exact UTF-8 byte-budget packing for persistent container sessions (`FIAB-046`).
//!
//! Invariants (fail-closed):
//! - Strictly ordered by `(created_at_ms DESC, session_id DESC)` — zero `OFFSET`, zero nondeterminism.
//! - Partitioned into two disjoint segments (`active` = `running|detached`, `history` = terminal states).
//! - Exact UTF-8 serialized byte ceiling `<= 262_144` bytes (256 KiB) covering the ENTIRE JSON
//!   envelope, records, metadata, and opaque sealed cursors (never UTF-16 code units).
//! - Never emits `has_more = true` without a matching non-null `next_cursor`, and never emits a
//!   `next_cursor` without at least one item in that segment to advance from.

use super::{PersistentSessionError, PersistentSessionRecordV1};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const PERSISTENT_SESSIONS_MAX_PAGE_ITEMS: usize = 200;
pub const PERSISTENT_SESSIONS_DEFAULT_PAGE_ITEMS: usize = 50;
pub const PERSISTENT_SESSIONS_MAX_PAGE_BYTES: usize = 262_144;
pub const PERSISTENT_SESSIONS_MIN_PAGE_BYTES: usize = 4_096;

/// Deterministic keyset position in descending `(created_at_ms DESC, session_id DESC)` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentSessionPageKeyV2 {
    pub created_at_ms: i64,
    pub session_id: Uuid,
}

impl PersistentSessionPageKeyV2 {
    pub fn from_record(record: &PersistentSessionRecordV1) -> Self {
        Self {
            created_at_ms: record.created_at_ms,
            session_id: record.session_id,
        }
    }
}

/// Bounded keyset query for a single consistent snapshot read across active & history segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentSessionPageRequestV2 {
    pub owner_filter: Option<String>,
    pub active_after: Option<PersistentSessionPageKeyV2>,
    pub active_limit: usize,
    pub history_after: Option<PersistentSessionPageKeyV2>,
    pub history_limit: usize,
}

impl PersistentSessionPageRequestV2 {
    pub fn validate(&self) -> Result<(), PersistentSessionError> {
        if self.active_limit > PERSISTENT_SESSIONS_MAX_PAGE_ITEMS
            || self.history_limit > PERSISTENT_SESSIONS_MAX_PAGE_ITEMS
        {
            return Err(PersistentSessionError::InvalidConfig(format!(
                "page limit must not exceed {PERSISTENT_SESSIONS_MAX_PAGE_ITEMS}"
            )));
        }
        if self.active_limit == 0 && self.history_limit == 0 {
            return Err(PersistentSessionError::InvalidConfig(
                "at least one of active_limit or history_limit must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Raw segment slice read from the durable store (`LIMIT limit + 1`).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PersistentSessionSegmentSliceV2 {
    pub items: Vec<PersistentSessionRecordV1>,
    pub has_more: bool,
}

/// Point-in-time snapshot of both segments returned from one store transaction.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PersistentSessionPagesSnapshotV2 {
    pub active: PersistentSessionSegmentSliceV2,
    pub history: PersistentSessionSegmentSliceV2,
}

/// Closed V2 wire segment inside [`HttpPersistentSessionPageResponseV2`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPersistentSessionSegmentV2 {
    pub items: Vec<PersistentSessionRecordV1>,
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

/// Closed V2 wire envelope for `GET /api/v1/human/persistent-sessions/pages`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPersistentSessionPageResponseV2 {
    pub version: u8,
    pub max_bytes: usize,
    pub active: HttpPersistentSessionSegmentV2,
    pub history: HttpPersistentSessionSegmentV2,
}

/// Pack a store snapshot into an exact UTF-8 byte-bounded V2 page response (`<= max_bytes <= 262_144`),
/// sealing cursors for any truncated or further-continuable segment.
///
/// `cursor_wire_len_hint` should be the fixed/upper-bound byte length of a sealed cursor string
/// (e.g. `HUMAN_CURSOR_HEX_BYTES`). The final serialized UTF-8 byte vector is always checked against
/// `max_bytes` AFTER real cursor sealing, shrinking items if needed so the serialized wire payload
/// can NEVER exceed `max_bytes`.
pub fn pack_persistent_session_page_v2<FA, FH>(
    snapshot: PersistentSessionPagesSnapshotV2,
    max_bytes: usize,
    cursor_wire_len_hint: usize,
    mut seal_active: FA,
    mut seal_history: FH,
) -> Result<(HttpPersistentSessionPageResponseV2, Vec<u8>), PersistentSessionError>
where
    FA: FnMut(PersistentSessionPageKeyV2, usize) -> Result<String, PersistentSessionError>,
    FH: FnMut(PersistentSessionPageKeyV2, usize) -> Result<String, PersistentSessionError>,
{
    if !(PERSISTENT_SESSIONS_MIN_PAGE_BYTES..=PERSISTENT_SESSIONS_MAX_PAGE_BYTES)
        .contains(&max_bytes)
    {
        return Err(PersistentSessionError::InvalidConfig(format!(
            "max_bytes must be within {PERSISTENT_SESSIONS_MIN_PAGE_BYTES}..={PERSISTENT_SESSIONS_MAX_PAGE_BYTES}"
        )));
    }

    // Measure worst-case empty envelope overhead with two full-length placeholder cursors.
    let placeholder_cursor = "0".repeat(cursor_wire_len_hint);
    let empty_with_cursors = HttpPersistentSessionPageResponseV2 {
        version: 2,
        max_bytes,
        active: HttpPersistentSessionSegmentV2 {
            items: Vec::new(),
            has_more: true,
            next_cursor: Some(placeholder_cursor.clone()),
        },
        history: HttpPersistentSessionSegmentV2 {
            items: Vec::new(),
            has_more: true,
            next_cursor: Some(placeholder_cursor),
        },
    };
    let base_overhead = serde_json::to_vec(&empty_with_cursors)
        .map_err(|e| PersistentSessionError::Store(format!("measure page envelope: {e}")))?
        .len();
    if base_overhead >= max_bytes {
        return Err(PersistentSessionError::InvalidConfig(
            "max_bytes too small for paginated envelope and cursors".into(),
        ));
    }

    let active_sizes: Vec<usize> = snapshot
        .active
        .items
        .iter()
        .map(|rec| {
            serde_json::to_vec(rec)
                .map(|b| b.len() + 1)
                .map_err(|e| PersistentSessionError::Store(format!("measure active row: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let history_sizes: Vec<usize> = snapshot
        .history
        .items
        .iter()
        .map(|rec| {
            serde_json::to_vec(rec)
                .map(|b| b.len() + 1)
                .map_err(|e| PersistentSessionError::Store(format!("measure history row: {e}")))
        })
        .collect::<Result<_, _>>()?;

    let mut used = base_overhead;
    // Reserve space for at least 1 history item when history is non-empty so active never starves
    // history into an un-advanceable empty page with `has_more = true`.
    let history_reserve = history_sizes.first().copied().unwrap_or(0);
    let active_ceiling = max_bytes.saturating_sub(history_reserve);

    let mut active_take = 0usize;
    for &sz in &active_sizes {
        if used.saturating_add(sz) <= active_ceiling {
            used = used.saturating_add(sz);
            active_take += 1;
        } else {
            break;
        }
    }
    if active_take == 0 && !active_sizes.is_empty() {
        // Cannot fit even 1 active + 1 history inside max_bytes; try fitting 1 active alone if
        // history is empty, otherwise fail closed explicitly rather than dropping a cursor.
        if history_sizes.is_empty() && used.saturating_add(active_sizes[0]) <= max_bytes {
            used = used.saturating_add(active_sizes[0]);
            active_take = 1;
        } else {
            return Err(PersistentSessionError::InvalidConfig(
                "page byte budget too small to advance active segment without dropping continuation"
                    .into(),
            ));
        }
    }

    let mut history_take = 0usize;
    for &sz in &history_sizes {
        if used.saturating_add(sz) <= max_bytes {
            used = used.saturating_add(sz);
            history_take += 1;
        } else {
            break;
        }
    }
    if history_take == 0 && !history_sizes.is_empty() {
        return Err(PersistentSessionError::InvalidConfig(
            "page byte budget too small to advance history segment without dropping continuation"
                .into(),
        ));
    }

    let mut active_items: Vec<PersistentSessionRecordV1> = snapshot
        .active
        .items
        .into_iter()
        .take(active_take)
        .collect();
    let mut history_items: Vec<PersistentSessionRecordV1> = snapshot
        .history
        .items
        .into_iter()
        .take(history_take)
        .collect();
    let mut active_has_more = snapshot.active.has_more || active_take < active_sizes.len();
    let mut history_has_more = snapshot.history.has_more || history_take < history_sizes.len();

    // Final exact UTF-8 verification loop with real sealed cursors (handles any variable-length
    // custom sealer or exact JSON overhead without ever exceeding `max_bytes`).
    loop {
        let approx_bytes = used;
        let active_next_cursor = if active_has_more {
            let last = active_items.last().ok_or_else(|| {
                PersistentSessionError::Store(
                    "invariant violation: active has_more without items".into(),
                )
            })?;
            Some(seal_active(
                PersistentSessionPageKeyV2::from_record(last),
                approx_bytes,
            )?)
        } else {
            None
        };
        let history_next_cursor = if history_has_more {
            let last = history_items.last().ok_or_else(|| {
                PersistentSessionError::Store(
                    "invariant violation: history has_more without items".into(),
                )
            })?;
            Some(seal_history(
                PersistentSessionPageKeyV2::from_record(last),
                approx_bytes,
            )?)
        } else {
            None
        };

        let response = HttpPersistentSessionPageResponseV2 {
            version: 2,
            max_bytes,
            active: HttpPersistentSessionSegmentV2 {
                items: active_items.clone(),
                has_more: active_has_more,
                next_cursor: active_next_cursor,
            },
            history: HttpPersistentSessionSegmentV2 {
                items: history_items.clone(),
                has_more: history_has_more,
                next_cursor: history_next_cursor,
            },
        };
        let encoded = serde_json::to_vec(&response)
            .map_err(|e| PersistentSessionError::Store(format!("encode page v2: {e}")))?;
        if encoded.len() <= max_bytes {
            debug_assert!(encoded.len() <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES);
            debug_assert_eq!(
                response.active.has_more,
                response.active.next_cursor.is_some()
            );
            debug_assert_eq!(
                response.history.has_more,
                response.history.next_cursor.is_some()
            );
            return Ok((response, encoded));
        }

        // Shrink one item while guaranteeing every non-empty segment still advances by >= 1 row.
        if history_items.len() > 1 {
            history_items.pop();
            history_has_more = true;
            used = encoded.len();
        } else if active_items.len() > 1 {
            active_items.pop();
            active_has_more = true;
            used = encoded.len();
        } else {
            return Err(PersistentSessionError::InvalidConfig(
                "serialized page exceeds max_bytes even with minimum 1 row per segment".into(),
            ));
        }
    }
}
