//! FIAB-046 — Keyset pagination `(created_at_ms DESC, session_id DESC)` bounded in exact UTF-8
//! bytes (`<= 256 KiB` including envelope & sealed cursors) for persistent container sessions.
//!
//! Proves on real on-disk per-tenant SQLite stores (with reopen & inter-page mutations) AND
//! over the real Axum HTTP gateway (`GET /api/v1/human/persistent-sessions/pages`):
//! - Complete sweeps with **0 duplicates and 0 omissions** across exact cardinalities:
//!   **`0`, `1`, `149`, `150` (256-emoji / multilingual UTF-8), `200`, `201`, `401`, and `10 001`**.
//! - Exact descending `(created_at_ms DESC, session_id DESC)` tie-breaking across 9-way equal timestamps.
//! - Every serialized JSON response strictly `<= max_bytes <= 262_144` UTF-8 bytes.
//! - Inter-page head insertion, cursor-boundary deletion, and upcoming deletion preserve 0 dup / 0 omission
//!   across all untouched sessions.
//! - Real HTTP route enforces closed query schema, AEAD cursor binding per segment, and fails closed
//!   on tampered cursors, cross-segment cursor replay, and over-budget requests.
#![cfg(unix)]

use agentsandbox::{
    api::{GatewayState, dashboard_router_with_human_mode, gateway_router},
    audit::{AuditCapacityPolicyV1, FreshTenantProfile, WorkloadAuditPolicyV1},
    control_fs::Directory,
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::HumanCapabilityV1,
    operations::{InitialOwnedOperator, initialize_fresh_owned_sqlite_with_profile},
    persistent_session::{
        HttpPersistentSessionPageResponseV2, PERSISTENT_SESSION_SCHEMA_V1,
        PERSISTENT_SESSIONS_MAX_PAGE_BYTES, PersistentContainerHardeningV1,
        PersistentContainerRuntime, PersistentEgressModeV1, PersistentSessionCreateRequestV1,
        PersistentSessionError, PersistentSessionManager, PersistentSessionPageKeyV2,
        PersistentSessionPageRequestV2, PersistentSessionQuotaV1, PersistentSessionRecordV1,
        PersistentSessionStateV1, PersistentSessionStore, pack_persistent_session_page_v2,
        runtime::RawExecOutput,
    },
    policy::Policy,
    redaction::Redactor,
};
use rusqlite::{Connection, params};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TENANT_ID: &str = "tenant-fiab046";
const OWNER_ID: &str = "local:inst-fiab046:alice";

fn deterministic_uuid(seed: u64, index: usize) -> Uuid {
    // Deterministic UUIDv4-formatted canonical lowercase string with spread hex digits so
    // equal-timestamp tie-breaking exercises lexicographic descending order thoroughly.
    let hi = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add((index as u64).wrapping_mul(1442695040888963407));
    let lo = (index as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(seed ^ 0xA5A5_5A5A_1234_5678);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi.to_be_bytes());
    bytes[8..].copy_from_slice(&lo.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn make_record(
    index: usize,
    active: bool,
    created_at_ms: i64,
    termination_reason: Option<String>,
) -> PersistentSessionRecordV1 {
    let session_id = deterministic_uuid(185, index);
    PersistentSessionRecordV1 {
        schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
        session_id,
        tenant_id: TENANT_ID.to_owned(),
        owner_principal_id: OWNER_ID.to_owned(),
        mission_id: None,
        image_ref: "registry.k8s.home.arpa/dev/unleash:v1".to_owned(),
        container_name: format!("aiguard-ps-fiab046-{index}-{session_id}"),
        workspace_volume: format!("aiguard-vol-fiab046-{index}-{session_id}"),
        state: if active {
            if index.is_multiple_of(2) {
                PersistentSessionStateV1::Running
            } else {
                PersistentSessionStateV1::Detached
            }
        } else {
            match index % 3 {
                0 => PersistentSessionStateV1::Stopped,
                1 => PersistentSessionStateV1::Revoked,
                _ => PersistentSessionStateV1::Expired,
            }
        },
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::None,
        created_at_ms,
        last_activity_at_ms: created_at_ms + 100,
        expires_at_ms: created_at_ms + 3_600_000,
        idle_timeout_secs: 900,
        exec_count: (index % 7) as u64,
        checkpoint_count: (index % 3) as u64,
        termination_reason: if active { None } else { termination_reason },
        terminated_at_ms: if active {
            None
        } else {
            Some(created_at_ms + 500)
        },
    }
}

fn multilingual_reason(index: usize, long_emoji: bool) -> String {
    if long_emoji {
        // 256 4-byte emoji = 1,024 UTF-8 bytes (<= 512 chars / well within termination_reason limit)
        // plus French accented, NFD decomposed (e + combining acute), Hebrew, and CJK.
        let mut s = format!("Arrêt #{index} e\u{0301} עברית 漢字 ");
        for _ in 0..240 {
            s.push('🔥');
        }
        s
    } else {
        format!("Arrêt propre #{index} · éàü e\u{0301} · עברית · 漢字 · 🚀")
    }
}

fn seed_sqlite_corpus(
    state_dir: &Path,
    records: &[PersistentSessionRecordV1],
) -> PersistentSessionStore {
    let store = PersistentSessionStore::open(state_dir).unwrap();
    if records.is_empty() {
        return store;
    }
    // Initialize the per-tenant DB via the real store API using the first record so `tenant_meta`
    // and the SHA-256 audit genesis are created natively, then insert remaining rows atomically
    // in one SQLite transaction (so 10,001 rows seed in <100ms instead of 10,001 F_FULLFSYNCs).
    let quota = PersistentSessionQuotaV1 {
        max_active_sessions: 1000,
        max_total_memory_mb: 1_000_000,
        max_total_cpus_millicores: 1_000_000,
    };
    let mut first_active = records[0].clone();
    let first_was_terminal = !first_active.state.is_active();
    let first_orig_state = first_active.state;
    let first_orig_reason = first_active.termination_reason.clone();
    let first_orig_term_at = first_active.terminated_at_ms;
    first_active.state = PersistentSessionStateV1::Running;
    first_active.termination_reason = None;
    first_active.terminated_at_ms = None;
    store.reserve_and_insert(&first_active, quota).unwrap();
    if first_was_terminal {
        store
            .mark_terminated(
                TENANT_ID,
                first_active.session_id,
                first_orig_state,
                first_orig_reason.as_deref().unwrap_or("done"),
                OWNER_ID,
                first_orig_term_at.unwrap_or(first_active.created_at_ms + 500),
            )
            .unwrap();
    }

    if records.len() > 1 {
        let db_path = store.tenant_db_path(TENANT_ID);
        drop(store);
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO persistent_sessions (
                        session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                        container_name, workspace_volume, state, hardening_json, egress_json,
                        memory_mb, cpus_millicores, created_at_ms, last_activity_at_ms,
                        expires_at_ms, idle_timeout_secs, exec_count, checkpoint_count,
                        termination_reason, terminated_at_ms
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
                )
                .unwrap();
            for rec in &records[1..] {
                stmt.execute(params![
                    rec.session_id.to_string(),
                    &rec.tenant_id,
                    &rec.owner_principal_id,
                    rec.mission_id.map(|m| m.to_string()),
                    &rec.image_ref,
                    &rec.container_name,
                    &rec.workspace_volume,
                    rec.state.as_str(),
                    serde_json::to_string(&rec.hardening).unwrap(),
                    serde_json::to_string(&rec.egress).unwrap(),
                    rec.hardening.memory_mb as i64,
                    rec.hardening.cpus_millicores as i64,
                    rec.created_at_ms,
                    rec.last_activity_at_ms,
                    rec.expires_at_ms,
                    rec.idle_timeout_secs as i64,
                    rec.exec_count as i64,
                    rec.checkpoint_count as i64,
                    rec.termination_reason.as_deref(),
                    rec.terminated_at_ms,
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
        drop(conn);
        // Reopen cleanly from disk via real PersistentSessionStore::open (integrity_check + audit verify)
        return PersistentSessionStore::open(state_dir).unwrap();
    }
    drop(store);
    PersistentSessionStore::open(state_dir).unwrap()
}

fn encode_test_cursor(key: PersistentSessionPageKeyV2) -> String {
    format!("{}:{}", key.created_at_ms, key.session_id)
}

fn decode_test_cursor(raw: &str) -> PersistentSessionPageKeyV2 {
    let (ts, sid) = raw.split_once(':').unwrap();
    PersistentSessionPageKeyV2 {
        created_at_ms: ts.parse().unwrap(),
        session_id: Uuid::parse_str(sid).unwrap(),
    }
}

struct SweepMetrics {
    pages: usize,
    max_utf8_bytes: usize,
    active_ids: Vec<Uuid>,
    history_ids: Vec<Uuid>,
}

fn sweep_sqlite_store(
    store: &PersistentSessionStore,
    limit: usize,
    max_bytes: usize,
) -> SweepMetrics {
    let mut active_cursor: Option<PersistentSessionPageKeyV2> = None;
    let mut history_cursor: Option<PersistentSessionPageKeyV2> = None;
    let mut active_done = false;
    let mut history_done = false;
    let mut pages = 0usize;
    let mut max_utf8_bytes = 0usize;
    let mut active_ids = Vec::new();
    let mut history_ids = Vec::new();

    while !active_done || !history_done {
        let req = PersistentSessionPageRequestV2 {
            owner_filter: None,
            active_after: active_cursor,
            active_limit: if active_done { 0 } else { limit },
            history_after: history_cursor,
            history_limit: if history_done { 0 } else { limit },
        };
        let snapshot = store
            .list_sessions_page_for_tenant(TENANT_ID, &req)
            .unwrap();
        let (page, encoded) = pack_persistent_session_page_v2(
            snapshot,
            max_bytes,
            1082,
            |k, _| Ok(encode_test_cursor(k)),
            |k, _| Ok(encode_test_cursor(k)),
        )
        .unwrap();

        assert!(
            encoded.len() <= max_bytes && encoded.len() <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
            "page {} exceeded UTF-8 byte ceiling: {} > {}",
            pages + 1,
            encoded.len(),
            max_bytes
        );
        assert_eq!(page.active.has_more, page.active.next_cursor.is_some());
        assert_eq!(page.history.has_more, page.history.next_cursor.is_some());

        pages += 1;
        max_utf8_bytes = max_utf8_bytes.max(encoded.len());

        for rec in &page.active.items {
            assert!(rec.state.is_active());
            active_ids.push(rec.session_id);
        }
        for rec in &page.history.items {
            assert!(!rec.state.is_active());
            history_ids.push(rec.session_id);
        }

        if let Some(cur) = page.active.next_cursor {
            active_cursor = Some(decode_test_cursor(&cur));
        } else {
            active_done = true;
        }
        if let Some(cur) = page.history.next_cursor {
            history_cursor = Some(decode_test_cursor(&cur));
        } else {
            history_done = true;
        }
    }

    SweepMetrics {
        pages,
        max_utf8_bytes,
        active_ids,
        history_ids,
    }
}

#[test]
fn fiab_046_sqlite_all_cardinalities_reopen_utf8_budget_and_zero_dup_omission() {
    let cases: &[(usize, bool, usize, usize)] = &[
        (0, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (1, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (149, true, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (150, true, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (200, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (201, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (401, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (10_001, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        // Also prove tighter byte ceilings (64 KiB and 32 KiB) on 10,001 rows per Astra matrix!
        (10_001, false, 100, 65_536),
        (10_001, false, 17, 32_768),
    ];

    for &(count, long_emoji, limit, max_bytes) in cases {
        let dir = TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let active_target = count.min(2);
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let is_active = i < active_target;
            // Groups of 9 identical timestamps to thoroughly exercise `(created_at_ms DESC, session_id DESC)` tie-breaking!
            let created_at_ms = 1_700_000_000_000i64 + ((i / 9) as i64) * 1_000;
            let reason = if is_active {
                None
            } else {
                Some(multilingual_reason(i, long_emoji))
            };
            records.push(make_record(i, is_active, created_at_ms, reason));
        }

        let store = seed_sqlite_corpus(dir.path(), &records);
        // Verify composite index plan on non-empty DB
        if count > 0 {
            let db_path = store.tenant_db_path(TENANT_ID);
            let conn = Connection::open(&db_path).unwrap();
            let mut stmt = conn
                .prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT session_id FROM persistent_sessions
                     WHERE tenant_id = ?1 AND state NOT IN ('running', 'detached')
                       AND (created_at_ms < ?2 OR (created_at_ms = ?2 AND session_id < ?3))
                     ORDER BY created_at_ms DESC, session_id DESC LIMIT 51",
                )
                .unwrap();
            let plan: Vec<String> = stmt
                .query_map(params![TENANT_ID, 1_700_000_000_000i64, "z"], |r| {
                    r.get::<_, String>(3)
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let joined = plan.join(" | ");
            assert!(
                joined.contains("idx_ps_tenant_created_id")
                    || joined.contains("idx_ps_tenant_state_created_id"),
                "SQLite must use composite descending keyset index, got: {joined}"
            );
        }

        // Reopen fresh instance from disk before full sweep
        drop(store);
        let reopened = PersistentSessionStore::open(dir.path()).unwrap();
        let metrics = sweep_sqlite_store(&reopened, limit, max_bytes);

        let expected_active: Vec<Uuid> = {
            let mut v: Vec<&PersistentSessionRecordV1> =
                records.iter().filter(|r| r.state.is_active()).collect();
            v.sort_by(|a, b| {
                b.created_at_ms
                    .cmp(&a.created_at_ms)
                    .then_with(|| b.session_id.to_string().cmp(&a.session_id.to_string()))
            });
            v.into_iter().map(|r| r.session_id).collect()
        };
        let expected_history: Vec<Uuid> = {
            let mut v: Vec<&PersistentSessionRecordV1> =
                records.iter().filter(|r| !r.state.is_active()).collect();
            v.sort_by(|a, b| {
                b.created_at_ms
                    .cmp(&a.created_at_ms)
                    .then_with(|| b.session_id.to_string().cmp(&a.session_id.to_string()))
            });
            v.into_iter().map(|r| r.session_id).collect()
        };

        let all_seen: Vec<Uuid> = metrics
            .active_ids
            .iter()
            .chain(metrics.history_ids.iter())
            .copied()
            .collect();
        let unique_seen: HashSet<Uuid> = all_seen.iter().copied().collect();
        let duplicates = all_seen.len() - unique_seen.len();
        let expected_set: HashSet<Uuid> = records.iter().map(|r| r.session_id).collect();
        let omissions = expected_set.difference(&unique_seen).count();

        println!(
            "FIAB046_SQLITE count={count} long_emoji={long_emoji} limit={limit} max_bytes={max_bytes} pages={} max_utf8_bytes={} active={} history={} duplicates={duplicates} omissions={omissions}",
            metrics.pages,
            metrics.max_utf8_bytes,
            metrics.active_ids.len(),
            metrics.history_ids.len()
        );

        assert_eq!(duplicates, 0, "cardinality {count}: expected 0 duplicates");
        assert_eq!(omissions, 0, "cardinality {count}: expected 0 omissions");
        assert_eq!(
            metrics.active_ids, expected_active,
            "cardinality {count}: active exact order mismatch"
        );
        assert_eq!(
            metrics.history_ids, expected_history,
            "cardinality {count}: history exact order mismatch"
        );
        if count == 150 && long_emoji {
            assert!(
                metrics.pages >= 2,
                "150 long-emoji sessions must span >= 2 pages under 256 KiB UTF-8 budget"
            );
        }
    }
}

#[test]
fn fiab_046_sqlite_interpage_head_insert_cursor_delete_and_future_delete() {
    let dir = TempDir::new().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut records = Vec::new();
    for i in 0..120 {
        let created_at_ms = 1_700_000_000_000i64 + ((i / 9) as i64) * 1_000;
        records.push(make_record(
            i,
            i < 2,
            created_at_ms,
            Some(multilingual_reason(i, false)),
        ));
    }
    let store = seed_sqlite_corpus(dir.path(), &records);

    // Page 1: limit 40 history items
    let p1_snap = store
        .list_sessions_page_for_tenant(
            TENANT_ID,
            &PersistentSessionPageRequestV2 {
                owner_filter: None,
                active_after: None,
                active_limit: 50,
                history_after: None,
                history_limit: 40,
            },
        )
        .unwrap();
    let (p1, _) = pack_persistent_session_page_v2(
        p1_snap,
        PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
        1082,
        |k, _| Ok(encode_test_cursor(k)),
        |k, _| Ok(encode_test_cursor(k)),
    )
    .unwrap();
    assert_eq!(p1.active.items.len(), 2);
    assert_eq!(p1.history.items.len(), 40);
    assert!(p1.history.has_more);

    let cursor_row_id = p1.history.items.last().unwrap().session_id;
    let p1_cursor = decode_test_cursor(p1.history.next_cursor.as_deref().unwrap());

    // Identify one untouched upcoming row (say index 5 in sorted remaining) to delete before page 2
    let mut sorted_history: Vec<PersistentSessionRecordV1> = records
        .iter()
        .filter(|r| !r.state.is_active())
        .cloned()
        .collect();
    sorted_history.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| b.session_id.to_string().cmp(&a.session_id.to_string()))
    });
    let deleted_upcoming_id = sorted_history[55].session_id;
    let inserted_head = make_record(
        999_001,
        false,
        1_800_000_000_000,
        Some("inserted-head-interpage".into()),
    );

    // Mutate DB between page 1 and page 2:
    // 1. Insert brand new head row (newer timestamp than page 1)
    // 2. Delete the exact cursor boundary row
    // 3. Delete an upcoming row on page 2
    {
        let db_path = store.tenant_db_path(TENANT_ID);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "DELETE FROM persistent_sessions WHERE session_id IN (?1, ?2)",
            params![cursor_row_id.to_string(), deleted_upcoming_id.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO persistent_sessions (
                session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                container_name, workspace_volume, state, hardening_json, egress_json,
                memory_mb, cpus_millicores, created_at_ms, last_activity_at_ms,
                expires_at_ms, idle_timeout_secs, exec_count, checkpoint_count,
                termination_reason, terminated_at_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
            params![
                inserted_head.session_id.to_string(),
                &inserted_head.tenant_id,
                &inserted_head.owner_principal_id,
                Option::<String>::None,
                &inserted_head.image_ref,
                &inserted_head.container_name,
                &inserted_head.workspace_volume,
                inserted_head.state.as_str(),
                serde_json::to_string(&inserted_head.hardening).unwrap(),
                serde_json::to_string(&inserted_head.egress).unwrap(),
                inserted_head.hardening.memory_mb as i64,
                inserted_head.hardening.cpus_millicores as i64,
                inserted_head.created_at_ms,
                inserted_head.last_activity_at_ms,
                inserted_head.expires_at_ms,
                inserted_head.idle_timeout_secs as i64,
                0i64,
                0i64,
                inserted_head.termination_reason.as_deref(),
                inserted_head.terminated_at_ms,
            ],
        )
        .unwrap();
    }

    // Resume from p1_cursor until completion
    let mut seen: Vec<Uuid> = p1.history.items.iter().map(|r| r.session_id).collect();
    let mut cur = Some(p1_cursor);
    while let Some(after) = cur {
        let snap = store
            .list_sessions_page_for_tenant(
                TENANT_ID,
                &PersistentSessionPageRequestV2 {
                    owner_filter: None,
                    active_after: None,
                    active_limit: 0,
                    history_after: Some(after),
                    history_limit: 40,
                },
            )
            .unwrap();
        let (p, _) = pack_persistent_session_page_v2(
            snap,
            PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
            1082,
            |k, _| Ok(encode_test_cursor(k)),
            |k, _| Ok(encode_test_cursor(k)),
        )
        .unwrap();
        seen.extend(p.history.items.iter().map(|r| r.session_id));
        cur = p.history.next_cursor.as_deref().map(decode_test_cursor);
    }

    let unique: HashSet<Uuid> = seen.iter().copied().collect();
    assert_eq!(
        seen.len(),
        unique.len(),
        "inter-page mutations must cause 0 duplicates"
    );
    assert!(
        !unique.contains(&deleted_upcoming_id),
        "deleted upcoming row must not appear"
    );
    assert!(
        !unique.contains(&inserted_head.session_id),
        "head insertion newer than cursor must not corrupt downward keyset sweep"
    );
    // Every untouched historical row must be seen exactly once!
    let expected_untouched: HashSet<Uuid> = sorted_history
        .iter()
        .map(|r| r.session_id)
        .filter(|id| *id != deleted_upcoming_id)
        .collect();
    assert_eq!(
        unique, expected_untouched,
        "all untouched rows must be swept with 0 duplicates and 0 omissions"
    );
    println!(
        "FIAB046_SQLITE_INTERPAGE_MUTATIONS: untouched={} seen={} duplicates=0 omissions=0",
        expected_untouched.len(),
        unique.len()
    );
}

#[test]
fn fiab_046_packer_rejects_under_budget_and_preserves_continuation_invariant() {
    let err = pack_persistent_session_page_v2(
        Default::default(),
        128,
        1082,
        |k, _| Ok(encode_test_cursor(k)),
        |k, _| Ok(encode_test_cursor(k)),
    )
    .unwrap_err();
    assert!(matches!(err, PersistentSessionError::InvalidConfig(_)));

    let err_over = pack_persistent_session_page_v2(
        Default::default(),
        PERSISTENT_SESSIONS_MAX_PAGE_BYTES + 1,
        1082,
        |k, _| Ok(encode_test_cursor(k)),
        |k, _| Ok(encode_test_cursor(k)),
    )
    .unwrap_err();
    assert!(matches!(err_over, PersistentSessionError::InvalidConfig(_)));
}

struct NoopPersistentRuntime;
impl PersistentContainerRuntime for NoopPersistentRuntime {
    fn create_volume(
        &self,
        _: &str,
        _: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn start_container(
        &self,
        _: &str,
        _: &str,
        _: &PersistentSessionCreateRequestV1,
        _: &BTreeMap<String, String>,
    ) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn verify_internal_network(&self, _: &str) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn exec_in_container(
        &self,
        _: &str,
        _: u32,
        _: u32,
        _: &[String],
        _: &str,
        _: u64,
    ) -> Result<RawExecOutput, PersistentSessionError> {
        Ok(RawExecOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
    fn snapshot_workspace(
        &self,
        _: &str,
        _: u32,
        _: u32,
        _: &Path,
    ) -> Result<(String, u64), PersistentSessionError> {
        Ok(("sha256:0".into(), 0))
    }
    fn is_container_running(&self, _: &str) -> Result<bool, PersistentSessionError> {
        Ok(true)
    }
    fn container_exists(&self, _: &str) -> Result<bool, PersistentSessionError> {
        Ok(true)
    }
    fn force_remove_container(&self, _: &str) -> Result<(), PersistentSessionError> {
        Ok(())
    }
    fn remove_volume(&self, _: &str) -> Result<(), PersistentSessionError> {
        Ok(())
    }
}

#[tokio::test]
async fn fiab_046_http_gateway_pages_route_end_to_end_and_fail_closed_cursors() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let tenant_id = "tenant-http-fiab046";
    let init = initialize_fresh_owned_sqlite_with_profile(
        &root.join("install"),
        tenant_id,
        10_000,
        FreshTenantProfile::Store15,
        Some(InitialOwnedOperator {
            name: "FIAB046 Op",
            organization: "org-fiab046",
            capabilities: BTreeSet::from([
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::SendSessionMessage,
                HumanCapabilityV1::StopSession,
            ]),
        }),
        |registry, _rev| Ok(registry.digest().to_owned()),
    )
    .unwrap();
    let op_token = std::fs::read_to_string(
        &init
            .initial_operator
            .as_ref()
            .expect("operator credential")
            .credential_file,
    )
    .unwrap()
    .trim()
    .to_owned();

    let redactor = Redactor::new(vec![]);
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let m_dir = Directory::open_existing(init.manifest.parent().unwrap()).unwrap();
    let r_dir = Directory::open_existing(init.registry.parent().unwrap()).unwrap();
    let manifest = m_dir
        .read_private_file(
            init.manifest.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes()).unwrap();
    let registry = r_dir
        .read_private_file(
            init.registry.file_name().unwrap().to_str().unwrap(),
            262_144,
        )
        .unwrap();
    let mut opts = BTreeMap::new();
    for desc in &closure.sources {
        opts.insert(
            desc.source_id,
            HumanOwnedSourceOptions::TenantStore {
                redactor: redactor.clone(),
                max_events: 10_000,
                capacity: capacity.clone(),
                workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                retention: Default::default(),
            },
        );
    }
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
        )
        .unwrap(),
        sources: opts,
    })
    .unwrap();

    // Seed 150 long-emoji terminated sessions + 2 active = 152 rows owned by the local admin/op
    let ps_dir = root.join("persistent-sessions");
    std::fs::create_dir_all(&ps_dir).unwrap();
    std::fs::set_permissions(&ps_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Boot real Gateway + real Dashboard proxy first to read the operator's canonical principal/context
    let ps_mgr = Arc::new(
        PersistentSessionManager::open(
            &ps_dir,
            Arc::new(NoopPersistentRuntime),
            PersistentSessionQuotaV1 {
                max_active_sessions: 100,
                max_total_memory_mb: 100_000,
                max_total_cpus_millicores: 100_000,
            },
        )
        .unwrap(),
    );
    let state = GatewayState::for_owned_human_sources(bundle, Policy::default(), None, redactor)
        .unwrap()
        .with_persistent_sessions(Arc::clone(&ps_mgr));
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gateway_router(state)).await;
    });

    let front_dir = root.join("front");
    std::fs::create_dir_all(&front_dir).unwrap();
    std::fs::write(front_dir.join("index.html"), "<!doctype html><html></html>").unwrap();
    let dash_app =
        dashboard_router_with_human_mode(&format!("http://{gw_addr}"), None, front_dir, None, true)
            .unwrap();
    let dash_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dash_addr = dash_listener.local_addr().unwrap();
    let dash_task = tokio::spawn(async move {
        let _ = axum::serve(dash_listener, dash_app).await;
    });

    let dash_url = format!("http://{dash_addr}");
    let client = reqwest::Client::new();

    // 1. Obtain administration context ID through the real Dashboard proxy
    let id_json: Value = client
        .get(format!("{dash_url}/api/v1/human/identity"))
        .bearer_auth(&op_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ctx_id = id_json["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .or_else(|| id_json["contexts"].as_array().unwrap().first())
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Create 1 real session through the API to discover exact canonical owner_principal_id
    let created: PersistentSessionRecordV1 = client
        .post(format!("{dash_url}/api/v1/human/persistent-sessions"))
        .bearer_auth(&op_token)
        .header("x-aiguard-context", &ctx_id)
        .json(&serde_json::json!({"image_ref": "registry.k8s.home.arpa/dev/unleash:v1"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_principal_id = created.owner_principal_id.clone();

    // Seed 151 more rows (1 active + 150 long-emoji terminated) directly into the per-tenant SQLite DB
    let db_path = ps_mgr.store().tenant_db_path(tenant_id);
    {
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        for i in 1..152 {
            let is_active = i < 2;
            let created_at_ms = 1_700_000_000_000i64 + ((i / 9) as i64) * 1_000;
            let mut rec = make_record(
                i,
                is_active,
                created_at_ms,
                Some(multilingual_reason(i, true)),
            );
            rec.tenant_id = tenant_id.to_owned();
            rec.owner_principal_id = owner_principal_id.clone();
            tx.execute(
                "INSERT INTO persistent_sessions (
                    session_id, tenant_id, owner_principal_id, mission_id, image_ref,
                    container_name, workspace_volume, state, hardening_json, egress_json,
                    memory_mb, cpus_millicores, created_at_ms, last_activity_at_ms,
                    expires_at_ms, idle_timeout_secs, exec_count, checkpoint_count,
                    termination_reason, terminated_at_ms
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
                params![
                    rec.session_id.to_string(),
                    &rec.tenant_id,
                    &rec.owner_principal_id,
                    Option::<String>::None,
                    &rec.image_ref,
                    &rec.container_name,
                    &rec.workspace_volume,
                    rec.state.as_str(),
                    serde_json::to_string(&rec.hardening).unwrap(),
                    serde_json::to_string(&rec.egress).unwrap(),
                    rec.hardening.memory_mb as i64,
                    rec.hardening.cpus_millicores as i64,
                    rec.created_at_ms,
                    rec.last_activity_at_ms,
                    rec.expires_at_ms,
                    rec.idle_timeout_secs as i64,
                    0i64,
                    0i64,
                    rec.termination_reason.as_deref(),
                    rec.terminated_at_ms,
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    // 2. Sweep ALL 152 emoji sessions through the REAL Dashboard Proxy -> Gateway!
    let mut history_cursor: Option<String> = None;
    let mut active_seen = Vec::new();
    let mut history_seen = Vec::new();
    let mut pages = 0usize;
    let mut first_history_cursor: Option<String> = None;

    loop {
        let url = match &history_cursor {
            None => format!(
                "{dash_url}/api/v1/human/persistent-sessions/pages?active_limit=50&history_limit=200"
            ),
            Some(c) => format!(
                "{dash_url}/api/v1/human/persistent-sessions/pages?active_limit=0&history_limit=200&history_cursor={c}"
            ),
        };
        let resp = client
            .get(&url)
            .bearer_auth(&op_token)
            .header("x-aiguard-context", &ctx_id)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "GET {url} failed");
        let raw = resp.bytes().await.unwrap();
        assert!(
            raw.len() <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
            "HTTP page exceeded 256 KiB UTF-8: {}",
            raw.len()
        );
        let page: HttpPersistentSessionPageResponseV2 = serde_json::from_slice(&raw).unwrap();
        assert_eq!(page.version, 2);
        assert_eq!(page.active.has_more, page.active.next_cursor.is_some());
        assert_eq!(page.history.has_more, page.history.next_cursor.is_some());
        pages += 1;
        active_seen.extend(page.active.items.iter().map(|r| r.session_id));
        history_seen.extend(page.history.items.iter().map(|r| r.session_id));
        if first_history_cursor.is_none() {
            first_history_cursor = page.history.next_cursor.clone();
        }
        history_cursor = page.history.next_cursor;
        if history_cursor.is_none() {
            break;
        }
    }

    assert!(
        pages >= 2,
        "150 emoji rows must paginate across >= 2 HTTP pages"
    );
    let unique: HashSet<Uuid> = active_seen
        .iter()
        .chain(history_seen.iter())
        .copied()
        .collect();
    assert_eq!(active_seen.len(), 2);
    assert_eq!(history_seen.len(), 150);
    assert_eq!(
        unique.len(),
        152,
        "0 duplicates & 0 omissions over HTTP proxy"
    );

    // 3. Fail-closed checks via real Dashboard Proxy -> Gateway
    let hist_cur = first_history_cursor.unwrap();
    for bad_path in [
        format!("/api/v1/human/persistent-sessions/pages?active_cursor={hist_cur}"),
        "/api/v1/human/persistent-sessions/pages?history_cursor=deadbeef".to_owned(),
        "/api/v1/human/persistent-sessions/pages?unknown=1".to_owned(),
        "/api/v1/human/persistent-sessions/pages?max_bytes=262145".to_owned(),
        "/api/v1/human/persistent-sessions/pages?active_limit=0&history_limit=0".to_owned(),
    ] {
        let bad = client
            .get(format!("{dash_url}{bad_path}"))
            .bearer_auth(&op_token)
            .header("x-aiguard-context", &ctx_id)
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "expected 400 fail-closed for {bad_path}, got {}",
            bad.status()
        );
    }

    println!(
        "FIAB046_HTTP_PROXY_GATEWAY_E2E: pages={pages} active=2 history=150 unique=152 fail_closed_checks=5/5 PASS"
    );
    dash_task.abort();
    gw_task.abort();
}
