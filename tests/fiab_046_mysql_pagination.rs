//! FIAB-046 — Real MySQL 8.4 keyset pagination qualification (`0`, `1`, `149`, `150` Unicode/emoji,
//! `200`, `201`, `401`, and `10 001` sessions, reopen, inter-page inserts & deletes, `0` duplicates,
//! `0` omissions, exact UTF-8 `<= 256 KiB` byte ceiling) + MySQL 8.4 HA `GET_LOCK` concurrency proof.
//!
//! Runs against a live MySQL 8.4 server configured via `AIGUARD_FIAB046_MYSQL_URL`
//! (e.g. `mysql://root:pass@127.0.0.1:33060/aiguard_fiab046`).

use agentsandbox::persistent_session::{
    MySqlPersistentSessionStore, PERSISTENT_SESSION_SCHEMA_V1, PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
    PersistentContainerHardeningV1, PersistentEgressModeV1, PersistentSessionPageKeyV2,
    PersistentSessionPageRequestV2, PersistentSessionRecordV1, PersistentSessionStateV1,
    pack_persistent_session_page_v2,
};
use mysql_async::{Opts, OptsBuilder, Pool, SslOpts, prelude::Queryable};
use std::collections::HashSet;
use uuid::Uuid;

fn mysql_url() -> Option<String> {
    std::env::var("AIGUARD_FIAB046_MYSQL_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn mysql_opts(url: &str) -> Opts {
    let base = Opts::from_url(url).unwrap();
    if let Ok(ca_path) = std::env::var("AIGUARD_FIAB046_MYSQL_CA_FILE")
        && !ca_path.trim().is_empty()
    {
        let ca_bytes = std::fs::read(ca_path.trim()).expect("read AIGUARD_FIAB046_MYSQL_CA_FILE");
        let tls = SslOpts::default()
            .with_disable_built_in_roots(true)
            .with_root_certs(vec![ca_bytes.into()]);
        return Opts::from(OptsBuilder::from_opts(base).ssl_opts(tls));
    }
    base
}

fn deterministic_uuid(seed: u64, index: usize) -> Uuid {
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
    tenant_id: &str,
    index: usize,
    active: bool,
    created_at_ms: i64,
    long_emoji: bool,
) -> PersistentSessionRecordV1 {
    let session_id = deterministic_uuid(185, index);
    let reason = if active {
        None
    } else if long_emoji {
        let mut s = format!("Arrêt #{index} e\u{0301} עברית 漢字 ");
        for _ in 0..240 {
            s.push('🔥');
        }
        Some(s)
    } else {
        Some(format!(
            "Arrêt propre #{index} · éàü e\u{0301} · עברית · 漢字 · 🚀"
        ))
    };
    PersistentSessionRecordV1 {
        schema_version: PERSISTENT_SESSION_SCHEMA_V1.to_owned(),
        session_id,
        tenant_id: tenant_id.to_owned(),
        owner_principal_id: "local:inst-mysql:alice".to_owned(),
        mission_id: None,
        image_ref: "registry.k8s.home.arpa/dev/unleash:v1".to_owned(),
        container_name: format!("aiguard-ps-mysql-{index}-{session_id}"),
        workspace_volume: format!("aiguard-vol-mysql-{index}-{session_id}"),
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
        termination_reason: reason,
        terminated_at_ms: if active {
            None
        } else {
            Some(created_at_ms + 500)
        },
    }
}

fn encode_cur(k: PersistentSessionPageKeyV2) -> String {
    format!("{}:{}", k.created_at_ms, k.session_id)
}

fn decode_cur(raw: &str) -> PersistentSessionPageKeyV2 {
    let (ts, sid) = raw.split_once(':').unwrap();
    PersistentSessionPageKeyV2 {
        created_at_ms: ts.parse().unwrap(),
        session_id: Uuid::parse_str(sid).unwrap(),
    }
}

#[tokio::test]
async fn fiab_046_mysql_all_cardinalities_reopen_interpage_and_ha_get_lock() {
    let Some(url) = mysql_url() else {
        eprintln!(
            "SKIP fiab_046_mysql_all_cardinalities_reopen_interpage_and_ha_get_lock: AIGUARD_FIAB046_MYSQL_URL not set"
        );
        return;
    };

    let cases: &[(usize, bool, usize, usize)] = &[
        (0, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (1, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (149, true, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (150, true, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (200, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (201, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (401, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (10_001, false, 200, PERSISTENT_SESSIONS_MAX_PAGE_BYTES),
        (10_001, false, 100, 65_536),
    ];

    for (case_idx, &(count, long_emoji, limit, max_bytes)) in cases.iter().enumerate() {
        let tenant_id = format!("tenant-mysql-c{case_idx}-{count}");
        let opts = mysql_opts(&url);
        let store = MySqlPersistentSessionStore::connect_and_init(opts.clone())
            .await
            .unwrap();

        let active_target = count.min(2);
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let is_active = i < active_target;
            let created_at_ms = 1_700_000_000_000i64 + ((i / 9) as i64) * 1_000;
            records.push(make_record(
                &tenant_id,
                i,
                is_active,
                created_at_ms,
                long_emoji,
            ));
        }
        // Insert in chunks of 1,000 rows per transaction
        for chunk in records.chunks(1_000) {
            store.insert_sessions_batch(chunk).await.unwrap();
        }
        // Disconnect completely and reopen on a brand-new pool!
        store.disconnect().await.unwrap();

        let reopened = MySqlPersistentSessionStore::connect_existing(opts)
            .await
            .unwrap();

        let mut active_cursor = None;
        let mut history_cursor = None;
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
            let snap = reopened
                .list_sessions_page_for_tenant(&tenant_id, &req)
                .await
                .unwrap();
            let (page, encoded) = pack_persistent_session_page_v2(
                snap,
                max_bytes,
                1082,
                |k, _| Ok(encode_cur(k)),
                |k, _| Ok(encode_cur(k)),
            )
            .unwrap();
            assert!(
                encoded.len() <= max_bytes && encoded.len() <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES
            );
            assert_eq!(page.active.has_more, page.active.next_cursor.is_some());
            assert_eq!(page.history.has_more, page.history.next_cursor.is_some());

            pages += 1;
            max_utf8_bytes = max_utf8_bytes.max(encoded.len());
            active_ids.extend(page.active.items.iter().map(|r| r.session_id));
            history_ids.extend(page.history.items.iter().map(|r| r.session_id));

            if let Some(c) = page.active.next_cursor {
                active_cursor = Some(decode_cur(&c));
            } else {
                active_done = true;
            }
            if let Some(c) = page.history.next_cursor {
                history_cursor = Some(decode_cur(&c));
            } else {
                history_done = true;
            }
        }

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

        let all_seen: Vec<Uuid> = active_ids
            .iter()
            .chain(history_ids.iter())
            .copied()
            .collect();
        let unique_seen: HashSet<Uuid> = all_seen.iter().copied().collect();
        let duplicates = all_seen.len() - unique_seen.len();
        let expected_set: HashSet<Uuid> = records.iter().map(|r| r.session_id).collect();
        let omissions = expected_set.difference(&unique_seen).count();

        println!(
            "FIAB046_MYSQL count={count} long_emoji={long_emoji} limit={limit} max_bytes={max_bytes} pages={pages} max_utf8_bytes={max_utf8_bytes} active={} history={} duplicates={duplicates} omissions={omissions}",
            active_ids.len(),
            history_ids.len()
        );
        assert_eq!(duplicates, 0);
        assert_eq!(omissions, 0);
        assert_eq!(active_ids, expected_active);
        assert_eq!(history_ids, expected_history);
        if count == 150 && long_emoji {
            assert!(pages >= 2);
        }
        reopened.disconnect().await.unwrap();
    }

    // Inter-page head insertion + cursor deletion + upcoming deletion on real MySQL 8.4
    let mut_tenant = "tenant-mysql-interpage";
    let opts = mysql_opts(&url);
    let store = MySqlPersistentSessionStore::connect_and_init(opts.clone())
        .await
        .unwrap();
    let mut records = Vec::new();
    for i in 0..120 {
        let created_at_ms = 1_700_000_000_000i64 + ((i / 9) as i64) * 1_000;
        records.push(make_record(mut_tenant, i, i < 2, created_at_ms, false));
    }
    store.insert_sessions_batch(&records).await.unwrap();

    let p1_snap = store
        .list_sessions_page_for_tenant(
            mut_tenant,
            &PersistentSessionPageRequestV2 {
                owner_filter: None,
                active_after: None,
                active_limit: 50,
                history_after: None,
                history_limit: 40,
            },
        )
        .await
        .unwrap();
    let (p1, _) = pack_persistent_session_page_v2(
        p1_snap,
        PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
        1082,
        |k, _| Ok(encode_cur(k)),
        |k, _| Ok(encode_cur(k)),
    )
    .unwrap();
    let cursor_row_id = p1.history.items.last().unwrap().session_id;
    let p1_cursor = decode_cur(p1.history.next_cursor.as_deref().unwrap());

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
    let inserted_head = make_record(mut_tenant, 999_001, false, 1_800_000_000_000, false);

    store
        .delete_session(mut_tenant, cursor_row_id)
        .await
        .unwrap();
    store
        .delete_session(mut_tenant, deleted_upcoming_id)
        .await
        .unwrap();
    store.insert_session(&inserted_head).await.unwrap();

    let mut seen: Vec<Uuid> = p1.history.items.iter().map(|r| r.session_id).collect();
    let mut cur = Some(p1_cursor);
    while let Some(after) = cur {
        let snap = store
            .list_sessions_page_for_tenant(
                mut_tenant,
                &PersistentSessionPageRequestV2 {
                    owner_filter: None,
                    active_after: None,
                    active_limit: 0,
                    history_after: Some(after),
                    history_limit: 40,
                },
            )
            .await
            .unwrap();
        let (p, _) = pack_persistent_session_page_v2(
            snap,
            PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
            1082,
            |k, _| Ok(encode_cur(k)),
            |k, _| Ok(encode_cur(k)),
        )
        .unwrap();
        seen.extend(p.history.items.iter().map(|r| r.session_id));
        cur = p.history.next_cursor.as_deref().map(decode_cur);
    }
    let unique: HashSet<Uuid> = seen.iter().copied().collect();
    assert_eq!(seen.len(), unique.len());
    let expected_untouched: HashSet<Uuid> = sorted_history
        .iter()
        .map(|r| r.session_id)
        .filter(|id| *id != deleted_upcoming_id)
        .collect();
    assert_eq!(unique, expected_untouched);
    println!(
        "FIAB046_MYSQL_INTERPAGE_MUTATIONS: untouched={} seen={} duplicates=0 omissions=0",
        expected_untouched.len(),
        unique.len()
    );
    store.disconnect().await.unwrap();

    // Multi-node HA MySQL GET_LOCK mutual exclusion proof
    let pool_a = Pool::new(opts.clone());
    let pool_b = Pool::new(opts);
    let mut conn_a = pool_a.get_conn().await.unwrap();
    let mut conn_b = pool_b.get_conn().await.unwrap();
    let lock_name = "aiguard:ha:writer:tenant-qa";
    let got_a: Option<i64> = conn_a
        .exec_first("SELECT GET_LOCK(?, 5)", (lock_name,))
        .await
        .unwrap();
    assert_eq!(got_a, Some(1), "Node A must acquire MySQL HA GET_LOCK");
    let got_b_while_held: Option<i64> = conn_b
        .exec_first("SELECT GET_LOCK(?, 0)", (lock_name,))
        .await
        .unwrap();
    assert_eq!(
        got_b_while_held,
        Some(0),
        "Node B must fail-closed with 0 while Node A holds GET_LOCK"
    );
    let rel_a: Option<i64> = conn_a
        .exec_first("SELECT RELEASE_LOCK(?)", (lock_name,))
        .await
        .unwrap();
    assert_eq!(rel_a, Some(1));
    let got_b_after: Option<i64> = conn_b
        .exec_first("SELECT GET_LOCK(?, 5)", (lock_name,))
        .await
        .unwrap();
    assert_eq!(
        got_b_after,
        Some(1),
        "Node B must acquire GET_LOCK cleanly after Node A releases"
    );
    let _: Option<i64> = conn_b
        .exec_first("SELECT RELEASE_LOCK(?)", (lock_name,))
        .await
        .unwrap();
    drop(conn_a);
    drop(conn_b);
    pool_a.disconnect().await.unwrap();
    pool_b.disconnect().await.unwrap();
    println!("MYSQL84_HA_GET_LOCK_CONCURRENCY: PASS");
}
