use agentsandbox::persistent_session::*;
use uuid::Uuid;

const CURSOR_BYTES: usize = 1082;

fn record(id: u128, active: bool) -> PersistentSessionRecordV1 {
    let at = 1_798_000_000_000;
    PersistentSessionRecordV1 {
        schema_version: PERSISTENT_SESSION_SCHEMA_V1.into(),
        session_id: Uuid::from_u128(id),
        tenant_id: "fixture".into(),
        owner_principal_id: "local:fixture:owner".into(),
        mission_id: None,
        image_ref: "fixture:v1".into(),
        container_name: format!("session-{id}"),
        workspace_volume: format!("workspace-{id}"),
        state: if active {
            PersistentSessionStateV1::Running
        } else {
            PersistentSessionStateV1::Stopped
        },
        hardening: PersistentContainerHardeningV1::default(),
        egress: PersistentEgressModeV1::None,
        created_at_ms: at,
        last_activity_at_ms: at + 100,
        expires_at_ms: at + 3_600_000,
        idle_timeout_secs: 900,
        exec_count: 1,
        checkpoint_count: 0,
        termination_reason: (!active).then(|| "📁".repeat(240)),
        terminated_at_ms: (!active).then_some(at + 300),
    }
}

fn segment(
    items: Vec<PersistentSessionRecordV1>,
    has_more: bool,
) -> PersistentSessionSegmentSliceV2 {
    PersistentSessionSegmentSliceV2 { items, has_more }
}

#[test]
fn the_complete_final_page_does_not_pay_for_unused_cursors() {
    let rows = PersistentSessionPagesSnapshotV2 {
        active: segment(vec![record(2, true)], false),
        history: segment(vec![record(1, false)], false),
    };
    let max_bytes = PERSISTENT_SESSIONS_MIN_PAGE_BYTES;
    let full = HttpPersistentSessionPageResponseV2 {
        version: 2,
        max_bytes,
        active: HttpPersistentSessionSegmentV2 {
            items: rows.active.items.clone(),
            has_more: false,
            next_cursor: None,
        },
        history: HttpPersistentSessionSegmentV2 {
            items: rows.history.items.clone(),
            has_more: false,
            next_cursor: None,
        },
    };
    let actual_bytes = serde_json::to_vec(&full).unwrap();
    println!("terminal bytes={} budget={max_bytes}", actual_bytes.len());
    assert!(actual_bytes.len() < max_bytes);
    let (page, encoded) = pack_persistent_session_page_v2(
        rows,
        max_bytes,
        CURSOR_BYTES,
        |_, _| panic!("the active segment has no continuation"),
        |_, _| panic!("the history segment has no continuation"),
    )
    .expect("the whole final page fits without any cursor");
    assert_eq!(encoded, actual_bytes);
    assert_eq!(page, full);
}

#[test]
fn only_the_continuing_segment_reserves_a_cursor() {
    for active_continues in [true, false] {
        let snapshot = PersistentSessionPagesSnapshotV2 {
            active: segment(vec![record(2, true)], active_continues),
            history: segment(vec![record(1, false)], !active_continues),
        };
        let cursor = |_: PersistentSessionPageKeyV2, used: usize| {
            assert!(used <= PERSISTENT_SESSIONS_MIN_PAGE_BYTES);
            Ok("a".repeat(CURSOR_BYTES))
        };
        let (page, bytes) = pack_persistent_session_page_v2(
            snapshot,
            PERSISTENT_SESSIONS_MIN_PAGE_BYTES,
            CURSOR_BYTES,
            cursor,
            cursor,
        )
        .expect("one active row, one history row and exactly one cursor fit");
        assert_eq!(page.active.items.len(), 1);
        assert_eq!(page.history.items.len(), 1);
        assert_eq!(page.active.next_cursor.is_some(), active_continues);
        assert_eq!(page.history.next_cursor.is_some(), !active_continues);
        assert!(bytes.len() <= page.max_bytes);
    }
}

#[test]
fn both_segments_must_advance_when_both_need_cursors() {
    let snapshot = PersistentSessionPagesSnapshotV2 {
        active: segment(vec![record(2, true)], true),
        history: segment(vec![record(1, false)], true),
    };
    let cursor = |_: PersistentSessionPageKeyV2, _: usize| Ok("b".repeat(CURSOR_BYTES));
    let attempt = |budget| {
        pack_persistent_session_page_v2(snapshot.clone(), budget, CURSOR_BYTES, cursor, cursor)
    };
    assert!(matches!(
        attempt(PERSISTENT_SESSIONS_MIN_PAGE_BYTES),
        Err(PersistentSessionError::InvalidConfig(_))
    ));
    let (page, bytes) = attempt(PERSISTENT_SESSIONS_MAX_PAGE_BYTES).unwrap();
    assert!(page.active.has_more && page.history.has_more);
    assert!(bytes.len() > PERSISTENT_SESSIONS_MIN_PAGE_BYTES);
    assert_eq!(page.active.next_cursor.unwrap().len(), CURSOR_BYTES);
    assert_eq!(page.history.next_cursor.unwrap().len(), CURSOR_BYTES);
}
