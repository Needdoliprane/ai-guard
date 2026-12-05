//! Actual committed receipt races and a real SQLite audit allocation refusal.
use super::*;

pub(super) fn state(fixture: &NativeFixture) -> GatewayState {
    let bundle = fixture.owned_startup();
    GatewayState::for_owned_human_sources(bundle, Policy::default(), None, Redactor::new(vec![]))
        .unwrap()
}

pub(super) fn connection(state: &GatewayState) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        state.owned_human.as_ref().unwrap().sources[1]
            .descriptor()
            .storage_binding
            .path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap()
}

pub(super) fn snapshot(connection: &rusqlite::Connection) -> (i64, String, i64, i64) {
    connection
        .query_row(
            "SELECT COALESCE(MAX(seq),0),COALESCE((SELECT hash FROM events ORDER BY seq DESC LIMIT 1),''),COUNT(*),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
}

pub(super) async fn context(router: &Router) -> String {
    let (status, identity) = get(router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn read_across_expiry(
    fixture: &NativeFixture,
    state: &GatewayState,
    after_expiry: impl FnOnce(),
) -> ApiResult<bool> {
    let gateway = state.owned_human.as_ref().unwrap();
    let store = state.tenants[1].store.sqlite().unwrap();
    let db = connection(state);
    let start = snapshot(&db).0;
    let mut calls = 0;
    let mut after_expiry = Some(after_expiry);
    let result = gateway.read(1, store, |access| {
        calls += 1;
        let profile =
            store.modern_human_profile(access, fixture.principal(), &Redactor::new(vec![]))?;
        let HumanSourceAccess::Read { epoch, .. } = access else {
            unreachable!()
        };
        // The real receipt has committed. Expire this lease before the
        // gateway constructs the purely observational post-check access.
        std::thread::sleep(crate::human_authority::MAX_EPOCH_TIME);
        assert_eq!(epoch.check(), Err(HumanAuthorityFailure::EpochExpired));
        after_expiry.take().expect("only one audited read")();
        Ok(profile.account.is_some())
    });

    assert_eq!(calls, 1);
    let receipts: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM events WHERE seq>?1 AND kind='control.identity.access'
         AND json_extract(payload,'$.data.action')='identity'",
            [start],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 1);
    result
}

#[test]
fn postcommit_expiry_revalidates_the_read_without_repeating_its_receipt() {
    let fixture = NativeFixture::new_owned_local();
    let state = state(&fixture);
    let result = read_across_expiry(&fixture, &state, || {});
    assert!(
        matches!(result, Ok(true)),
        "a fresh post-check must confirm the committed read: {result:?}"
    );
}

#[test]
fn postcommit_expiry_refuses_a_generation_changed_during_reacquisition() {
    let fixture = NativeFixture::new_owned_local();
    let state = state(&fixture);
    let gateway = state.owned_human.as_ref().unwrap();
    let (release_writer, wait_for_expiry) = std::sync::mpsc::sync_channel(0);
    let (writer_waiting, wait_for_writer) = std::sync::mpsc::sync_channel(0);
    let writer_state = &state;
    let result = std::thread::scope(|threads| {
        threads.spawn(move || {
            // The writer registers its priority before the expired read epoch
            // is dropped. It therefore changes the generation before the
            // second epoch can be acquired.
            wait_for_expiry
                .recv_timeout(Duration::from_secs(60))
                .unwrap();
            let mut writer_waiting = Some(writer_waiting);
            let epoch = gateway
                .owner
                .write_epoch_blocking(WRITER_GATE_WAIT, WRITER_GATE_POLL, || {
                    if let Some(waiting) = writer_waiting.take() {
                        waiting.send(()).unwrap();
                    }
                })
                .unwrap();
            revoke_local_credential(writer_state, &epoch);
        });
        read_across_expiry(&fixture, &state, move || {
            release_writer.send(()).unwrap();
            wait_for_writer.recv_timeout(WRITER_GATE_WAIT).unwrap();
        })
    });
    let (status, error) = result.unwrap_err();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error["error"]["code"], "identity_unavailable");
    assert_eq!(gateway.coverage.load(Ordering::Acquire), REBUILD_REQUIRED);
    assert!(gateway.owner.admission_available());
}

fn revoke_local_credential(state: &GatewayState, epoch: &HumanSourcesWriteEpoch) {
    let owned = state.owned_human.as_ref().unwrap();
    let access = HumanSourceAccess::write(epoch, &owned.sources[1]).unwrap();
    let digest: [u8; 32] = Sha256::digest(NativeFixture::bearer("B").as_bytes()).into();
    let mut binding = state.tenants[1]
        .store
        .sqlite()
        .unwrap()
        .local_credential_binding_scoped(&access, &digest)
        .unwrap()
        .unwrap();
    binding.revision += 1;
    binding.active = false;
    state.tenants[1]
        .store
        .sqlite()
        .unwrap()
        .mutate_identity_scoped(
            epoch,
            &owned.sources[1],
            &installer_change(
                owned.owner.closure().installation_id,
                IdentityChangeV1::Credential {
                    expected_revision: 1,
                    binding,
                },
            ),
        )
        .unwrap();
}

async fn committed_read_race(revoke_credential: bool) {
    let fixture = NativeFixture::new_owned();
    seed_event(&fixture, "B", "owned-race-b", fixture.principal());
    let state = state(&fixture);
    let router = gateway_router(state.clone());
    let context = context(&router).await;
    let database = connection(&state);
    let before = snapshot(&database);
    let (reached, release) = human::event_read_test_hook::install(&state);
    let request =
        tokio::spawn(async move { get(&router, "/api/v1/human/events", Some(&context)).await });
    // A separate blocking participant observes the barrier; the Tokio worker
    // remains available to run the actual HTTP request.
    tokio::task::spawn_blocking(move || reached.recv_timeout(Duration::from_secs(15)))
        .await
        .unwrap()
        .unwrap();
    let (audit_id, payload): (String, String) = database
        .query_row(
            "SELECT id,payload FROM events WHERE seq>?1 AND kind='control.identity.access' AND json_extract(payload,'$.data.action')='events'",
            [before.0],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let audit: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audit["data"]["result_count"], 1);
    assert_eq!(
        audit["data"]["principal"],
        serde_json::to_value(fixture.principal()).unwrap()
    );
    assert_eq!(audit["data"]["mode"], "personal");
    assert!(audit["data"]["membership_id"].is_string());
    let committed = snapshot(&database);
    assert_eq!(committed.0, before.0 + 1);
    let floor: bool = database
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_time_floors f JOIN events e ON f.event_seq>=e.seq WHERE e.id=?1)",
            [&audit_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        floor,
        "the publication barrier must follow the real receipt commit"
    );
    if revoke_credential {
        // Controlled test intervention through an existing scoped writer.
        // It does not adopt a public identity mutation route.
        let owned = state.owned_human.as_ref().unwrap();
        let epoch = owned.owner.try_write_epoch().unwrap();
        revoke_local_credential(&state, &epoch);
        drop(epoch);
    } else {
        state.human.close_contexts();
    }
    // RAII also releases this request if any SQLite observation above panics.
    drop(release);
    let (status, body) = tokio::time::timeout(Duration::from_secs(15), request)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(status, StatusCode::OK, "{body}");
    // Both a changed source generation and a closed cursor registry map to
    // the existing identity_unavailable code; their recovery actions differ.
    assert_eq!(body["error"]["code"], "identity_unavailable");
    if !revoke_credential {
        assert_eq!(body["error"]["retry_action"], "retry");
    }
    assert!(body.get("items").is_none());
    assert!(body.get("read_receipt").is_none());
    assert!(body.get("next_cursor").is_none());
    let retained: String = database
        .query_row(
            "SELECT payload FROM events WHERE id=?1",
            [&audit_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        retained, payload,
        "the earlier committed read remains historical"
    );
    if !revoke_credential {
        assert_eq!(snapshot(&database), committed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_events_metadata_authorization_change_after_committed_read_refuses_publication() {
    // Missing post-read proof/source revalidation would publish stale metadata.
    committed_read_race(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_events_metadata_context_close_after_committed_read_refuses_publication() {
    // Missing final context/cursor checks would publish into a closed context.
    committed_read_race(false).await;
}

#[tokio::test]
async fn owned_events_metadata_real_audit_full_rolls_back_without_publication() {
    let fixture = NativeFixture::new_owned();
    seed_event(&fixture, "B", "owned-audit-full-b", fixture.principal());
    let state = state(&fixture);
    let router = gateway_router(state.clone());
    // The identity/profile read happens once before the page limit. Each HTTP
    // events request obtains fresh epochs through the real owned read path.
    let context = context(&router).await;
    let (status, positive) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{positive}");
    assert_eq!(positive["items"].as_array().unwrap().len(), 1);
    let database = connection(&state);
    let receipt_exists: bool = database
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE id=?1 AND kind='control.identity.access' AND json_extract(payload,'$.data.action')='events')",
            [positive["read_receipt"]["audit_event_id"].as_str().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(receipt_exists);
    let store = &state.tenants[1].store;
    assert!(store.healthy());
    let quota = || {
        database
            .query_row("SELECT bytes FROM quota WHERE id=1", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    let page_limit = store
        .sqlite()
        .unwrap()
        .modern_test_limit_audit_pages()
        .unwrap();
    let mut failed_state = None;
    for _ in 0..128 {
        let before = snapshot(&database);
        let before_quota = quota();
        let usage = store.sqlite().unwrap().modern_test_human_usage();
        let (status, body) = get(&router, "/api/v1/human/events", Some(&context)).await;
        if status == StatusCode::OK {
            let items = body["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert!(items.iter().all(|item| item["content"].is_null()));
            assert!(
                !body
                    .to_string()
                    .contains("synthetic-private-journal-content")
            );
            assert_eq!(snapshot(&database).0, before.0 + 1);
            let receipt_exists: bool = database.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE seq=?1 AND id=?2 AND received_at=?3 AND kind='control.identity.access' AND json_extract(payload,'$.data.action')='events' AND json_extract(payload,'$.data.request_id')=?4 AND json_extract(payload,'$.data.result_count')=1)",
                rusqlite::params![before.0 + 1, body["read_receipt"]["audit_event_id"].as_str().unwrap(), body["read_receipt"]["received_at"].as_str().unwrap(), body["read_receipt"]["request_id"].as_str().unwrap()],
                |row| row.get(0),
            ).unwrap();
            assert!(
                receipt_exists,
                "successful HTTP read must have its committed receipt"
            );
            let after_quota = quota();
            assert!(after_quota > before_quota);
            let after_usage = store.sqlite().unwrap().modern_test_human_usage();
            assert_eq!(
                after_usage["tenant"]["events"].as_u64().unwrap(),
                usage["tenant"]["events"].as_u64().unwrap() + 1
            );
            assert_eq!(
                after_usage["tenant"]["bytes"].as_u64().unwrap(),
                usage["tenant"]["bytes"].as_u64().unwrap()
                    + u64::try_from(after_quota - before_quota).unwrap()
            );
            assert!(store.healthy());
            continue;
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "audit_unavailable");
        assert!(body.get("items").is_none());
        assert!(body.get("read_receipt").is_none());
        assert!(body.get("next_cursor").is_none());
        assert!(body.get("live_cursor").is_none());
        let serialized = body.to_string();
        assert!(!serialized.contains("database or disk is full"));
        assert!(!serialized.contains("SQLITE_FULL"));
        assert!(!serialized.contains("synthetic-private-journal-content"));
        assert_eq!(snapshot(&database), before);
        assert_eq!(quota(), before_quota);
        assert_eq!(store.sqlite().unwrap().modern_test_human_usage(), usage);
        assert!(!store.healthy());
        failed_state = Some((before, before_quota, usage));
        break;
    }
    let (before, before_quota, usage) =
        failed_state.expect("bounded SQLite page cap did not reach a real allocation refusal");
    // While SQLite remains full, retries stay refused without publication or mutation.
    assert!(!store.healthy());
    let (status, still_full) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{still_full}");
    assert_eq!(still_full["error"]["code"], "audit_unavailable");
    assert!(still_full.get("items").is_none());
    assert!(still_full.get("read_receipt").is_none());
    assert!(still_full.get("next_cursor").is_none());
    assert!(still_full.get("live_cursor").is_none());
    assert!(
        !still_full
            .to_string()
            .contains("synthetic-private-journal-content")
    );
    assert_eq!(snapshot(&database), before);
    assert_eq!(quota(), before_quota);
    assert_eq!(store.sqlite().unwrap().modern_test_human_usage(), usage);
    assert!(!store.healthy());

    // Once disk space is restored, transient disk-full suspension recovers only
    // after full schema, metadata, hash-chain and control revalidation.
    page_limit.restore().unwrap();
    let (status, recovered) = get(&router, "/api/v1/human/events", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{recovered}");
    assert_eq!(snapshot(&database).0, before.0 + 1);
    assert!(store.healthy());
}
