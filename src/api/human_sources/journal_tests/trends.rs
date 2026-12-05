//! Journal histograms use the same authorized events as the metadata page.
use super::races::{connection, context, state};
use super::*;
use crate::model::{Decision, Outcome};

const ROUTE: &str = "/api/v1/human/journal/trends";

#[tokio::test]
async fn journal_trends_count_authorized_receipts_by_window_and_commit_one_read() {
    let fixture = NativeFixture::new_owned_local();
    let resource = "trend-owned";
    let mut visible = journal_event(resource);
    // The histogram dates receipt by the gateway, independently of the date
    // declared by the event source.
    visible.timestamp = "2001-01-01T00:00:00.000Z".into();
    let mut events = vec![visible];
    for outcome in [Outcome::Allow, Outcome::Deny, Outcome::Review] {
        let mut event = journal_event(resource);
        event.decision = Some(Decision::new(outcome, "fixture", "fixture"));
        events.push(event);
    }
    let mut hidden = journal_event("ungranted");
    hidden.coverage = "partial".into();
    events.push(hidden);
    fixture.seed_events("B", events);
    fixture.mutate_identity("B", resource_grant("B", resource, fixture.principal()));
    seed_event(&fixture, "A", resource, fixture.principal());
    let state = state(&fixture);
    let database = connection(&state);
    let router = gateway_router(state);
    let context = context(&router).await;
    for (window, length, minutes) in [
        ("1h", 12, 5),
        ("6h", 12, 30),
        ("24h", 24, 60),
        ("7d", 7, 1440),
    ] {
        let path = format!("{ROUTE}?window={window}");
        let (status, page) = get(&router, &path, Some(&context)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["window"], window);
        assert_eq!(page["context_id"], context);
        assert_eq!(page["time_basis"], "received_at_utc");
        let buckets = page["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), length);
        assert_eq!(buckets.last().unwrap()["end_at"], page["evaluated_at"]);
        let mut totals = [0; 4];
        for (i, bucket) in buckets.iter().enumerate() {
            if i > 0 {
                assert_eq!(bucket["start_at"], buckets[i - 1]["end_at"]);
            }
            let at = |key: &str| {
                chrono::DateTime::parse_from_rfc3339(bucket[key].as_str().unwrap()).unwrap()
            };
            assert_eq!(
                at("end_at") - at("start_at"),
                chrono::TimeDelta::minutes(minutes)
            );
            assert_eq!(bucket["coverage"], "complete");
            for (slot, key) in totals
                .iter_mut()
                .zip(["allow", "deny", "review", "unspecified"])
            {
                *slot += bucket["counts"][key].as_u64().unwrap();
            }
        }
        assert_eq!(totals, [1, 1, 1, 1]);
        let receipt: i64 = database.query_row(
            "SELECT json_extract(payload,'$.data.result_count') FROM events
             WHERE id=?1 AND kind='control.identity.access' AND json_extract(payload,'$.data.action')='events'",
            [page["read_receipt"]["audit_event_id"].as_str().unwrap()], |r| r.get(0)
        ).unwrap();
        assert_eq!(usize::try_from(receipt).unwrap(), length);
    }
    for query in [
        "",
        "?window=30d",
        "?window=1h&window=6h",
        "?window=1h&tenant=A",
    ] {
        let (status, body) = get(&router, &format!("{ROUTE}{query}"), Some(&context)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.get("buckets").is_none());
    }
    assert_eq!(
        get(&router, &format!("{ROUTE}?window=1h"), None).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn journal_trends_hide_partial_buckets_and_stop_at_durable_read_budget() {
    let fixture = NativeFixture::new_owned_local();
    let mut partial = journal_event("trend-partial");
    partial.coverage = "partial".into();
    fixture.seed_events("B", vec![partial]);
    fixture.mutate_identity(
        "B",
        resource_grant("B", "trend-partial", fixture.principal()),
    );
    let mut request = fixture.owned_request();
    for options in request.sources.values_mut() {
        if let crate::human_authority::startup::HumanOwnedSourceOptions::TenantStore {
            capacity,
            ..
        } = options
        {
            capacity.human_tenant.events = 4;
            capacity.human_principal.events = 2;
        }
    }
    let bundle =
        crate::human_authority::startup::HumanOwnedStartupBundle::open_native_sqlite(request)
            .unwrap();
    let router = gateway_router(
        GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let context = context(&router).await;
    let path = format!("{ROUTE}?window=1h");
    let (status, page) = get(&router, &path, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let buckets = page["buckets"].as_array().unwrap();
    let partial = buckets.last().unwrap();
    assert_eq!(partial["coverage"], "indeterminate");
    assert!(partial.get("counts").unwrap().is_null());
    assert_eq!(buckets[0]["coverage"], "complete");
    let (status, body) = get(&router, &path, Some(&context)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["code"], "audit_read_budget_exhausted");
    assert!(body.get("buckets").is_none());
    assert!(body.get("read_receipt").is_none());
}
