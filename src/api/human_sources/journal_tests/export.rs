use super::races::{connection, context, state};
use super::*;
use crate::identity::ResourceShareV1;

const QUERY: &str =
    "/api/v1/human/export?view=content&resource_kind=session&resource_id=my-work&limit=1";

#[tokio::test]
async fn owned_resource_export_proves_pages_receipts_cursor_binding_and_separate_shares() {
    let fixture = NativeFixture::new_owned_local();
    let ids = {
        let opened = fixture.open();
        owned_admin_reads::native_grant(
            &opened,
            fixture.principal(),
            &[
                HumanCapabilityV1::Export,
                HumanCapabilityV1::ReadMemberships,
                HumanCapabilityV1::ManageGrants,
            ],
        );
        let mut event = journal_event("my-work");
        event.data = json!({"summary":"finished", "api_key":"synthetic-sensitive-field"});
        let ids = opened
            .seed_events("B", vec![event, journal_event("my-work")])
            .into_iter()
            .map(|stored| stored.event.id)
            .collect::<Vec<_>>();
        opened.mutate_identity("B", resource_grant("B", "my-work", fixture.principal()));
        let owner = owned_admin_reads::native_seed_member(
            &opened,
            fixture.principal(),
            "synthetic-org",
            true,
            true,
        )
        .principal;
        for (resource, extra) in [
            ("only-export", ResourcePermissionV1::Export),
            ("only-content", ResourcePermissionV1::Content),
        ] {
            let IdentityChangeV1::ResourceGrant {
                expected_revision,
                mut grant,
            } = resource_grant("B", resource, &owner)
            else {
                unreachable!()
            };
            grant.shares.push(ResourceShareV1 {
                principal: fixture.principal().clone(),
                permissions: [ResourcePermissionV1::Metadata, extra]
                    .into_iter()
                    .collect(),
            });
            opened.seed_events("B", vec![journal_event(resource)]);
            opened.mutate_identity(
                "B",
                IdentityChangeV1::ResourceGrant {
                    expected_revision,
                    grant,
                },
            );
        }
        ids
    };
    let state = state(&fixture);
    let db = connection(&state);
    let router = gateway_router(state);
    let context = context(&router).await;
    let (status, page) = get(&router, QUERY, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["selection_complete"], false);
    assert_eq!(page["items"][0]["metadata"]["id"], ids[0]);
    assert_eq!(page["items"][0]["content"]["data"]["summary"], "finished");
    assert!(!page.to_string().contains("synthetic-sensitive-field"));
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = format!("{QUERY}&cursor={cursor}");
    let (status, last) = get(&router, &next, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{last}");
    let (status, repeated) = get(&router, &next, Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{repeated}");
    assert_eq!(last["items"], repeated["items"]);
    assert_eq!(last["items"][0]["metadata"]["id"], ids[1]);
    assert_eq!(last["selection_complete"], true);
    assert!(last["next_cursor"].is_null());
    assert_ne!(last["read_receipt"], repeated["read_receipt"]);
    for response in [&page, &last, &repeated] {
        let receipt_id = response["read_receipt"]["audit_event_id"].as_str().unwrap();
        let data: String = db
            .query_row(
                "SELECT payload FROM events WHERE id=?1",
                [receipt_id],
                |r| r.get(0),
            )
            .unwrap();
        let audit: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(audit["data"]["action"], "export");
        assert_eq!(audit["data"]["result_count"], 1);
        assert_eq!(
            audit["data"]["request_id"],
            response["read_receipt"]["request_id"]
        );
    }
    for path in [
        next.replace("view=content", "view=metadata"),
        next.replace("/export?", "/events?"),
        next.replace("my-work", "only-content"),
    ] {
        let (status, error) = get(&router, &path, Some(&context)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["error"]["code"], "invalid_cursor");
    }
    for resource in ["only-export", "only-content"] {
        let (status, error) =
            get(&router, &QUERY.replace("my-work", resource), Some(&context)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{error}");
        assert_eq!(error["error"]["code"], "permission_denied");
        assert!(error.get("items").is_none());
    }
    let (status, meta) = get(
        &router,
        &QUERY
            .replace("my-work", "only-export")
            .replace("view=content", "view=metadata"),
        Some(&context),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{meta}");
    assert_eq!(meta["selection_complete"], true);
    assert!(meta["items"][0]["content"].is_null());
    let (status, error) = get(&router, "/api/v1/human/export?view=content", Some(&context)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration" && c["tenant_id"] == "B")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let (status, changed) = owned_admin_reads::post(&router, &NativeFixture::bearer("B"), "/api/v1/human/admin/grants", admin,
        &json!({"operation_id":uuid::Uuid::new_v4().to_string(), "resource":{"kind":"session","resource_id":"only-content"}, "expected_revision":"1","shares":[]})
    ).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (status, denied) = get(&router, &next, Some(&context)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["error"]["code"], "context_revoked");
    assert!(denied.get("items").is_none());
    assert!(denied.get("selection_complete").is_none());
}
