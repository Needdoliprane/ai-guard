//! CLD-040: OIDC data_workspace scoping (M54) on `/human/events`,
//! `/human/events/{id}` and `/human/stream`. Controlled local issuer only.
use super::*;
use crate::api::read_execution_tests::{human_get, identity_change, local_identity_state};
use axum::http::Request;
use std::collections::{BTreeMap, BTreeSet};
use tower::ServiceExt;
use uuid::Uuid;

async fn post(
    router: &Router,
    path: &str,
    value: Value,
    bearer: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = Request::post(path).header("content-type", "application/json");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(value.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262144)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn workspaces_of(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let m = if item.get("metadata").is_some() {
                &item["metadata"]
            } else {
                item
            };
            m["data_workspace_slug"]
                .as_str()
                .unwrap_or("<none>")
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn cld_040_human_events_apply_authorized_data_workspaces() {
    use super::oidc::OidcClaimRuleV1;
    use crate::audit::authentication::{
        ApprovedAuthenticationClientV1, AuthenticationAudit, AuthenticationAuditPolicyV1,
        AuthenticationCapacityPlanV1, AuthenticationCapacityV1, AuthenticationTenantCapacityV1,
    };
    let (directory, state, _) = local_identity_state();
    let issuer = super::oidc::ControlledOidcIssuer::new().await;
    let admin = PrincipalRefV1::HumanOidc {
        issuer: issuer.issuer().to_string(),
        subject: "ws-a-admin".into(),
    };
    let other_owner = PrincipalRefV1::HumanLocal {
        installation_id: "909d9572-f1a2-4a53-ad8b-a741030a2b18".into(),
        account_id: "290a1a3b-8538-49ef-a830-25df6fa19030".into(),
    };
    let sqlite = state.tenants[0].store.sqlite().unwrap();
    sqlite
        .mutate_identity(&identity_change(IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: admin.clone(),
                display_name: "Admin scoped to ws-a".into(),
                revision: 1,
                active: true,
            },
        }))
        .unwrap();
    sqlite
        .mutate_identity(&identity_change(IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: MembershipV1 {
                version: 1,
                membership_id: Uuid::new_v4().to_string(),
                principal: admin.clone(),
                tenant_id: "tenant-a".into(),
                organization_scope: "organization-ab".into(),
                revision: 1,
                active: true,
                capabilities: BTreeSet::from([
                    HumanCapabilityV1::ReadMetadata,
                    HumanCapabilityV1::ReadTenantMetadata,
                ]),
            },
        }))
        .unwrap();
    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let project_a = Uuid::new_v4().to_string();
    let project_b = Uuid::new_v4().to_string();
    let mut event_a = crate::model::Event::new("test.cld040_dws");
    event_a.project_id = Some(project_a.clone());
    event_a.data = json!({"data_workspace_id": ws_a.to_string(), "data_workspace_slug": "ws-a"});
    let mut event_b = crate::model::Event::new("test.cld040_dws");
    event_b.project_id = Some(project_b.clone());
    event_b.data = json!({"data_workspace_id": ws_b.to_string(), "data_workspace_slug": "ws-b"});
    let event_a_id = event_a.id.clone();
    let event_b_id = event_b.id.clone();
    state.tenants[0].store.append(event_a).unwrap();
    state.tenants[0].store.append(event_b).unwrap();
    // Grants require an already observed resource.
    for project in [&project_a, &project_b] {
        sqlite
            .mutate_identity(&identity_change(IdentityChangeV1::ResourceGrant {
                expected_revision: 0,
                grant: ResourceGrantV1 {
                    version: 1,
                    tenant_id: "tenant-a".into(),
                    organization_scope: "organization-ab".into(),
                    resource: ResourceRefV1 {
                        kind: ResourceKindV1::Project,
                        resource_id: project.clone(),
                    },
                    owner: other_owner.clone(),
                    revision: 1,
                    active: true,
                    shares: vec![],
                },
            }))
            .unwrap();
    }

    let audit = Arc::new(
        AuthenticationAudit::init_new_v4(
            &directory.path().join("authentication-cld040.sqlite"),
            Uuid::new_v4(),
            AuthenticationAuditPolicyV1 {
                max_records: 10_000,
                max_serialized_bytes: 4 * 1024 * 1024,
                approved_clients: ["web-public", "cli-public"]
                    .map(|client_id| ApprovedAuthenticationClientV1 {
                        issuer: issuer.issuer().to_string(),
                        client_id: client_id.into(),
                    })
                    .to_vec(),
            },
            AuthenticationCapacityPlanV1 {
                version: 1,
                unscoped: AuthenticationCapacityV1 {
                    max_records: 64,
                    max_serialized_bytes: 256 * 1024,
                },
                tenants: ["tenant-a", "tenant-b"]
                    .map(|tenant_id| AuthenticationTenantCapacityV1 {
                        tenant_id: tenant_id.into(),
                        capacity: AuthenticationCapacityV1 {
                            max_records: 4967,
                            max_serialized_bytes: 1536 * 1024,
                        },
                    })
                    .to_vec(),
            },
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let oidc = OidcGateway::new(
        OidcGatewayConfigV1 {
            version: 1,
            provider: issuer.config(),
            provider_label: "CLD-040 fixture".into(),
            web_origin: "http://127.0.0.1:18100".into(),
            mapping: OidcClaimsMappingV1 {
                revision: "cld040-1".into(),
                default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
                rules: vec![OidcClaimRuleV1 {
                    claim_path: vec!["roles".into()],
                    equals: "guard-admin".into(),
                    capabilities: BTreeSet::from([HumanCapabilityV1::ReadTenantMetadata]),
                }],
                workspace_claim_paths: Some(vec!["roles".into()]),
                workspace_deny_patterns: vec!["guard-admin".into()],
                workspace_bindings: BTreeMap::from([("ws-a".to_owned(), ws_a)]),
                workspace_include_public: Some(false),
                ..Default::default()
            },
        },
        audit,
        None,
    )
    .unwrap();
    let state = state.with_oidc(oidc).unwrap();
    let router = gateway_router(state.clone());
    let token = issuer.token(
        "cli-public",
        "ws-a-admin",
        None,
        &["guard-admin", "ws-a"],
        "cld040-dws",
    );
    let (status, intent) = post(
        &router,
        "/auth/oidc/native-intent",
        json!({"version":1,"action":{"kind":"login"}}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/auth/oidc/admit",
        json!({"version":1,"intent_id":intent["intent_id"]}),
        Some(&token),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, identity) = human_get(&router, &token, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    let admin_ctx = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["tenant_id"] == "tenant-a" && c["mode"] == "administration")
        .and_then(|c| c["id"].as_str())
        .expect("administration context")
        .to_owned();

    let get = |path: String| {
        let (router, token, ctx) = (router.clone(), token.clone(), admin_ctx.clone());
        async move { human_get(&router, &token, &path, Some(&ctx)).await }
    };
    let (status, recent) = get("/api/v1/human/events/recent?view=metadata&limit=10".into()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(workspaces_of(&recent), vec!["ws-a".to_owned()]);
    let (status, list) = get("/api/v1/human/events?view=metadata&limit=10".into()).await;
    assert_eq!(status, StatusCode::OK);
    let seen = workspaces_of(&list);
    assert!(
        seen.contains(&"ws-a".to_owned()) && !seen.contains(&"ws-b".to_owned()),
        "{seen:?}"
    );
    let (status, _) = get(format!(
        "/api/v1/human/events?view=metadata&limit=10&data_workspace_id={ws_b}"
    ))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(format!("/api/v1/human/events/{event_b_id}?view=metadata")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, one) = get(format!("/api/v1/human/events/{event_a_id}?view=metadata")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(workspaces_of(&one), vec!["ws-a".to_owned()]);
    // Stream: first frame carries ws-a only.
    let response = router
        .clone()
        .oneshot(
            Request::get("/api/v1/human/stream?view=metadata&limit=10")
                .header("authorization", format!("Bearer {token}"))
                .header("x-aiguard-context", &admin_ctx)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let mut text = String::new();
    while !text.contains("human_audit") {
        let chunk = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            futures_util::StreamExt::next(&mut body),
        )
        .await
        .expect("stream frame")
        .expect("open stream")
        .unwrap();
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(text.contains("ws-a") && !text.contains("ws-b"), "{text}");
}
