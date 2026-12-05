//! The G08 administration reads on the owned source profile: real owned
//! Router/Store reads over native Store15 sources, whose creation installs the
//! human rights marker.
use super::{dashboard::LoopbackGateway, *};
use crate::human_authority::native_fixture::NativeOpened;

fn memberships(fixture: &NativeFixture, opened: &NativeOpened) -> Vec<MembershipV1> {
    opened.read("B", |store, access| {
        store
            .identity_memberships_scoped(access, fixture.principal())
            .unwrap()
    })
}

fn grant(fixture: &NativeFixture, capabilities: &[HumanCapabilityV1]) {
    let opened = fixture.open();
    let mut members = memberships(fixture, &opened);
    assert_eq!(members.len(), 1);
    let mut member = members.remove(0);
    let previous = member.revision;
    member.revision += 1;
    member.capabilities.extend(capabilities.iter().copied());
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: previous,
            membership: member,
        },
    );
}

/// Native owned Store15 helpers using `NativeFixture` (`Store::create_fresh_owned_tenant`)
/// and `TrustedControl` (`Installer`) scoped mutations. Taking `&NativeOpened`
/// lets a test seed everything under one startup incarnation instead of
/// reopening the entire union on every helper call.
pub(super) fn native_grant(
    opened: &crate::human_authority::native_fixture::NativeOpened,
    principal: &PrincipalRefV1,
    capabilities: &[HumanCapabilityV1],
) {
    let mut members = opened.read("B", |store, access| {
        store
            .identity_memberships_scoped(access, principal)
            .unwrap()
    });
    assert_eq!(members.len(), 1);
    let mut member = members.remove(0);
    let previous = member.revision;
    member.revision += 1;
    member.capabilities.extend(capabilities.iter().copied());
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: previous,
            membership: member,
        },
    );
}

/// One more account of tenant B with a membership in `organization`, committed
/// through the scoped `TrustedControl` installer writer. Each state is reached
/// by a real revision after an active creation.
pub(super) fn native_seed_member(
    opened: &crate::human_authority::native_fixture::NativeOpened,
    owner_principal: &PrincipalRefV1,
    organization: &str,
    account_active: bool,
    membership_active: bool,
) -> MembershipV1 {
    let PrincipalRefV1::HumanLocal {
        installation_id, ..
    } = owner_principal
    else {
        panic!("fixture must retain its local human identity");
    };
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: installation_id.clone(),
        account_id: uuid::Uuid::new_v4().to_string(),
    };
    let mut account = HumanAccountV1 {
        version: 1,
        principal: principal.clone(),
        display_name: "Synthetic summary member".into(),
        revision: 1,
        active: true,
    };
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: account.clone(),
        },
    );
    let mut membership = MembershipV1 {
        version: 1,
        membership_id: uuid::Uuid::new_v4().to_string(),
        principal,
        tenant_id: "B".into(),
        organization_scope: organization.into(),
        revision: 1,
        active: true,
        capabilities: [HumanCapabilityV1::ReadMetadata].into_iter().collect(),
    };
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: membership.clone(),
        },
    );
    if !membership_active {
        membership.revision = 2;
        membership.active = false;
        opened.mutate_identity(
            "B",
            IdentityChangeV1::Membership {
                expected_revision: 1,
                membership: membership.clone(),
            },
        );
    }
    if !account_active {
        account.revision = 2;
        account.active = false;
        opened.mutate_identity(
            "B",
            IdentityChangeV1::Account {
                expected_revision: 1,
                account,
            },
        );
    }
    membership
}

fn native_seed_event(
    opened: &crate::human_authority::native_fixture::NativeOpened,
    tenant: &str,
    resource: &str,
    owner: &PrincipalRefV1,
) {
    let mut event = Event::new("fixture.owned-journal");
    event.session_id = Some(resource.into());
    event.data = json!({"private_note": "synthetic-private-journal-content"});
    opened.seed_events(tenant, vec![event]);
    opened.mutate_identity(
        tenant,
        IdentityChangeV1::ResourceGrant {
            expected_revision: 0,
            grant: ResourceGrantV1 {
                version: 1,
                tenant_id: tenant.into(),
                organization_scope: "synthetic-org".into(),
                resource: ResourceRefV1 {
                    kind: ResourceKindV1::Session,
                    resource_id: resource.into(),
                },
                owner: owner.clone(),
                revision: 1,
                active: true,
                shares: Vec::new(),
            },
        },
    );
}

fn native_seed_delegated_membership(
    fixture: &crate::human_authority::native_fixture::NativeFixture,
) -> MembershipV1 {
    use HumanCapabilityV1 as C;
    let opened = fixture.open();
    let membership = native_seed_member(&opened, fixture.principal(), "synthetic-org", true, true);
    native_grant(
        &opened,
        fixture.principal(),
        &[
            C::ReadMetadata,
            C::ReadTenantMetadata,
            C::ReadMemberships,
            C::ManageMemberships,
        ],
    );
    membership
}

fn native_connection(state: &GatewayState, tenant: &str) -> rusqlite::Connection {
    let path = state
        .owned_human
        .as_ref()
        .unwrap()
        .sources
        .iter()
        .find(|source| source.descriptor().tenant_id.as_deref() == Some(tenant))
        .expect("owned tenant source")
        .descriptor()
        .storage_binding
        .path();
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap()
}

async fn native_get(router: &Router, path: &str, context: Option<&str>) -> (StatusCode, Value) {
    let mut request = axum::http::Request::get(path).header(
        "authorization",
        format!(
            "Bearer {}",
            crate::human_authority::native_fixture::NativeFixture::bearer("B")
        ),
    );
    if let Some(context) = context {
        request = request.header("x-aiguard-context", context);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn owned_sources_serve_the_summary_memberships_and_configuration() {
    use crate::human_authority::native_fixture::NativeFixture;
    use HumanCapabilityV1 as C;
    let fixture = NativeFixture::new_owned_local();
    // Besides the reader: a withdrawn membership, an active membership whose
    // account is deactivated, and a member of another organization.
    {
        let opened = fixture.open();
        let organization = opened.read("B", |store, access| {
            store
                .identity_memberships_scoped(access, fixture.principal())
                .unwrap()[0]
                .organization_scope
                .clone()
        });
        native_seed_member(&opened, fixture.principal(), &organization, true, false);
        native_seed_member(&opened, fixture.principal(), &organization, false, true);
        native_seed_member(
            &opened,
            fixture.principal(),
            "synthetic-other-organization",
            true,
            true,
        );
        native_grant(
            &opened,
            fixture.principal(),
            &[
                C::ReadMetadata,
                C::ReadTenantMetadata,
                C::ReadBrokerRegistry,
                C::ReadWorkerRegistry,
                C::ReadMemberships,
                C::ReadConfiguration,
            ],
        );
    }
    let bundle = fixture.owned_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state);
    let (status, identity) = native_get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "administration")
        .expect("an administration context on tenant B")
        .clone();
    let availability = |operation: &str| {
        context["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["operation"] == operation)
            .unwrap()["availability"]
            .clone()
    };
    for operation in [
        "summary_read",
        "memberships_read",
        "configuration_read",
        "brokers_read",
        "workers_read",
        "quota_read",
        "usage_read",
    ] {
        assert_eq!(availability(operation), "available", "{operation}");
    }
    let id = context["id"].as_str().unwrap();

    let (status, summary) = native_get(&router, "/api/v1/human/summary?window=all", Some(id)).await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary["sections"]["resources"]["status"], "ready");
    assert_eq!(summary["sections"]["brokers"]["status"], "ready");
    assert_eq!(
        summary["sections"]["workers"],
        json!({
            "status": "ready",
            "coverage": "complete_registry",
            "data": {
                "by_state": {},
                "quota_held": "0",
                "groups": [],
                "groups_complete": true,
                "runtime_inventory": "unknown",
            },
        })
    );
    assert_eq!(summary["sections"]["quota"]["status"], "ready");
    assert_eq!(summary["sections"]["usage"]["status"], "ready");
    assert!(summary["read_receipt"]["audit_event_id"].is_string());

    let (status, memberships) =
        native_get(&router, "/api/v1/human/admin/memberships", Some(id)).await;
    assert_eq!(status, StatusCode::OK, "{memberships}");
    let items = memberships["items"].as_array().unwrap();
    assert!(items.iter().any(|item| item["own"] == true));
    // The 360° users section counts the same organization registry as the
    // detailed view, in its own snapshot: no page total and no name.
    assert_eq!(memberships["has_more"], false);
    let search = "/api/v1/human/admin/memberships?limit=1&q=SUMMARY%20member";
    let (status, page) = native_get(&router, search, Some(id)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["count_scope"], "page");
    assert_eq!(page["items"][0]["display_name"], "Synthetic summary member");
    let cursor = page["next_cursor"].as_str().unwrap();
    let (status, next) = native_get(&router, &format!("{search}&cursor={cursor}"), Some(id)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_eq!(next["items"][0]["display_name"], "Synthetic summary member");
    assert_ne!(
        page["items"][0]["membership_id"],
        next["items"][0]["membership_id"]
    );
    assert_eq!(
        next["has_more"], false,
        "member in the other organization must be excluded"
    );
    let tally = |predicate: &dyn Fn(&Value) -> bool| {
        items
            .iter()
            .filter(|item| predicate(item))
            .count()
            .to_string()
    };
    // The reader and the deactivated account are active members, the withdrawn
    // one is inactive, and the other organization is never counted.
    assert_eq!(items.len(), 3, "{memberships}");
    assert_eq!(
        summary["sections"]["memberships"]["data"]["by_state"]["active"],
        "2"
    );
    assert_eq!(
        summary["sections"]["memberships"]["data"]["by_state"]["inactive"],
        "1"
    );
    assert_eq!(
        summary["sections"]["memberships"]["data"]["inactive_accounts"],
        "1"
    );
    assert_eq!(
        summary["sections"]["memberships"],
        json!({
            "status": "ready",
            "coverage": "authorized_selection",
            "data": {
                "by_state": {
                    "active": tally(&|item| item["active"] == true),
                    "inactive": tally(&|item| item["active"] == false),
                },
                "inactive_accounts": tally(&|item| item["active"] == true && item["account_active"] == false),
            },
        })
    );
    for item in items {
        let name = item["display_name"].as_str().unwrap();
        assert!(
            !summary["sections"]["memberships"]
                .to_string()
                .contains(name)
        );
    }

    let (status, configuration) =
        native_get(&router, "/api/v1/human/admin/configuration", Some(id)).await;
    assert_eq!(status, StatusCode::OK, "{configuration}");
    let value = |key: &str| {
        configuration["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap()["value"]
            .clone()
    };
    assert_eq!(value("source_profile"), "owned_sources");
    assert_eq!(value("human_rights_marker"), "installed");

    let (status, usage) = native_get(&router, "/api/v1/human/admin/usage", Some(id)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the available usage projection may have no allocation"
    );
    assert!(usage["items"].as_array().unwrap().is_empty());
    assert_eq!(usage["billable"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_grant_read_returns_the_existing_grant_and_one_receipt() {
    use super::{
        owned_workers::read,
        races::{connection, snapshot, state},
    };
    use HumanCapabilityV1 as C;

    let fixture = NativeFixture::new_owned();
    grant(&fixture, &[C::ManageGrants, C::ReadMemberships]);
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "owned-grant-read-session".into(),
    };
    seed_event(&fixture, "B", &resource.resource_id, fixture.principal());
    let state = state(&fixture);
    let database = connection(&state);
    let format: u32 = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(format, 15, "native Store15");
    let (gateway, dashboard, _front) = membership_dashboard(gateway_router(state)).await;
    let bearer = NativeFixture::bearer("B");
    let (status, identity) = read(&dashboard, &bearer, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| {
            context["tenant_id"] == "B"
                && context["organization_scope"] == "synthetic-org"
                && context["mode"] == "administration"
        })
        .expect("the fixture offers the matching administration context");

    let resource_key = resource.key().unwrap();
    let stored_grant = || -> String {
        database
            .query_row(
                "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
                [&resource_key],
                |row| row.get(0),
            )
            .unwrap()
    };
    let prior_grant = stored_grant();
    let prior_head = snapshot(&database).0;
    let path = format!(
        "/api/v1/human/admin/grants?resource_kind=session&resource_id={}",
        resource.resource_id
    );
    let (status, body) = read(&dashboard, &bearer, &path, Some(context)).await;
    assert_eq!(status, StatusCode::OK);
    let body: HumanGrantV1 = serde_json::from_value(body).unwrap();
    assert_eq!(body.version, 1);
    assert_eq!(body.context_id, context["id"].as_str().unwrap());
    assert_eq!(
        body.authorization_version,
        context["authorization_version"].as_str().unwrap()
    );
    assert_eq!(body.source, "tenant_identity_resources");
    assert_eq!(body.resource, resource);
    assert_eq!(&body.owner, fixture.principal());
    assert_eq!(body.owner_display_name, "Synthetic local person");
    assert!(body.active);
    assert_eq!(body.revision, "1");
    assert!(body.shares.is_empty());

    let receipt = body.read_receipt;
    let (sequence, received_at, payload): (i64, String, String) = database
        .query_row(
            "SELECT seq,received_at,payload FROM events WHERE id=?1",
            [&receipt.audit_event_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let event: Event = serde_json::from_str(&payload).unwrap();
    assert_eq!(sequence, prior_head + 1);
    assert_eq!(snapshot(&database).0, sequence);
    assert_eq!(received_at, receipt.received_at);
    assert_eq!(event.kind, "control.identity.access");
    assert_eq!(event.data["action"], "grants");
    assert_eq!(event.data["request_id"], receipt.request_id);
    assert_eq!(event.data["principal"], json!(fixture.principal()));
    assert_eq!(event.data["mode"], "administration");
    assert_eq!(event.data["result_count"], 0);
    assert_eq!(stored_grant(), prior_grant);
    gateway.close().await;
}

async fn owned_worker_summary_on(format: u32) {
    use super::owned_workers::{context, provision_reader, read, reserve_workload_fixture_worker};
    use std::os::unix::fs::PermissionsExt;

    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        reserve_workload_fixture_worker(legacy);
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let bundle = files.take_startup();
    let reader = provision_reader(&bundle, HumanCapabilityV1::ReadWorkerRegistry);
    let broker_admin = provision_reader(&bundle, HumanCapabilityV1::ReadBrokerRegistry);
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|descriptor| descriptor.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, format);
    let source = descriptor.storage_binding.path();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state);
    const IDENTITY: &str = "/api/v1/human/identity";
    const SUMMARY: &str = "/api/v1/human/summary?window=all";
    let (status, identity) = read(&router, &reader, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = context(&identity, "administration");
    let (status, summary) = read(&router, &reader, SUMMARY, Some(admin)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["context_id"], admin["id"]);
    assert_eq!(
        summary["authorization_version"],
        admin["authorization_version"]
    );
    assert_eq!(summary["consistency"], "transaction_snapshot");
    let sections = &summary["sections"];
    assert_eq!(
        sections["workers"],
        json!({
            "status": "ready",
            "coverage": "complete_registry",
            "data": {
                "by_state": {"reserved": "1"},
                "quota_held": "1",
                "groups": [{
                    "association": "unregistered",
                    "runtime_kind": "docker",
                    "broker": null,
                    "by_state": {"reserved": "1"},
                    "quota_held": "1",
                }],
                "groups_complete": true,
                "runtime_inventory": "unknown",
            },
        })
    );
    assert_eq!(sections["quota"]["status"], "ready");
    assert_eq!(sections["quota"]["data"]["held_workers"], "1");
    assert_eq!(sections["usage"]["status"], "ready");
    assert_eq!(sections["usage"]["data"]["allocations"], "0");
    assert_eq!(
        sections["attention"],
        json!({"status":"unavailable", "code":"profile_unavailable"})
    );
    assert_eq!(sections["brokers"], json!({"status":"not_granted"}));
    assert_eq!(sections["resources"]["status"], "ready");
    assert_eq!(sections["decisions"]["status"], "ready");

    let database = rusqlite::Connection::open_with_flags(
        source,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let receipt = &summary["read_receipt"];
    let (payload, received_at): (String, String) = database
        .query_row(
            "SELECT payload,received_at FROM events WHERE kind='control.identity.access' AND id=?1",
            [receipt["audit_event_id"].as_str().unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let audited: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audited["data"]["action"], "summary");
    assert_eq!(audited["data"]["mode"], "administration");
    assert_eq!(audited["data"]["principal"], identity["principal"]);
    assert_eq!(audited["data"]["request_id"], receipt["request_id"]);
    assert_eq!(audited["data"]["result_count"], 5);
    assert_eq!(received_at, receipt["received_at"].as_str().unwrap());

    let (status, broker_identity) = read(&router, &broker_admin, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    for (bearer, selected) in [
        (&reader, context(&identity, "personal")),
        (&broker_admin, context(&broker_identity, "administration")),
    ] {
        let (status, summary) = read(&router, bearer, SUMMARY, Some(selected)).await;
        assert_eq!(status, StatusCode::OK);
        for section in ["workers", "quota", "usage"] {
            assert_eq!(
                summary["sections"][section],
                json!({"status":"not_granted"})
            );
        }
    }
}

#[tokio::test]
async fn owned_worker_summary_format15_counts_only_durable_worker_facts() {
    owned_worker_summary_on(15).await;
}

async fn owned_accounting_summary_on(format: u32) {
    use super::owned_workers::{context, provision_reader, read};
    use crate::control::{QuotaPolicyV1, WorkerStateV1};
    use std::os::unix::fs::PermissionsExt;

    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        for seconds in [0, 1] {
            let terminal = legacy.finish_usage_worker_for_test(Some(seconds));
            assert_eq!(terminal.worker.state, WorkerStateV1::Terminal);
            assert!(!terminal.worker.quota_held);
        }
        let unknown = legacy.finish_usage_worker_for_test(None);
        assert_eq!(unknown.worker.state, WorkerStateV1::InDoubt);
        assert!(unknown.worker.quota_held);
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let bundle = files.take_startup();
    let reader = provision_reader(&bundle, HumanCapabilityV1::ReadWorkerRegistry);
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, format);
    let source = descriptor.storage_binding.path();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_worker_quotas(vec![(
        "A".into(),
        QuotaPolicyV1 {
            version: 1,
            max_active_workers: 5,
            max_cpu_millis: 7000,
            max_memory_bytes: 4 * 1024 * 1024 * 1024,
            max_timeout_seconds: 7200,
        },
    )])
    .unwrap();
    let router = gateway_router(state);
    let (status, identity) = read(&router, &reader, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = context(&identity, "administration");
    let (status, summary) = read(
        &router,
        &reader,
        "/api/v1/human/summary?window=24h",
        Some(admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["context_id"], admin["id"]);
    assert_eq!(
        summary["authorization_version"],
        admin["authorization_version"]
    );
    assert_eq!(summary["consistency"], "transaction_snapshot");
    let period = &summary["period"];
    assert_eq!(period["window"], "24h");
    assert_eq!(period["to"], summary["evaluated_at"]);
    let from = chrono::DateTime::parse_from_rfc3339(period["from"].as_str().unwrap()).unwrap();
    let to = chrono::DateTime::parse_from_rfc3339(period["to"].as_str().unwrap()).unwrap();
    assert_eq!(to - from, chrono::Duration::hours(24));

    let sections = &summary["sections"];
    assert_eq!(
        sections["quota"],
        json!({
            "status": "ready",
            "coverage": "complete_registry",
            "data": {
                "max_active_workers": "5",
                "max_cpu_millis": "7000",
                "max_memory_bytes": "4294967296",
                "held_workers": "1",
                "held_cpu_millis": "2000",
                "held_memory_bytes": "1073741824",
            },
        }),
    );
    assert_eq!(
        sections["usage"],
        json!({
            "status": "ready",
            "coverage": "complete_registry",
            "data": {
                "allocations": "2",
                "duration_ns": "1000000000",
                "cpu_millicore_nanoseconds": "2000000000000",
                "memory_byte_nanoseconds": "1073741824000000000",
                "method_version": 1,
                "billable": false,
            },
        }),
    );
    assert_eq!(sections["workers"]["data"]["runtime_inventory"], "unknown");
    assert_eq!(
        sections["attention"],
        json!({"status":"unavailable", "code":"profile_unavailable"})
    );

    let database = rusqlite::Connection::open_with_flags(
        source,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let receipt = &summary["read_receipt"];
    let (payload, received_at): (String, String) = database
        .query_row(
            "SELECT payload,received_at FROM events WHERE kind='control.identity.access' AND id=?1",
            [receipt["audit_event_id"].as_str().unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let audited: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audited["data"]["action"], "summary");
    assert_eq!(audited["data"]["mode"], "administration");
    assert_eq!(audited["data"]["principal"], identity["principal"]);
    assert_eq!(audited["data"]["request_id"], receipt["request_id"]);
    assert_eq!(audited["data"]["result_count"], 5);
    assert_eq!(received_at, receipt["received_at"].as_str().unwrap());
    let count: i64 = database
        .query_row(
            "SELECT COUNT(*) FROM events WHERE kind='control.identity.access' AND json_extract(payload,'$.data.action') IN ('summary','quota','usage')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "quota and usage share the summary receipt");
}

#[tokio::test]
async fn owned_accounting_summary_format15_reads_quota_and_observed_usage_with_one_receipt() {
    owned_accounting_summary_on(15).await;
}

async fn owned_quota_on(format: u32) {
    use super::owned_workers::{context, provision_reader, read, reserve_workload_fixture_worker};
    use crate::control::QuotaPolicyV1;
    use rusqlite::OpenFlags;
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: &str = "/api/v1/human/identity";
    const QUOTA: &str = "/api/v1/human/admin/quota";
    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        reserve_workload_fixture_worker(legacy);
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let bundle = files.take_startup();
    let reader = provision_reader(&bundle, HumanCapabilityV1::ReadWorkerRegistry);
    let broker_admin = provision_reader(&bundle, HumanCapabilityV1::ReadBrokerRegistry);
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|descriptor| descriptor.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, format);
    let source = descriptor.storage_binding.path();
    let policy = QuotaPolicyV1 {
        version: 1,
        max_active_workers: 5,
        max_cpu_millis: 7000,
        max_memory_bytes: 4 * 1024 * 1024 * 1024,
        max_timeout_seconds: 7200,
    };
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_worker_quotas(vec![("A".into(), policy)])
    .unwrap();
    let router = gateway_router(state);
    let (status, identity) = read(&router, &reader, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = context(&identity, "administration");
    let operations = admin["operations"].as_array().unwrap();
    let operation = |name: &str| {
        operations
            .iter()
            .find(|entry| entry["operation"] == name)
            .unwrap()
    };
    assert_eq!(operation("quota_read")["permission"], "granted");
    assert_eq!(operation("quota_read")["availability"], "available");

    let (status, body) = read(&router, &reader, QUOTA, Some(admin)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["context_id"], admin["id"]);
    assert_eq!(
        body["authorization_version"],
        admin["authorization_version"]
    );
    let quota: HumanQuotaV1 = serde_json::from_value(body).unwrap();
    assert_eq!(quota.version, 1);
    assert_eq!(quota.source, "tenant_worker_reservations");
    assert_eq!(quota.max_timeout_seconds, "7200");
    assert_eq!(quota.quota.max_active_workers, "5");
    assert_eq!(quota.quota.max_cpu_millis, "7000");
    assert_eq!(quota.quota.max_memory_bytes, "4294967296");
    assert_eq!(quota.quota.held_workers, "1");
    assert_eq!(quota.quota.held_cpu_millis, "2000");
    assert_eq!(quota.quota.held_memory_bytes, "1073741824");

    let database = rusqlite::Connection::open_with_flags(
        &source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let receipt = &quota.read_receipt;
    let (payload, received_at): (String, String) = database
        .query_row(
            "SELECT payload,received_at FROM events WHERE kind='control.identity.access' AND id=?1",
            [&receipt.audit_event_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let audited: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(audited["data"]["action"], "quota");
    assert_eq!(audited["data"]["mode"], "administration");
    assert_eq!(audited["data"]["principal"], identity["principal"]);
    assert_eq!(audited["data"]["request_id"], receipt.request_id);
    assert_eq!(audited["data"]["result_count"], 1);
    assert_eq!(received_at, receipt.received_at);

    let (status, broker_identity) = read(&router, &broker_admin, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    for (bearer, selected) in [
        (&reader, context(&identity, "personal")),
        (&broker_admin, context(&broker_identity, "administration")),
    ] {
        let (status, refused) = read(&router, bearer, QUOTA, Some(selected)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(refused["error"]["code"], "permission_denied");
        assert!(refused.get("quota").is_none() && refused.get("read_receipt").is_none());
    }
    let held = rusqlite::Connection::open_with_flags(
        &source,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    held.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (status, unavailable) = read(&router, &reader, QUOTA, Some(admin)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(unavailable.get("quota").is_none() && unavailable.get("read_receipt").is_none());
    held.execute_batch("ROLLBACK").unwrap();
    let count: i64 = database
        .query_row(
            "SELECT COUNT(*) FROM events WHERE kind='control.identity.access' AND json_extract(payload,'$.data.action') IN ('quota','usage')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "only the successful quota read leaves a receipt");
}

#[tokio::test]
async fn owned_quota_format15_reports_configured_limits_and_durable_reservations() {
    owned_quota_on(15).await;
}

async fn owned_usage_on(format: u32, intervals: &[i64]) {
    use super::owned_workers::{context, provision_reader, read};
    use crate::control::{AllocationProvenanceV1, WorkerStateV1};
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: &str = "/api/v1/human/identity";
    const USAGE: &str = "/api/v1/human/admin/usage?limit=1";
    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut expected = Vec::new();
    let mut unknown_attempt = None;
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(format, |legacy| {
        for &seconds in intervals {
            let result = legacy.finish_usage_worker_for_test(Some(seconds));
            assert_eq!(result.worker.state, WorkerStateV1::Terminal);
            assert!(!result.worker.quota_held);
            expected.push((result, seconds));
        }
        let unknown = legacy.finish_usage_worker_for_test(None);
        assert_eq!(unknown.worker.state, WorkerStateV1::InDoubt);
        assert!(unknown.worker.quota_held);
        unknown_attempt = Some(unknown.worker.attempt.attempt_id);
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let unknown_attempt = unknown_attempt.unwrap();
    expected.sort_unstable_by(|left, right| {
        left.0
            .worker
            .attempt
            .attempt_id
            .cmp(&right.0.worker.attempt.attempt_id)
    });
    let bundle = files.take_startup();
    let reader = provision_reader(&bundle, HumanCapabilityV1::ReadWorkerRegistry);
    let broker_admin = provision_reader(&bundle, HumanCapabilityV1::ReadBrokerRegistry);
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, format);
    let source = descriptor.storage_binding.path();
    let router = gateway_router(
        GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let (status, identity) = read(&router, &reader, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let admin = context(&identity, "administration");
    let usage = admin["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["operation"] == "usage_read")
        .unwrap();
    assert_eq!(usage["permission"], "granted");
    assert_eq!(usage["availability"], "available");

    let database = rusqlite::Connection::open_with_flags(
        source,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let mut path = USAGE.to_owned();
    let mut previous_receipt_seq = 0;
    for (index, (terminal, seconds)) in expected.iter().enumerate() {
        let (status, body) = read(&router, &reader, &path, Some(admin)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["context_id"], admin["id"]);
        assert_eq!(
            body["authorization_version"],
            admin["authorization_version"]
        );
        let page: HumanUsagePageV1 = serde_json::from_value(body).unwrap();
        assert_eq!(page.version, 1);
        assert_eq!(page.source, "tenant_terminal_allocations");
        assert_eq!(page.method_version, 1);
        assert!(!page.billable);
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_ne!(item.attempt_id, unknown_attempt);
        assert_eq!(item.attempt_id, terminal.worker.attempt.attempt_id);
        assert_eq!(item.worker_id, terminal.worker.worker_id);
        assert_eq!(item.terminal_observation_id, terminal.receipt.operation_id);
        let duration = u128::try_from(*seconds).unwrap() * 1_000_000_000;
        assert_eq!(item.duration_ns, duration.to_string());
        assert_eq!(
            item.cpu_millicore_nanoseconds,
            (2000 * duration).to_string()
        );
        assert_eq!(
            item.memory_byte_nanoseconds,
            (1_073_741_824 * duration).to_string()
        );
        assert_eq!(item.method_version, 1);
        assert!(!item.billable);
        assert_eq!(item.source.provenance, AllocationProvenanceV1::Observed);

        let receipt = &page.read_receipt;
        let (seq, payload, received_at): (i64, String, String) = database
            .query_row(
                "SELECT seq,payload,received_at FROM events WHERE kind='control.identity.access' AND id=?1",
                [&receipt.audit_event_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let audited: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(audited["data"]["action"], "usage");
        assert_eq!(audited["data"]["mode"], "administration");
        assert_eq!(audited["data"]["principal"], identity["principal"]);
        assert_eq!(audited["data"]["request_id"], receipt.request_id);
        assert_eq!(audited["data"]["result_count"], 1);
        assert_eq!(received_at, receipt.received_at);
        assert!(seq > previous_receipt_seq);
        previous_receipt_seq = seq;

        assert_eq!(page.has_more, index + 1 < expected.len());
        if page.has_more {
            let cursor = page.next_cursor.as_deref().unwrap();
            let wrong_query = format!("/api/v1/human/admin/usage?limit=2&cursor={cursor}");
            let (status, error) = read(&router, &reader, &wrong_query, Some(admin)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(error["error"]["code"], "invalid_cursor");
            assert!(error.get("items").is_none() && error.get("read_receipt").is_none());
            path = format!("{USAGE}&cursor={cursor}");
        } else {
            assert!(page.next_cursor.is_none());
        }
    }

    let (status, broker_identity) = read(&router, &broker_admin, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    for (bearer, selected) in [
        (&reader, context(&identity, "personal")),
        (&broker_admin, context(&broker_identity, "administration")),
    ] {
        let (status, error) = read(&router, bearer, USAGE, Some(selected)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error["error"]["code"], "permission_denied");
        assert!(error.get("items").is_none() && error.get("read_receipt").is_none());
    }
    let count: i64 = database
        .query_row(
            "SELECT COUNT(*) FROM events WHERE kind='control.identity.access' AND json_extract(payload,'$.data.action')='usage'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, i64::try_from(expected.len()).unwrap());
}

#[tokio::test]
async fn owned_usage_format15_keeps_terminal_facts_and_audits_the_read() {
    owned_usage_on(15, &[0, 1]).await;
}

pub(super) async fn post(
    router: &Router,
    bearer: &str,
    path: &str,
    context: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let request = axum::http::Request::post(path)
        .header("authorization", format!("Bearer {bearer}"))
        .header("x-aiguard-context", context)
        .header("content-type", "application/json; charset=utf-8")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262_144)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn seed_organization_member(fixture: &NativeFixture) -> MembershipV1 {
    use HumanCapabilityV1 as C;
    let PrincipalRefV1::HumanLocal {
        installation_id, ..
    } = fixture.principal()
    else {
        panic!("fixture must retain its local human identity");
    };
    let member = PrincipalRefV1::HumanLocal {
        installation_id: installation_id.clone(),
        account_id: uuid::Uuid::new_v4().to_string(),
    };
    let opened = fixture.open();
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: member.clone(),
                display_name: "Synthetic member".into(),
                revision: 1,
                active: true,
            },
        },
    );
    let organization = memberships(fixture, &opened)[0].organization_scope.clone();
    let membership = MembershipV1 {
        version: 1,
        membership_id: uuid::Uuid::new_v4().to_string(),
        principal: member,
        tenant_id: "B".into(),
        organization_scope: organization,
        revision: 1,
        active: true,
        capabilities: [C::ReadMetadata].into_iter().collect(),
    };
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: membership.clone(),
        },
    );
    membership
}

fn seed_delegated_membership(fixture: &NativeFixture) -> MembershipV1 {
    use HumanCapabilityV1 as C;
    let membership = seed_organization_member(fixture);
    grant(
        fixture,
        &[
            C::ReadMetadata,
            C::ReadTenantMetadata,
            C::ReadMemberships,
            C::ManageMemberships,
        ],
    );
    membership
}

fn durable_identity_state(database: &rusqlite::Connection) -> (i64, i64) {
    database
        .query_row(
            "SELECT authorization_revision, (SELECT COUNT(*) FROM events WHERE kind='control.identity.mutation') \
             FROM identity_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[tokio::test]
async fn owned_grant_change_returns_one_durable_receipt_and_keeps_the_source_available() {
    use super::races::{connection, state};
    use HumanCapabilityV1 as C;

    const IDENTITY: &str = "/api/v1/human/identity";
    const GRANTS: &str = "/api/v1/human/admin/grants";
    const OWNED_GRANTS: &str = "/api/v1/human/owned/admin/grants";
    let fixture = NativeFixture::new_owned();
    let member = seed_organization_member(&fixture);
    grant(&fixture, &[C::ManageGrants, C::ReadMemberships]);
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "owned-grant-change-session".into(),
    };
    seed_event(&fixture, "B", &resource.resource_id, fixture.principal());
    let state = state(&fixture);
    let database = connection(&state);
    let format: u32 = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(format, 15, "native Store15");
    let (prior_revision, prior_mutations) = durable_identity_state(&database);
    let router = gateway_router(state);
    let bearer = NativeFixture::bearer("B");
    let admin_context_id = |identity: &Value| {
        identity["contexts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|context| {
                context["tenant_id"] == "B"
                    && context["organization_scope"] == member.organization_scope.as_str()
                    && context["mode"] == "administration"
            })
            .expect("the fixture offers the matching administration context")["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (status, identity) = get(&router, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let original_context = admin_context_id(&identity);
    let operation_id = uuid::Uuid::new_v4().to_string();
    let body = json!({
        "operation_id": operation_id,
        "resource": resource,
        "expected_revision": "1",
        "shares": [{"principal": member.principal, "permissions": ["metadata"]}],
    });
    let (status, original_receipt) = post(&router, &bearer, GRANTS, &original_context, &body).await;
    assert_eq!(status, StatusCode::OK);
    let receipt: HumanGrantChangeReceiptV1 =
        serde_json::from_value(original_receipt.clone()).unwrap();
    let next_revision = prior_revision + 1;
    assert_eq!(receipt.version, 1);
    assert_eq!(receipt.operation_id, operation_id);
    assert_eq!(receipt.resource, resource);
    assert_eq!(receipt.grant_revision, "2");
    assert_eq!(receipt.authorization_revision, next_revision.to_string());
    assert_eq!(
        durable_identity_state(&database),
        (next_revision, prior_mutations + 1)
    );

    let payload: String = database
        .query_row(
            "SELECT payload FROM events WHERE seq=?1",
            [receipt.audit_seq.parse::<i64>().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    let event: Event = serde_json::from_str(&payload).unwrap();
    assert_eq!(event.kind, "control.identity.mutation");
    assert_eq!(event.data["mutation"]["operation_id"], operation_id);
    assert_eq!(event.data["mutation"]["actor"], json!(fixture.principal()));

    let (status, identity) = get(&router, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let current_context = admin_context_id(&identity);
    assert_ne!(current_context, original_context);
    let (status, replay_receipt) = post(&router, &bearer, GRANTS, &current_context, &body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_receipt, original_receipt);
    assert_eq!(
        durable_identity_state(&database),
        (next_revision, prior_mutations + 1)
    );

    let read_path = format!(
        "{GRANTS}?resource_kind=session&resource_id={}",
        resource.resource_id
    );
    let (status, grant) = get(&router, &read_path, Some(&current_context)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grant["resource"], body["resource"]);
    assert_eq!(grant["owner"], json!(fixture.principal()));
    assert_eq!(grant["revision"], "2");
    assert_eq!(
        grant["shares"],
        json!([{
            "principal": member.principal,
            "display_name": "Synthetic member",
            "permissions": ["metadata"],
        }])
    );

    let mut stale = body.clone();
    stale["operation_id"] = json!(uuid::Uuid::new_v4().to_string());
    let mut invalid = stale.clone();
    invalid["shares"][0]["permissions"] = json!([]);
    let (gateway, dashboard, _front) = membership_dashboard(router.clone()).await;
    for (target, path) in [
        (&router, GRANTS),
        (&router, OWNED_GRANTS),
        (&dashboard, GRANTS),
    ] {
        let (status, response) = post(target, &bearer, path, &current_context, &stale).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {response}");
        assert_eq!(response["error"]["code"], "conflict");
        assert_eq!(response["error"]["retry_action"], "reread");
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("The shares changed")
        );
        let (status, response) = post(target, &bearer, path, &current_context, &invalid).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {response}");
        assert_eq!(response["error"]["code"], "invalid_request");
        assert_eq!(response["error"]["retry_action"], "retry");
        assert_eq!(
            response["error"]["message"],
            "Check the share change fields, then try again."
        );
    }
    let (status, response) = post(
        &router,
        &bearer,
        &format!("{OWNED_GRANTS}?resource_kind=session"),
        &current_context,
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["error"]["code"], "invalid_request");
    assert_eq!(
        durable_identity_state(&database),
        (next_revision, prior_mutations + 1)
    );
    gateway.close().await;
}

async fn membership_dashboard(gateway: Router) -> (LoopbackGateway, Router, tempfile::TempDir) {
    let (gateway, address) = LoopbackGateway::start(gateway).await;
    let front = tempfile::tempdir().unwrap();
    let dashboard = dashboard_router_with_human_mode(
        &format!("http://{address}"),
        None,
        front.path().to_owned(),
        None,
        true,
    )
    .unwrap();
    (gateway, dashboard, front)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_sources_apply_a_delegated_membership_change_under_the_write_epoch() {
    use HumanCapabilityV1 as C;
    let fixture = NativeFixture::new_owned();
    let bearer = NativeFixture::bearer("B");
    let membership = seed_delegated_membership(&fixture);
    let withheld = C::Export;
    let administrator = memberships(&fixture, &fixture.open());
    assert_eq!(administrator.len(), 1);
    assert!(
        !administrator[0].capabilities.contains(&withheld),
        "the fixture administrator must lack export"
    );
    let bundle = fixture.owned_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let owned = state.owned_human.as_ref().unwrap().clone();
    let tenant = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == membership.tenant_id)
        .unwrap();
    let store = state.tenants[tenant].store.sqlite().unwrap().clone();
    let database = super::races::connection(&state);
    let expected_generation = || {
        let _epoch = owned.owner.try_read_epoch().unwrap();
        owned.discovery_generation(tenant).unwrap()
    };
    let count_mutations = || {
        database
            .query_row(
                "SELECT COUNT(*) FROM events WHERE kind='control.identity.mutation'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let before = expected_generation();
    let mutations_before = count_mutations();
    let router = gateway_router(state);
    let (gateway, dashboard, _front) = membership_dashboard(router.clone()).await;
    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "administration")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!(
        "/api/v1/human/admin/memberships/{}",
        membership.membership_id
    );
    let body = serde_json::json!({
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "expected_revision": "1",
        "capabilities": ["read_metadata"],
        "active": false,
    });
    let (status, receipt) = post(&dashboard, &bearer, &path, &context, &body).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["membership_revision"], "2");
    let after = expected_generation();
    assert!(after != before);
    assert_eq!(count_mutations(), mutations_before + 1);
    let (status, stale) = get(&router, "/api/v1/human/admin/memberships", Some(&context)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{stale}");
    assert_eq!(stale["error"]["code"], "context_revoked");

    let (status, identity) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "administration")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, replayed) = post(&router, &bearer, &path, &context, &body).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, receipt);
    assert!(expected_generation() == after);
    assert_eq!(count_mutations(), mutations_before + 1);

    // A right the administrator does not hold is refused on this profile too.
    let escalation = serde_json::json!({
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "expected_revision": "2",
        "capabilities": [C::ReadMetadata, withheld],
        "active": true,
    });
    let audit_before_refusal = super::races::snapshot(&database);
    let (status, refusal) = post(&router, &bearer, &path, &context, &escalation).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refusal}");
    assert_eq!(refusal["error"]["code"], "permission_denied");
    assert_eq!(super::races::snapshot(&database), audit_before_refusal);
    assert!(expected_generation() == after);
    assert_eq!(count_mutations(), mutations_before + 1);
    // The owned memberships read shows the durable change.
    let (status, page) = get(&router, "/api/v1/human/admin/memberships", Some(&context)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let item = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["membership_id"] == membership.membership_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(item["active"], false);
    assert_eq!(item["revision"], "2");

    let operation_id = uuid::Uuid::new_v4().to_string();
    let fault = store.test_fail_after_membership_commit(operation_id.clone());
    let reactivate = serde_json::json!({
        "operation_id": operation_id,
        "expected_revision": "2",
        "capabilities": ["read_metadata"],
        "active": true,
    });
    let (status, failure) = post(&router, &bearer, &path, &context, &reactivate).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failure}");
    assert!(failure.get("audit_seq").is_none());
    assert!(
        fault.load(Ordering::Acquire),
        "the real SQLite commit was reached"
    );
    assert_eq!(count_mutations(), mutations_before + 2);
    assert!(expected_generation() == after);
    let (status, failure) = get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failure}");
    assert_eq!(owned.coverage.load(Ordering::Acquire), REBUILD_REQUIRED);
    gateway.close().await;
}

fn provision_owned_organization(
    bundle: &HumanOwnedStartupBundle,
    descriptor: &crate::human_authority::HumanSourceDescriptorV1,
    organization: &str,
    administrator_capabilities: &[HumanCapabilityV1],
) -> (String, PrincipalRefV1, MembershipV1) {
    use HumanCapabilityV1 as C;

    let tenant = descriptor.tenant_id.as_deref().unwrap();
    let source = bundle.owner.source_token(descriptor.source_id).unwrap();
    let store = bundle.stores.get(&descriptor.source_id).unwrap();
    let provision = |display_name: &str, capabilities: &[C]| {
        let principal = PrincipalRefV1::HumanLocal {
            installation_id: descriptor.installation_id.to_string(),
            account_id: uuid::Uuid::new_v4().to_string(),
        };
        let bearer = generate_local_credential().unwrap();
        let membership = MembershipV1 {
            version: 1,
            membership_id: uuid::Uuid::new_v4().to_string(),
            principal: principal.clone(),
            tenant_id: tenant.into(),
            organization_scope: organization.into(),
            revision: 1,
            active: true,
            capabilities: capabilities.iter().copied().collect(),
        };
        let epoch = bundle.owner.try_write_epoch().unwrap();
        store
            .provision_local_human_scoped(
                &epoch,
                &source,
                &LocalHumanProvisionV1 {
                    version: 1,
                    mutations: [
                        change(IdentityChangeV1::Account {
                            expected_revision: 0,
                            account: HumanAccountV1 {
                                version: 1,
                                principal: principal.clone(),
                                display_name: display_name.into(),
                                revision: 1,
                                active: true,
                            },
                        }),
                        change(IdentityChangeV1::Credential {
                            expected_revision: 0,
                            binding: LocalCredentialV1 {
                                version: 1,
                                credential_id: uuid::Uuid::new_v4().to_string(),
                                principal,
                                sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
                                revision: 1,
                                active: true,
                                expires_at: None,
                            },
                        }),
                        change(IdentityChangeV1::Membership {
                            expected_revision: 0,
                            membership: membership.clone(),
                        }),
                    ],
                },
            )
            .unwrap();
        (bearer, membership)
    };
    let (bearer, administrator) = provision("Synthetic administrator", administrator_capabilities);
    let (_, member) = provision("Synthetic member", &[C::ReadMetadata]);
    (bearer, administrator.principal, member)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_membership_post_on_format15_requires_an_admin_and_returns_the_durable_receipt() {
    use super::owned_workers::{context, read};
    use HumanCapabilityV1 as C;
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: &str = "/api/v1/human/identity";
    const MEMBERSHIPS: &str = "/api/v1/human/admin/memberships";
    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(15, |legacy| {
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let bundle = files.take_startup();
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, 15);
    let database_path = descriptor.storage_binding.path();
    let (bearer, _, member) = provision_owned_organization(
        &bundle,
        descriptor,
        "synthetic-membership-administration",
        &[C::ReadMetadata, C::ReadMemberships, C::ManageMemberships],
    );
    let membership_id = member.membership_id;
    let router = gateway_router(
        GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let (status, identity) = read(&router, &bearer, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let admin = context(&identity, "administration");
    let catalogue = admin["operations"].as_array().unwrap();
    let offer = catalogue
        .iter()
        .find(|entry| entry["operation"] == "memberships_manage")
        .unwrap();
    assert_eq!(offer["permission"], "granted");

    // The receipt must identify the durable mutation of this exact membership.
    let database = rusqlite::Connection::open_with_flags(
        database_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let operation_id = uuid::Uuid::new_v4().to_string();
    let audit_positions = || {
        let mut statement = database
            .prepare("SELECT seq FROM events WHERE kind='control.identity.mutation' AND json_extract(payload,'$.data.mutation.operation_id')=?1")
            .unwrap();
        statement
            .query_map([&operation_id], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let path = format!("{MEMBERSHIPS}/{membership_id}");
    let body = json!({
        "operation_id": operation_id,
        "expected_revision": "1",
        "capabilities": ["read_metadata"],
        "active": false,
    });
    let personal = context(&identity, "personal")["id"].as_str().unwrap();
    let (status, response) = post(&router, &bearer, &path, personal, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(response["error"]["code"], "permission_denied");
    assert!(response.get("audit_seq").is_none());
    assert!(audit_positions().is_empty());

    let admin_id = admin["id"].as_str().unwrap();
    let request = |target: &str| {
        axum::http::Request::post(target)
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-aiguard-context", admin_id)
    };
    for (content_type, content) in invalid_membership_uploads(&body) {
        let response = router
            .clone()
            .oneshot(
                request(&path)
                    .header("content-type", content_type)
                    .body(Body::from(content))
                    .unwrap(),
            )
            .await
            .unwrap();
        require_invalid_membership_request(response).await;
    }
    let encoded = serde_json::to_vec(&body).unwrap();
    let mut oversized = encoded.clone();
    oversized.resize(4097, b' ');
    let target_with_query = format!("{path}?limit=1");
    let mut revision_overflow = body.clone();
    revision_overflow["expected_revision"] = json!(u64::MAX.to_string());
    for invalid in [
        request(&path)
            .header("content-type", "application/json")
            .body(Body::from(oversized))
            .unwrap(),
        request(&target_with_query)
            .header("content-type", "application/json")
            .body(Body::from(encoded))
            .unwrap(),
        request(&path)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&revision_overflow).unwrap()))
            .unwrap(),
    ] {
        let response = router.clone().oneshot(invalid).await.unwrap();
        require_invalid_membership_request(response).await;
    }

    let stalled = request(&path)
        .header("content-type", "application/json")
        .body(Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(8), router.clone().oneshot(stalled))
        .await
        .expect("the authenticated body upload must be bounded")
        .unwrap();
    require_invalid_membership_request(response).await;
    let unauthenticated = axum::http::Request::post(&path)
        .header("content-type", "application/json")
        .body(Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> {
                panic!("unauthenticated membership uploads must not be polled")
            },
        )))
        .unwrap();
    let response = router.clone().oneshot(unauthenticated).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(audit_positions().is_empty());

    let (gateway, dashboard, _front) = membership_dashboard(router.clone()).await;
    let mut repeated_capability = body.clone();
    repeated_capability["capabilities"] = json!(["read_metadata", "read_metadata"]);
    let (status, receipt) = post(&dashboard, &bearer, &path, admin_id, &repeated_capability).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["operation_id"], operation_id);
    assert_eq!(receipt["membership_id"], membership_id);
    assert_eq!(receipt["membership_revision"], "2");
    let audit_seq = receipt["audit_seq"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    assert_eq!(audit_positions(), [audit_seq]);

    let (status, denied) = read(&router, &bearer, MEMBERSHIPS, Some(admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["code"], "context_revoked");
    let (status, current_identity) = read(&router, &bearer, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK);
    let current = context(&current_identity, "administration");
    let (status, replayed) = post(
        &router,
        &bearer,
        &path,
        current["id"].as_str().unwrap(),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, receipt);
    assert_eq!(audit_positions(), [audit_seq]);
    let (status, page) = read(&router, &bearer, MEMBERSHIPS, Some(current)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let member = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["membership_id"] == membership_id)
        .unwrap();
    assert_eq!(member["active"], false);
    assert_eq!(member["revision"], "2");
    gateway.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_grant_format15_reads_and_replays_one_durable_admin_change_through_dashboard() {
    use super::{
        owned_workers::{context, read},
        races::snapshot,
    };
    use crate::audit::identity::projection::Record as IdentityAuditRecord;
    use HumanCapabilityV1 as C;
    use ResourcePermissionV1 as P;
    use std::os::unix::fs::PermissionsExt;

    const IDENTITY: &str = "/api/v1/human/identity";
    const GRANTS: &str = "/api/v1/human/admin/grants";
    const ORGANIZATION: &str = "synthetic-grant-administration";
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "owned-grant-format15-session".into(),
    };
    let historical = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap();
    let mut files = Store::owned_control_fixture_with_legacy_setup_for_test(15, |legacy| {
        let mut event = Event::new("fixture.owned-journal");
        event.session_id = Some(resource.resource_id.clone());
        legacy.append(event).unwrap();
        legacy
            .migrate_human_rights_v2(&historical.path().join("before-rights.sqlite"))
            .unwrap();
    });
    let bundle = files.take_startup();
    let descriptor = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .unwrap();
    assert_eq!(descriptor.required_format, 15);
    let database_path = descriptor.storage_binding.path();
    let (bearer, administrator, member) = provision_owned_organization(
        &bundle,
        descriptor,
        ORGANIZATION,
        &[
            C::ReadMetadata,
            C::ReadContent,
            C::ReadMemberships,
            C::ManageGrants,
        ],
    );
    let initial_grant = ResourceGrantV1 {
        version: 1,
        tenant_id: member.tenant_id.clone(),
        organization_scope: ORGANIZATION.into(),
        resource: resource.clone(),
        owner: administrator.clone(),
        revision: 1,
        active: true,
        shares: vec![ResourceShareV1 {
            principal: member.principal.clone(),
            permissions: [P::Metadata].into_iter().collect(),
        }],
    };
    {
        let source = bundle.owner.source_token(descriptor.source_id).unwrap();
        let epoch = bundle.owner.try_write_epoch().unwrap();
        bundle
            .stores
            .get(&descriptor.source_id)
            .unwrap()
            .mutate_identity_scoped(
                &epoch,
                &source,
                &change(IdentityChangeV1::ResourceGrant {
                    expected_revision: 0,
                    grant: initial_grant.clone(),
                }),
            )
            .unwrap();
    }
    let database = rusqlite::Connection::open_with_flags(
        database_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let format: u32 = database
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(format, 15);
    let (prior_revision, prior_mutations) = durable_identity_state(&database);
    let verify_read = |body, context: &Value, revision: &str, prior_head| {
        let grant: HumanGrantV1 = serde_json::from_value(body).unwrap();
        assert_eq!(grant.context_id, context["id"].as_str().unwrap());
        assert_eq!(
            grant.authorization_version,
            context["authorization_version"].as_str().unwrap()
        );
        assert_eq!(grant.resource, resource);
        assert_eq!(grant.owner, administrator);
        assert!(grant.active);
        assert_eq!(grant.revision, revision);
        assert_eq!(grant.shares.len(), 1);
        assert_eq!(grant.shares[0].principal, member.principal);
        assert_eq!(grant.shares[0].display_name, "Synthetic member");

        let receipt = &grant.read_receipt;
        let (seq, received_at, payload): (i64, String, String) = database
            .query_row(
                "SELECT seq,received_at,payload FROM events WHERE id=?1",
                [&receipt.audit_event_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let event: Event = serde_json::from_str(&payload).unwrap();
        assert_eq!(seq, prior_head + 1);
        assert_eq!(snapshot(&database).0, seq);
        assert_eq!(received_at, receipt.received_at);
        assert_eq!(event.kind, "control.identity.access");
        assert_eq!(event.data["action"], "grants");
        assert_eq!(event.data["request_id"], receipt.request_id);
        assert_eq!(event.data["principal"], json!(administrator));
        assert_eq!(event.data["mode"], "administration");
        assert_eq!(event.data["result_count"], 1);
        grant
    };
    let router = gateway_router(
        GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )
        .unwrap(),
    );
    let (gateway, dashboard, _front) = membership_dashboard(router).await;
    let (status, identity) = read(&dashboard, &bearer, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    assert_eq!(identity["principal"], json!(administrator));
    let original = context(&identity, "administration");
    assert_eq!(original["organization_scope"], ORGANIZATION);
    let offer = original["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["operation"] == "grants_manage")
        .unwrap();
    assert_eq!(offer["permission"], "granted");
    assert_eq!(offer["availability"], "available");
    assert_eq!(offer["scope"], "organization");

    let path = format!(
        "{GRANTS}?resource_kind=session&resource_id={}",
        resource.resource_id
    );
    let prior_head = snapshot(&database).0;
    let (status, body) = read(&dashboard, &bearer, &path, Some(original)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let grant = verify_read(body, original, "1", prior_head);
    assert_eq!(grant.shares[0].permissions, [P::Metadata]);

    let operation_id = uuid::Uuid::new_v4().to_string();
    let body = json!({
        "operation_id": operation_id,
        "resource": resource,
        "expected_revision": grant.revision,
        "shares": [{"principal": member.principal, "permissions": ["metadata", "content"]}],
    });
    let (status, original_receipt) = post(
        &dashboard,
        &bearer,
        GRANTS,
        original["id"].as_str().unwrap(),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{original_receipt}");
    let receipt: HumanGrantChangeReceiptV1 =
        serde_json::from_value(original_receipt.clone()).unwrap();
    let expected_state = (prior_revision + 1, prior_mutations + 1);
    assert_eq!(receipt.version, 1);
    assert_eq!(receipt.operation_id, operation_id);
    assert_eq!(receipt.resource, resource);
    assert_eq!(receipt.grant_revision, "2");
    assert_eq!(receipt.authorization_revision, expected_state.0.to_string());
    assert_eq!(durable_identity_state(&database), expected_state);
    let (status, denied) = read(&dashboard, &bearer, &path, Some(original)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["error"]["code"], "context_revoked");
    let (status, refreshed) = read(&dashboard, &bearer, IDENTITY, None).await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(refreshed["principal"], identity["principal"]);
    let current = context(&refreshed, "administration");
    assert_eq!(current["organization_scope"], ORGANIZATION);
    assert_ne!(current["id"], original["id"]);
    assert_ne!(
        current["authorization_version"],
        original["authorization_version"]
    );
    let (status, replayed) = post(
        &dashboard,
        &bearer,
        GRANTS,
        current["id"].as_str().unwrap(),
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, original_receipt);

    let audit_seq = receipt.audit_seq.parse::<i64>().unwrap();
    let resource_key = resource.key().unwrap();
    let (payload, indexed_hash, projected): (String, String, String) = database
        .query_row(
            "SELECT e.payload,o.input_hash,r.payload_json FROM events e
             JOIN identity_operations o ON o.event_seq=e.seq
             JOIN identity_resources r ON r.event_seq=e.seq
             WHERE e.seq=?1 AND o.operation_id=?2 AND r.resource_key=?3",
            rusqlite::params![audit_seq, operation_id, resource_key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let event: Event = serde_json::from_str(&payload).unwrap();
    assert_eq!(event.kind, "control.identity.mutation");
    let record = IdentityAuditRecord::decode_replay(&event.data).unwrap();
    let expected_grant = ResourceGrantV1 {
        revision: 2,
        shares: vec![ResourceShareV1 {
            principal: member.principal.clone(),
            permissions: [P::Metadata, P::Content].into_iter().collect(),
        }],
        ..initial_grant
    };
    assert_eq!(record.mutation.operation_id, operation_id);
    assert_eq!(record.mutation.actor, administrator);
    assert_eq!(
        record.authorization_revision.to_string(),
        receipt.authorization_revision
    );
    assert_eq!(record.input_hash, indexed_hash);
    assert_eq!(
        record.mutation.change,
        IdentityChangeV1::ResourceGrant {
            expected_revision: 1,
            grant: expected_grant.clone(),
        }
    );
    assert_eq!(
        serde_json::from_str::<ResourceGrantV1>(&projected).unwrap(),
        expected_grant
    );

    let prior_head = snapshot(&database).0;
    let (status, updated) = read(&dashboard, &bearer, &path, Some(current)).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    let grant = verify_read(updated, current, "2", prior_head);
    assert_eq!(grant.shares[0].permissions, [P::Metadata, P::Content]);
    assert_eq!(durable_identity_state(&database), expected_state);
    gateway.close().await;
}

/// Delegated changes made online through the owned gateway, against one open
/// owned stream of the administration context.
enum OnlineChange {
    Membership(MembershipV1),
    Grant(ResourceRefV1, PrincipalRefV1),
}

/// The administration context's open owned stream ends at its next poll when a
/// delegated change moves the tenant's authorization revision; nothing is
/// published, the body ends and the same context cannot reopen it.
async fn stream_ends_after_online_change(
    fixture: crate::human_authority::native_fixture::NativeFixture,
    change: OnlineChange,
) {
    use crate::human_authority::native_fixture::NativeFixture;
    use futures_util::StreamExt;
    let bearer = NativeFixture::bearer("B");
    let bundle = fixture.owned_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state);
    let (status, identity) = native_get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "administration")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, page) = native_get(
        &router,
        "/api/v1/human/events/recent?view=metadata&limit=10",
        Some(&context),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let stream_path = format!(
        "/api/v1/human/stream?view=metadata&limit=10&cursor={}",
        page["live_cursor"].as_str().unwrap()
    );
    let open = |path: String| {
        let router = router.clone();
        let context = context.clone();
        async move {
            router
                .oneshot(
                    axum::http::Request::get(path)
                        .header(
                            "authorization",
                            format!("Bearer {}", NativeFixture::bearer("B")),
                        )
                        .header("x-aiguard-context", context)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    };
    let response = open(stream_path.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();
    let mut text = String::new();
    // Quiet first: the live start does not replay the page already read.
    if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(1_500), body.next()).await {
        text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
    }
    assert!(!text.contains("event: human_audit"), "{text}");

    let (path, request) = match &change {
        OnlineChange::Membership(membership) => (
            format!(
                "/api/v1/human/admin/memberships/{}",
                membership.membership_id
            ),
            serde_json::json!({
                "operation_id": uuid::Uuid::new_v4().to_string(),
                "expected_revision": "1",
                "capabilities": ["read_metadata"],
                "active": false,
            }),
        ),
        OnlineChange::Grant(resource, member) => (
            "/api/v1/human/admin/grants".to_owned(),
            serde_json::json!({
                "operation_id": uuid::Uuid::new_v4().to_string(),
                "resource": resource,
                "expected_revision": "1",
                "shares": [{"principal": member, "permissions": ["metadata"]}],
            }),
        ),
    };
    // The stream keeps polling; the owned writer queues briefly for the owner
    // gate instead of failing while a poll holds a read epoch.
    let (status, receipt) = post(&router, &bearer, &path, &context, &request).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !text
        .find("event: error")
        .is_some_and(|start| text[start..].contains("\n\n"))
    {
        let chunk = tokio::time::timeout_at(deadline, body.next())
            .await
            .expect("the next poll observes the revision change")
            .expect("the refusal precedes the end of the stream")
            .unwrap();
        text.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    let frame = &text[text.find("event: error").unwrap()..];
    let data = frame
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap()
        .trim();
    let refusal: Value = serde_json::from_str(data).unwrap();
    assert_eq!(refusal["error"]["code"], "context_revoked", "{refusal}");
    assert!(!text.contains("event: human_audit"), "{text}");
    let end = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("the stream ends after its refusal");
    assert!(end.is_none());
    let response = open(stream_path).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let reopened: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reopened["error"]["code"], "context_revoked", "{reopened}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_stream_ends_with_context_revoked_after_a_delegated_membership_change() {
    use crate::human_authority::native_fixture::NativeFixture;
    let fixture = NativeFixture::new_owned_local();
    let membership = native_seed_delegated_membership(&fixture);
    stream_ends_after_online_change(fixture, OnlineChange::Membership(membership)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_stream_ends_with_context_revoked_after_a_delegated_grant_change() {
    use crate::human_authority::native_fixture::NativeFixture;
    use HumanCapabilityV1 as C;
    let fixture = NativeFixture::new_owned_local();
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "owned-stream-grant-session".into(),
    };
    let member = {
        let opened = fixture.open();
        let member = native_seed_member(&opened, fixture.principal(), "synthetic-org", true, true);
        native_grant(
            &opened,
            fixture.principal(),
            &[C::ReadMetadata, C::ManageGrants, C::ReadMemberships],
        );
        native_seed_event(&opened, "B", &resource.resource_id, fixture.principal());
        member
    };
    stream_ends_after_online_change(fixture, OnlineChange::Grant(resource, member.principal)).await;
}

/// A delegated change, its owned state and its exact request, for the two
/// writer-gate regressions below.
async fn delegated_change() -> (
    crate::human_authority::native_fixture::NativeFixture,
    GatewayState,
    Router,
    String,
    String,
    Value,
) {
    use crate::human_authority::native_fixture::NativeFixture;
    let fixture = NativeFixture::new_owned_local();
    let membership = native_seed_delegated_membership(&fixture);
    let bundle = fixture.owned_startup();
    let state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let router = gateway_router(state.clone());
    let (status, identity) = native_get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::OK, "{identity}");
    let context = identity["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|context| context["tenant_id"] == "B" && context["mode"] == "administration")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!(
        "/api/v1/human/admin/memberships/{}",
        membership.membership_id
    );
    let body = serde_json::json!({
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "expected_revision": "1",
        "capabilities": ["read_metadata"],
        "active": false,
    });
    (fixture, state, router, context, path, body)
}

/// A read epoch held by a stream poll or a page read no longer refuses an
/// owned writer: the writer polls within its bounded wait. The read is released
/// only once the writer is seen waiting, so the regression proves the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_delegated_change_waits_for_a_briefly_held_read_epoch() {
    use crate::human_authority::native_fixture::NativeFixture;
    use std::sync::atomic::Ordering;
    let (_fixture, state, router, context, path, body) = delegated_change().await;
    let owner = state.owned_human.as_ref().unwrap().owner.clone();
    let polls = super::super::WRITER_GATE_BUSY_POLLS.load(Ordering::Relaxed);
    let (held, observed) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let epoch = owner.try_read_epoch().unwrap();
        held.send(()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut waited = false;
        while std::time::Instant::now() < deadline {
            if super::super::WRITER_GATE_BUSY_POLLS.load(Ordering::Relaxed) > polls {
                waited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(epoch);
        waited
    });
    observed.recv_timeout(Duration::from_secs(10)).unwrap();
    let (status, receipt) =
        post(&router, &NativeFixture::bearer("B"), &path, &context, &body).await;
    assert!(
        reader.join().unwrap(),
        "the writer was seen waiting on the gate"
    );
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["membership_revision"], "2");
}

/// A read epoch held beyond the bounded wait ends the writer itself with a
/// transient refusal and no effect: its authentication reads share the gate,
/// only the write epoch waits. The same operation then applies once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owned_delegated_change_times_out_cleanly_against_a_held_read_epoch() {
    use crate::human_authority::native_fixture::NativeFixture;
    let (_fixture, state, router, context, path, body) = delegated_change().await;
    let database = native_connection(&state, "B");
    let before = durable_identity_state(&database);
    let owner = state.owned_human.as_ref().unwrap().owner.clone();
    let (held, observed) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let reader = std::thread::spawn(move || {
        let epoch = owner.try_read_epoch().unwrap();
        held.send(()).unwrap();
        // Bounded by the epoch's own lifetime; the test releases it earlier.
        let _ = released.recv_timeout(super::super::WRITER_GATE_WAIT + Duration::from_secs(10));
        drop(epoch);
    });
    observed.recv_timeout(Duration::from_secs(10)).unwrap();
    let started = std::time::Instant::now();
    let (status, refused) =
        post(&router, &NativeFixture::bearer("B"), &path, &context, &body).await;
    let elapsed = started.elapsed();
    let _ = release.send(());
    reader.join().unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["error"]["code"], "identity_unavailable");
    assert_eq!(refused["error"]["retry_action"], "retry");
    assert!(
        elapsed >= super::super::WRITER_GATE_WAIT
            && elapsed < super::super::WRITER_GATE_WAIT + Duration::from_secs(10),
        "the writer waited its bound, then answered: {elapsed:?}"
    );
    assert_eq!(durable_identity_state(&database), before, "no effect");
    let (status, receipt) =
        post(&router, &NativeFixture::bearer("B"), &path, &context, &body).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["membership_revision"], "2");
    let (revision, mutations) = durable_identity_state(&database);
    assert_eq!((revision, mutations), (before.0 + 1, before.1 + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn continuous_sse_style_read_epochs_do_not_starve_owned_admin_writer() {
    use crate::human_authority::native_fixture::NativeFixture;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (_fixture, state, router, context, path, body) = delegated_change().await;
    let owner = state.owned_human.as_ref().unwrap().owner.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let acquired = Arc::new(AtomicUsize::new(0));
    let mut readers = Vec::new();
    for _ in 0..2 {
        let owner = owner.clone();
        let stop = Arc::clone(&stop);
        let acquired = Arc::clone(&acquired);
        readers.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match owner.try_read_epoch() {
                    Ok(epoch) => {
                        acquired.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(8));
                        drop(epoch);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(1)),
                }
            }
        }));
    }
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while acquired.load(Ordering::Relaxed) < 4 && std::time::Instant::now() < ready_deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(acquired.load(Ordering::Relaxed) >= 4);

    let started = std::time::Instant::now();
    let (status, receipt) =
        post(&router, &NativeFixture::bearer("B"), &path, &context, &body).await;
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Release);
    for reader in readers {
        reader.join().unwrap();
    }
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["membership_revision"], "2");
    assert!(
        elapsed < Duration::from_secs(15),
        "writer-priority gate must prevent SSE read starvation: {elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_owned_broker_activity_allows_human_identity_and_writer_and_closing_is_retryable()
 {
    use crate::human_authority::native_fixture::NativeFixture;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (_fixture, state, router, context, path, body) = delegated_change().await;
    let owned = Arc::clone(state.owned_human.as_ref().unwrap());
    let tenant_index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "B")
        .unwrap();
    let store = Arc::clone(state.tenants[tenant_index].store.sqlite().unwrap());
    let facts =
        crate::audit::OwnedRetainedSourceFacts::from_token(&owned.sources[tenant_index]).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicUsize::new(0));
    let broker_thread = {
        let owned = Arc::clone(&owned);
        let store = Arc::clone(&store);
        let stop = Arc::clone(&stop);
        let ticks = Arc::clone(&ticks);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let _ = owned.owned_broker_job(
                    tenant_index,
                    &store,
                    "aigw1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    false,
                    |access, window| store.owned_window_authenticate(access, window, &facts),
                );
                ticks.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while ticks.load(Ordering::Relaxed) < 2 && std::time::Instant::now() < ready_deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    for _ in 0..3 {
        let (status, identity) = native_get(&router, "/api/v1/human/identity", None).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "identity failed under broker load: {identity}"
        );
    }
    let (status, receipt) =
        post(&router, &NativeFixture::bearer("B"), &path, &context, &body).await;
    stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "admin write failed under broker load: {receipt}"
    );
    assert_eq!(receipt["membership_revision"], "2");

    // 07-029: a closing gateway reports transient retry_action="retry", while a
    // permanent rebuild requirement keeps retry_action="contact_operator".
    state.human_retirement().unwrap().retire();
    let (status, closing) = native_get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{closing}");
    assert_eq!(closing["error"]["code"], "identity_unavailable");
    assert_eq!(closing["error"]["retry_action"], "retry");

    owned.require_rebuild();
    let (status, rebuild) = native_get(&router, "/api/v1/human/identity", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{rebuild}");
    assert_eq!(rebuild["error"]["code"], "identity_unavailable");
    assert_eq!(rebuild["error"]["retry_action"], "contact_operator");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owned_broker_job_survives_db_contention_and_saturated_human_read_lane() {
    let (_fixture, state, _router, _context, _path, _body) = delegated_change().await;
    let owned = Arc::clone(state.owned_human.as_ref().unwrap());
    let tenant_index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "B")
        .unwrap();
    let store = Arc::clone(state.tenants[tenant_index].store.sqlite().unwrap());
    let facts =
        crate::audit::OwnedRetainedSourceFacts::from_token(&owned.sources[tenant_index]).unwrap();

    // Exhaust every human Lane::Read permit on both shared and tenant gates:
    // owned broker supervision on Lane::Control must remain completely unaffected.
    let mut held_shared = Vec::new();
    while let Ok(permit) = state.io.admit(store_io::Lane::Read, false) {
        held_shared.push(permit);
    }
    let mut held_tenant = Vec::new();
    while let Ok(permit) = state.tenants[tenant_index]
        .io
        .admit(store_io::Lane::Read, false)
    {
        held_tenant.push(permit);
    }
    assert!(!held_shared.is_empty() && !held_tenant.is_empty());

    // Hold Store.db for 350 ms (exceeding the short 25 ms in-epoch try_lock
    // spin) while an owned broker job runs concurrently: it must drop its read
    // epoch, retry cleanly outside the epoch, and return the real auth refusal
    // (AuthenticationRequired for an unknown bearer), never SupervisionUnavailable.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_store = Arc::clone(&store);
    let holder = std::thread::spawn(move || {
        holder_store.modern_test_hold_mutex(ready_tx, release_rx);
    });
    ready_rx.recv().unwrap();

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(350));
        let _ = release_tx.send(());
    });

    let shared = Arc::clone(&state.io);
    let tenant_io = Arc::clone(&state.tenants[tenant_index].io);
    let result = store_io::run(
        shared,
        Some(tenant_io),
        store_io::Lane::Control,
        false,
        move || {
            Ok(owned.owned_broker_job(
                tenant_index,
                &store,
                "aigw1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                false,
                |access, window| store.owned_window_authenticate(access, window, &facts),
            ))
        },
    )
    .await
    .expect("Lane::Control must stay admitted even when Lane::Read is saturated");

    releaser.join().unwrap();
    holder.join().unwrap();
    assert_eq!(
        result.unwrap_err(),
        crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::AuthenticationRequired,
        "transient Store.db contention must retry outside the epoch instead of failing with SupervisionUnavailable"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn six_concurrent_owned_broker_jobs_serialize_fifo_under_store_contention() {
    let (_fixture, state, _router, _context, _path, _body) = delegated_change().await;
    let owned = Arc::clone(state.owned_human.as_ref().unwrap());
    let tenant_index = state
        .tenants
        .iter()
        .position(|tenant| tenant.tenant_id == "B")
        .unwrap();
    let store = Arc::clone(state.tenants[tenant_index].store.sqlite().unwrap());
    let facts = Arc::new(
        crate::audit::OwnedRetainedSourceFacts::from_token(&owned.sources[tenant_index]).unwrap(),
    );

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_store = Arc::clone(&store);
    let holder = std::thread::spawn(move || {
        holder_store.modern_test_hold_mutex(ready_tx, release_rx);
    });
    ready_rx.recv().unwrap();

    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let _ = release_tx.send(());
    });

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let shared = Arc::clone(&state.io);
        let tenant_io = Arc::clone(&state.tenants[tenant_index].io);
        let owned = Arc::clone(&owned);
        let store = Arc::clone(&store);
        let facts = Arc::clone(&facts);
        tasks.push(tokio::spawn(async move {
            store_io::run(
                shared,
                Some(tenant_io),
                store_io::Lane::Control,
                false,
                move || {
                    Ok(owned.owned_broker_job(
                        tenant_index,
                        &store,
                        "aigw1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        false,
                        |access, window| store.owned_window_authenticate(access, window, &facts),
                    ))
                },
            )
            .await
            .expect("Lane::Control must remain admitted")
        }));
    }

    for task in tasks {
        let outcome = task.await.unwrap();
        assert_eq!(
            outcome.unwrap_err(),
            crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2::AuthenticationRequired,
            "6 contending owned broker jobs must serialize cleanly without SupervisionUnavailable"
        );
    }
    releaser.join().unwrap();
    holder.join().unwrap();
}
