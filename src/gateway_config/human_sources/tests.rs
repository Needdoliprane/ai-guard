use super::*;
use serde_json::json;

#[cfg(all(unix, feature = "mysql-storage"))]
mod mysql_gateway;
#[cfg(unix)]
mod native_oidc;
#[cfg(unix)]
mod source16_egress;

#[cfg(unix)]
#[test]
fn fresh_native_sqlite_loads_and_reopens_through_owned_gateway_startup() -> Result<()> {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let output = temporary.path().canonicalize()?.join("native");
    let installation = initialize_native_owned_sqlite(&output, "tenant-a", None)?;
    assert!(installation.initial_operator.is_none());
    assert_eq!(installation.registry, output.join("tenants.json"));
    assert_eq!(
        installation.envelope,
        output.join("technical-credentials.json")
    );
    assert_eq!(installation.manifest, output.join("closure/manifest.json"));
    let bytes = fs::read(&installation.manifest)?;
    let manifest = HumanAuthorityClosureV1::from_bytes(&bytes)?;
    assert_eq!(manifest.closure_revision, 1);
    assert_eq!(manifest.sources.len(), 1);
    let source = &manifest.sources[0];
    assert_eq!(source.tenant_id.as_deref(), Some("tenant-a"));
    assert_eq!(source.required_format, 15);
    let database = output.join("events.sqlite");
    assert_eq!(source.storage_binding.path(), database);
    assert!(source.storage_binding == observe_human_storage_binding(&database)?);

    let tenants = load_owned_tenants(&installation.registry)?;
    assert_eq!(tenants.len(), 1);
    let technical = tenants[0].technical()?;
    assert!(technical.runner_token != technical.viewer_token);
    for path in [
        &database,
        &installation.registry,
        &installation.envelope,
        &installation.manifest,
        &technical.runner_token_file,
        &technical.viewer_token_file,
    ] {
        let facts = fs::symlink_metadata(path)?;
        assert!(facts.is_file());
        assert_eq!(facts.mode() & 0o7777, 0o600);
        assert_eq!(facts.nlink(), 1);
    }
    let observations = || -> Result<(u32, i64)> {
        let db = rusqlite::Connection::open_with_flags(
            &database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let format = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let incarnations = db.query_row(
            "SELECT COUNT(*) FROM events WHERE kind = 'control.review_authority.incarnation'",
            [],
            |row| row.get(0),
        )?;
        Ok((format, incarnations))
    };
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    let (format, initial) = observations()?;
    assert_eq!(format, 15);
    for expected in [initial + 1, initial + 2] {
        let startup = load_owned_sources(
            &installation.manifest,
            &installation.envelope,
            &installation.registry,
            None,
            &tenants,
            max_events,
            installation.control_revision,
            None,
            Redactor::new(vec![]),
        )?;
        // A second opening while the owner is live names the contention as
        // its typed root, under the same pathless message.
        let busy = load_owned_sources(
            &installation.manifest,
            &installation.envelope,
            &installation.registry,
            None,
            &tenants,
            max_events,
            installation.control_revision,
            None,
            Redactor::new(vec![]),
        )
        .err()
        .context("a live owner must refuse a second opening")?;
        assert_eq!(
            busy.downcast_ref::<agentsandbox::human_authority::HumanAuthorityFailure>(),
            Some(&agentsandbox::human_authority::HumanAuthorityFailure::OwnerContended)
        );
        assert!(busy.to_string().starts_with("Owned human startup refused."));
        drop(startup);
        assert_eq!(observations()?, (15, expected));
        assert_eq!(fs::read(&installation.manifest)?, bytes);
        assert!(source.storage_binding == observe_human_storage_binding(&database)?);
    }
    assert!(initialize_native_owned_sqlite(&output, "tenant-b", None).is_err());
    assert_eq!(fs::read(&installation.manifest)?, bytes);
    assert_eq!(observations()?, (15, initial + 2));

    let partial = temporary.path().canonicalize()?.join("partial");
    let private = agentsandbox::control_fs::Directory::open_or_create(&partial)?;
    assert!(initialize_native_owned_sqlite(private.path(), "tenant-a", None).is_err());
    assert!(fs::read_dir(private.path())?.next().is_none());
    Ok(())
}

/// Offline maintenance (`load_owned_sources`) records only its startup
/// incarnation and leaves the serving execution authority inactive; the
/// serving gateway (`open_owned_gateway`) records both its incarnation and one
/// G11 F native activation on a quiescent native Store15.
#[cfg(unix)]
#[test]
fn maintenance_opening_does_not_activate_execution_while_gateway_opening_does() -> Result<()> {
    use rusqlite::{Connection, OpenFlags};
    use std::{fs, os::unix::fs::PermissionsExt};

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let output = temporary.path().join("native");
    let installation = initialize_native_owned_sqlite(&output, "tenant-a", None)?;
    let database = output.join("events.sqlite");
    let tenants = load_owned_tenants(&installation.registry)?;
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;

    let observed = || -> Result<(i64, String, i64)> {
        let db = Connection::open_with_flags(
            &database,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let (seq, kind): (i64, String) = db.query_row(
            "SELECT seq, kind FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let activations: i64 = db.query_row(
            "SELECT COUNT(*) FROM events WHERE kind = 'control.execution_authority.native_activation'",
            [],
            |row| row.get(0),
        )?;
        Ok((seq, kind, activations))
    };

    let (before_seq, _, before_activations) = observed()?;
    assert_eq!(before_activations, 0);

    let maintenance = load_owned_sources(
        &installation.manifest,
        &installation.envelope,
        &installation.registry,
        None,
        &tenants,
        max_events,
        installation.control_revision,
        None,
        Redactor::new(vec![]),
    )?;
    drop(maintenance);
    let (after_maintenance_seq, after_maintenance_kind, after_maintenance_activations) =
        observed()?;
    assert_eq!(after_maintenance_seq, before_seq + 1);
    assert_eq!(
        after_maintenance_kind,
        "control.review_authority.incarnation"
    );
    assert_eq!(after_maintenance_activations, 0);

    let gateway = resolve_owned_gateway_sources(
        &installation.manifest,
        Some(&installation.envelope),
        &installation.registry,
        None,
        &tenants,
        max_events,
        installation.control_revision,
        None,
        Redactor::new(vec![]),
    )?
    .open_owned_gateway(false)?;
    drop(gateway);
    let (after_gateway_seq, after_gateway_kind, after_gateway_activations) = observed()?;
    assert_eq!(after_gateway_seq, after_maintenance_seq + 2);
    assert_eq!(
        after_gateway_kind,
        "control.execution_authority.native_activation"
    );
    assert_eq!(after_gateway_activations, 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn owned_gateway_and_broker_loader_refuse_a_native_copy_at_another_inode() -> Result<()> {
    use rusqlite::{Connection, OpenFlags};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    };

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = temporary.path().canonicalize()?;
    let output = root.join("native");
    let installation = initialize_native_owned_sqlite(&output, "tenant-a", None)?;
    let original = fs::read(output.join("events.sqlite"))?;
    let alternate = root.join("alternate");
    fs::DirBuilder::new().mode(0o700).create(&alternate)?;
    let write_private = |path: &Path, bytes: &[u8]| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    };
    let copy = alternate.join("events.sqlite");
    write_private(&copy, &original)?;

    // A writer would switch the copy to WAL even before appending an incarnation.
    let copied = Connection::open_with_flags(
        &copy,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let mode: String = copied.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    drop(copied);
    let before = fs::read(&copy)?;

    let mut registry_document: Value = serde_json::from_slice(&fs::read(&installation.registry)?)?;
    registry_document["tenants"][0]["data"] = json!(&copy);
    let registry = alternate.join("tenants.json");
    write_private(&registry, &serde_json::to_vec(&registry_document)?)?;
    let mut manifest = HumanAuthorityClosureV1::from_bytes(&fs::read(&installation.manifest)?)?;
    let binding = observe_human_storage_binding(&copy)?;
    let original_binding = &manifest.sources[0].storage_binding;
    assert_ne!(
        (
            original_binding.source_device,
            original_binding.source_inode
        ),
        (binding.source_device, binding.source_inode)
    );
    manifest.sources[0].storage_binding = binding;
    let control = manifest
        .configuration
        .files
        .iter_mut()
        .find(|file| file.kind == HumanConfigurationFileKindV1::ControlConfiguration)
        .context("missing control configuration")?;
    control.storage_binding = observe_human_storage_binding(&registry)?;
    manifest.closure_digest = manifest.compute_digest()?;
    let manifest_path = alternate.join("manifest.json");
    write_private(&manifest_path, &serde_json::to_vec(&manifest)?)?;
    let tenants = load_owned_tenants(&registry)?;
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;

    // The prepared manifest and registry agree. Admission inspects the Store
    // itself and discovers that its native genesis binds the original inode.
    let resolved = resolve_owned_sources(
        &manifest_path,
        &installation.envelope,
        &registry,
        None,
        &tenants,
        max_events,
        installation.control_revision,
        None,
        Redactor::new(vec![]),
    )?;
    assert!(resolved.open_owned_gateway(false).is_err());
    assert!(
        load_owned_sources(
            &manifest_path,
            &installation.envelope,
            &registry,
            None,
            &tenants,
            max_events,
            installation.control_revision,
            None,
            Redactor::new(vec![]),
        )
        .is_err()
    );
    assert_eq!(fs::read(&copy)?, before);
    assert_eq!(fs::read(output.join("events.sqlite"))?, original);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn initial_operator_authenticates_after_native_bootstrap_without_runner_authority()
-> Result<()> {
    use agentsandbox::{
        api::{GatewayState, gateway_router},
        identity::{HumanCapabilityV1, HumanIdentityV1, IdentityChangeV1, LocalHumanProvisionV1},
        operations::InitialOwnedOperator,
        policy::Policy,
    };
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    use tower::ServiceExt;

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let output = temporary.path().canonicalize()?.join("native");
    let operator = || {
        Some(InitialOwnedOperator::administrator(
            "Local Operator",
            "fixture",
        ))
    };
    let ready = initialize_native_owned_sqlite(&output, "tenant-a", operator())?;
    let files = ready
        .initial_operator
        .as_ref()
        .context("missing initial operator")?;
    let directory = output.join("closure/initial-operator");
    assert_eq!(files.credential_file, directory.join("credential"));
    assert_eq!(files.receipt_file, directory.join("receipt.json"));
    for path in [&files.credential_file, &files.receipt_file] {
        let facts = fs::symlink_metadata(path)?;
        assert!(facts.is_file());
        assert_eq!(facts.mode() & 0o7777, 0o600);
        assert_eq!(facts.nlink(), 1);
    }
    let credential = fs::read_to_string(&files.credential_file)?;
    let receipt_bytes = fs::read(&files.receipt_file)?;
    let receipt: Value = serde_json::from_slice(&receipt_bytes)?;
    let request: LocalHumanProvisionV1 =
        serde_json::from_slice(&fs::read(directory.join("provision.json"))?)?;
    let IdentityChangeV1::Membership { membership, .. } = &request.mutations[2].change else {
        anyhow::bail!("expected a local membership");
    };
    assert_eq!(membership.tenant_id, "tenant-a");
    // The default initial operator is the tenant administrator, recorded exactly
    // (decision of 29 November 2026): literal lists, never derived here.
    use HumanCapabilityV1 as C;
    let administration = [
        C::ReadMetadata,
        C::ReadContent,
        C::ReadTenantMetadata,
        C::ManageMemberships,
        C::ManageGrants,
        C::ReadBrokerRegistry,
        C::ReadWorkerRegistry,
        C::ReadMemberships,
        C::ReadConfiguration,
        C::LaunchSession,
        C::SendSessionMessage,
        C::StopSession,
    ];
    let personal = [
        C::ReadMetadata,
        C::ReadContent,
        C::LaunchSession,
        C::SendSessionMessage,
        C::StopSession,
    ];
    assert_eq!(
        membership.capabilities,
        std::collections::BTreeSet::from(administration)
    );
    assert_eq!(
        receipt["capabilities"],
        json!([
            "read_metadata",
            "read_content",
            "read_tenant_metadata",
            "manage_memberships",
            "manage_grants",
            "read_broker_registry",
            "read_worker_registry",
            "read_memberships",
            "read_configuration",
            "launch_session",
            "send_session_message",
            "stop_session"
        ])
    );
    // Every bootstrap mutation is attributed to the declared installer of this
    // installation, never to a LegacyControl credential.
    let installer = agentsandbox::identity::PrincipalRefV1::trusted_control(
        serde_json::from_value(receipt["installation_id"].clone())?,
        agentsandbox::identity::TrustedControlComponentV1::Installer,
    );
    for mutation in &request.mutations {
        assert_eq!(mutation.actor, installer);
    }
    let receipts = receipt["receipts"].as_array().context("missing receipts")?;
    assert_eq!(receipts.len(), 3);
    for (recorded, mutation) in receipts.iter().zip(&request.mutations) {
        assert_eq!(recorded["operation_id"], mutation.operation_id);
        assert_eq!(recorded["input_hash"], mutation.input_hash()?);
    }

    let tenants = load_owned_tenants(&ready.registry)?;
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    let redactor = Redactor::new(vec![credential.clone()]).with_secrets(
        tenants
            .iter()
            .flat_map(|tenant| tenant.technical.iter())
            .flat_map(|technical| {
                [
                    technical.runner_token.clone(),
                    technical.viewer_token.clone(),
                ]
            }),
    );
    for _ in 0..2 {
        let loaded = load_owned_sources(
            &ready.manifest,
            &ready.envelope,
            &ready.registry,
            None,
            &tenants,
            max_events,
            ready.control_revision,
            None,
            redactor.clone(),
        )?;
        let state = GatewayState::for_owned_human_sources(
            loaded.bundle,
            loaded.credentials.context("owned envelope")?,
            tenants
                .iter()
                .map(|tenant| {
                    let technical = tenant.technical.as_ref().unwrap();
                    (
                        tenant.tenant_id.clone(),
                        technical.runner_token.clone(),
                        technical.viewer_token.clone(),
                    )
                })
                .collect(),
            Policy::default(),
            None,
            redactor.clone(),
        )?;
        let router = gateway_router(state);
        let get = |token: &str| {
            Request::builder()
                .uri("/api/v1/human/identity")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
        };
        let response = router.clone().oneshot(get(&credential)?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let identity: HumanIdentityV1 =
            serde_json::from_slice(&to_bytes(response.into_body(), 16_384).await?)?;
        assert_eq!(identity.principal, membership.principal);
        let [first, second] = identity.contexts.as_slice() else {
            anyhow::bail!("expected personal and administration contexts");
        };
        for (context, mode, expected) in [
            (
                first,
                agentsandbox::identity::ContextModeV1::Personal,
                personal.as_slice(),
            ),
            (
                second,
                agentsandbox::identity::ContextModeV1::Administration,
                administration.as_slice(),
            ),
        ] {
            assert_eq!(context.tenant_id, "tenant-a");
            assert_eq!(context.mode, mode);
            assert_eq!(context.capabilities, expected, "{mode:?}");
        }
        let refused = router
            .oneshot(get(&tenants[0].technical()?.runner_token)?)
            .await?;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(refused.into_body(), 4_096)
            .await
            .map_err(|_| anyhow::anyhow!("owned identity refusal body unavailable"))?;
        let refusal: Value = serde_json::from_slice(&body)
            .map_err(|_| anyhow::anyhow!("invalid owned identity refusal JSON"))?;
        assert!(
            refusal["error"]["code"].as_str() == Some("identity_unavailable"),
            "unexpected owned identity refusal code"
        );
    }

    assert!(initialize_native_owned_sqlite(&output, "tenant-a", operator()).is_err());
    assert!(fs::read_to_string(&files.credential_file)? == credential);
    assert_eq!(fs::read(&files.receipt_file)?, receipt_bytes);
    Ok(())
}

#[test]
fn canonical_bytes_are_compact_sorted_utf8_with_explicit_null() {
    let value: Value = serde_json::from_str(" { \"é\": \"u\", \"a\": [null, 2] } ").unwrap();
    let bytes = canonical_public_json_v1(value).unwrap();
    assert_eq!(bytes, "{\"a\":[null,2],\"é\":\"u\"}".as_bytes());
    assert_eq!(
        digest_public(CONTROL_DOMAIN, &bytes),
        "5eb5b18f283f64e4b19bf375de626160e8b30879ef9cceec39f512cba055870b"
    );
    assert_eq!(
        digest_public(OIDC_DOMAIN, &bytes),
        "67cb221d7b4b84711558fcc4976228229d4976e8fea2e85244b041ee9493c725"
    );
    assert_ne!(
        digest_public(CONTROL_DOMAIN, &bytes),
        digest_public(OIDC_DOMAIN, &bytes)
    );
}

#[test]
fn canonicalization_preserves_semantic_array_order_and_refuses_noninteger_numbers() {
    assert_ne!(
        canonical_public_json_v1(json!([1, 2])).unwrap(),
        canonical_public_json_v1(json!([2, 1])).unwrap()
    );
    assert!(canonical_public_json_v1(json!({"float":0.5})).is_err());
}

fn tenant(id: &str) -> ConfiguredTenant {
    ConfiguredTenant {
        tenant_id: id.into(),
        storage: crate::gateway_config::ConfiguredStorage::Sqlite("/private/data".into()),
        technical: Some(crate::gateway_config::TechnicalTokens {
            runner_token_file: "/private/runner".into(),
            viewer_token_file: "/private/viewer".into(),
            runner_token: "synthetic-PRIVATE-runner".into(),
            viewer_token: "synthetic-PRIVATE-viewer".into(),
        }),
        worker_quota: Default::default(),
        audit_capacity_policy: None,
        workload_audit_policy: None,
        relay_retention_policy: None,
        held_create_policy: None,
        session_reservation_policy: None,
        session_recovery_policy: None,
        session_control_recovery_policy: None,
        session_effect_policy: None,
        egress_policy: None,
        source16_egress_limits: None,
    }
}

#[test]
fn public_digest_sorts_tenants_excludes_credentials_and_paths_and_binds_effective_policy() {
    let mut tenants = vec![tenant("B"), tenant("A")];
    let original = resolved_control(1, 10_000, &tenants, None).unwrap();
    let before = public_control_digest_v1(&original).unwrap();
    let bytes = canonical_control_bytes(&original).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    for private in [
        "PRIVATE",
        "/private",
        "runner_token",
        "viewer_token",
        "\"data\"",
    ] {
        assert!(!text.contains(private), "private field leaked");
    }
    tenants.reverse();
    tenants[0].technical.as_mut().unwrap().runner_token = "another-private-secret".into();
    tenants[0].storage =
        crate::gateway_config::ConfiguredStorage::Sqlite("/elsewhere/sensitive".into());
    assert_eq!(
        before,
        public_control_digest_v1(&resolved_control(1, 10_000, &tenants, None).unwrap()).unwrap()
    );
    assert_ne!(
        before,
        public_control_digest_v1(&resolved_control(2, 10_000, &tenants, None).unwrap()).unwrap()
    );
    assert_ne!(
        before,
        public_control_digest_v1(&resolved_control(1, 20_000, &tenants, None).unwrap()).unwrap()
    );
    assert!(resolved_control(0, 10_000, &tenants, None).is_err());
    tenants.push(tenant("A"));
    assert!(resolved_control(1, 10_000, &tenants, None).is_err());
}

#[cfg(feature = "mysql-storage")]
fn owned_mysql_tenant(id: &str) -> ConfiguredTenant {
    use agentsandbox::diagnostics::gateway_files::{
        MySqlOwnedSchemaVersion, MySqlOwnedSourceFiles,
    };
    let mut configured = tenant(id);
    configured.technical = None;
    configured.storage = crate::gateway_config::ConfiguredStorage::Mysql(Box::new(
        crate::gateway_config::MysqlTarget {
            host: "db.example.invalid".into(),
            port: 3306,
            database: "audit_a".into(),
            username: "gateway_a".into(),
            namespace: uuid::Uuid::from_u128(1),
            password: "synthetic-PRIVATE-password".into(),
            ca_pem: b"-----BEGIN CERTIFICATE-----\n".to_vec(),
            client_identity: None,
            owned_source: Some(MySqlOwnedSourceFiles {
                schema_version: MySqlOwnedSchemaVersion::V15,
                server_uuid: uuid::Uuid::from_u128(2),
                operation_id: uuid::Uuid::from_u128(3),
                installation_id: uuid::Uuid::from_u128(4),
                source_id: uuid::Uuid::from_u128(5),
            }),
        },
    ));
    configured
}

/// The named owned refusals come before any file, Store or runtime use: the
/// paths below do not exist.
#[cfg(feature = "mysql-storage")]
#[test]
fn owned_mysql_selection_refusals_are_named_before_any_file_is_opened() {
    let missing = Path::new("/nonexistent/ai-guard/owned");
    let resolve = |tenants: &[ConfiguredTenant], envelope: Option<&Path>, oidc: Option<&Path>| {
        resolve_owned_gateway_sources(
            missing,
            envelope,
            missing,
            oidc,
            tenants,
            10_000,
            1,
            None,
            Redactor::new(Vec::new()),
        )
        .err()
        .expect("the selection must be refused")
    };
    let sqlite = [tenant("tenant-a")];
    let mysql = [owned_mysql_tenant("tenant-b")];
    let mixed = [tenant("tenant-a"), owned_mysql_tenant("tenant-b")];

    let refusal = resolve(&sqlite, None, None);
    assert_eq!(
        refusal.downcast_ref::<OwnedEnvelopeSelectionRefused>(),
        Some(&OwnedEnvelopeSelectionRefused::RequiredForSqliteTenant)
    );
    assert!(refusal.to_string().starts_with("owned_envelope_required:"));
    let refusal = resolve(&mysql, Some(missing), None);
    assert_eq!(
        refusal.downcast_ref::<OwnedEnvelopeSelectionRefused>(),
        Some(&OwnedEnvelopeSelectionRefused::AbsentForMysqlOnlyUnion)
    );
    assert!(refusal.to_string().starts_with("owned_envelope_refused:"));
    for (tenants, envelope) in [(&mysql[..], None), (&mixed[..], Some(missing))] {
        let refusal = resolve(tenants, envelope, Some(missing));
        assert!(refusal.is::<OwnedMysqlOidcUnavailable>());
        assert!(
            refusal
                .to_string()
                .starts_with("owned_mysql_oidc_unavailable:")
        );
    }

    // Every owned maintenance command resolves its union through
    // resolve_owned_sources or load_owned_sources (fresh, review binding,
    // activation, broker identity): a MySQL tenant is named first, even on a
    // mixed union and even where the envelope rule would also refuse.
    for tenants in [&mysql[..], &mixed[..]] {
        let refusal = resolve_owned_sources(
            missing,
            missing,
            missing,
            None,
            tenants,
            10_000,
            1,
            None,
            Redactor::new(Vec::new()),
        )
        .err()
        .expect("maintenance must refuse a MySQL tenant");
        assert!(refusal.is::<OwnedMysqlMaintenanceUnavailable>());
        let refusal = load_owned_sources(
            missing,
            missing,
            missing,
            None,
            tenants,
            10_000,
            1,
            None,
            Redactor::new(Vec::new()),
        )
        .err()
        .expect("maintenance must refuse a MySQL tenant");
        assert!(refusal.is::<OwnedMysqlMaintenanceUnavailable>());
        assert!(
            refusal
                .to_string()
                .starts_with("owned_mysql_maintenance_unavailable:")
        );
    }
}

#[test]
fn mode_selection_refuses_ambiguous_or_missing_inputs_without_opening_sources() {
    assert!(
        validate_human_mode(
            "legacy",
            Some(Path::new("/manifest")),
            None,
            None,
            false,
            false
        )
        .is_err()
    );
    assert!(validate_human_mode("owned_sources", None, None, None, false, false).is_err());
    assert!(
        validate_human_mode(
            "owned_sources",
            Some(Path::new("/manifest")),
            Some(Path::new("/envelope")),
            Some(Path::new("/registry")),
            true,
            false
        )
        .is_err()
    );
    assert!(validate_human_mode("legacy", None, None, None, false, false).is_ok());
}

#[test]
fn owned_tenants_load_private_role_files_without_opening_the_store() {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    let temporary = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let write = |name: &str, bytes: &[u8]| {
        let path = root.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        path
    };
    let runner = "synthetic-runner-credential-long-enough";
    let viewer = "synthetic-viewer-credential-long-enough";
    let runner_file = write("runner.token", runner.as_bytes());
    let viewer_file = write("viewer.token", viewer.as_bytes());
    let registry = write(
        "tenants.json",
        &serde_json::to_vec(&json!({
            "version": 1,
            "tenants": [{
                "tenant_id": "tenant-a",
                "data": "events.sqlite",
                "runner_token_file": "runner.token",
                "viewer_token_file": "viewer.token"
            }]
        }))
        .unwrap(),
    );
    let tenants = load_owned_tenants(&registry).unwrap();
    let [tenant] = tenants.as_slice() else {
        panic!("expected one configured tenant");
    };
    let technical = tenant.technical.as_ref().unwrap();
    assert_eq!(technical.runner_token_file, runner_file);
    assert_eq!(technical.viewer_token_file, viewer_file);
    assert!(technical.runner_token == runner && technical.viewer_token == viewer);

    fs::set_permissions(&viewer_file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_owned_tenants(&registry).is_err());
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
}

/// G05 store16-open: a typed Store16 startup refusal reaches the operator
/// with its own text, even behind context; any other refusal stays generic.
#[test]
fn owned_startup_refusal_prints_the_typed_store16_cause() {
    let typed = anyhow::Error::new(NativeStore16StartupRefusal::SqliteCompanionPresent)
        .context("native SQLite16 preflight");
    assert_eq!(
        owned_startup_refused(typed).to_string(),
        NativeStore16StartupRefusal::SqliteCompanionPresent.to_string()
    );
    let other = owned_startup_refused(anyhow::anyhow!("private detail"));
    assert!(
        other
            .to_string()
            .starts_with("Owned human startup refused.")
    );
    assert!(!other.to_string().contains("private detail"));
}
