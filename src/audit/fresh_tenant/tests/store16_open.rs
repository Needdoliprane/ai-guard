//! G05 store16-open (29 November 2026): a native Store16 opens through the
//! owned startup like a Store15. Each oracle reopens the same file. No Legacy
//! store, migration or fixture authority is involved.
use super::*;
use crate::audit::kubernetes_session::native_gates_tests::{Native, TENANT};

/// The two native profiles, Store15 first as the baseline of each oracle.
type NativeProfileBuilder = fn(&[&str]) -> anyhow::Result<Native>;
const PROFILES: [NativeProfileBuilder; 2] = [Native::create_many, Native::create_store16];

const LIMITS: Source16EgressLimitsV1 = Source16EgressLimitsV1 {
    max_open_flows: 1,
    max_retained_flows: 2,
};

fn store16(path: &Path, tenant: &str) -> anyhow::Result<HumanSourceDescriptorV1> {
    Store::create_fresh_owned_tenant_with_profile(
        path,
        tenant,
        Uuid::new_v4(),
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        FreshTenantProfile::Store16(LIMITS),
    )
}

fn open_file(path: &Path, flags: OpenFlags) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

/// (a) The ordinary catalog check recognizes the exact native Store16
/// catalog, again on a reopened connection, and refuses a Store15 whose
/// header claims format 16. The Legacy opener still refuses the native
/// source as an admission refusal, before any write.
#[test]
fn the_catalog_admits_a_native_store16_and_the_legacy_opener_still_refuses_it() -> anyhow::Result<()>
{
    let root = private_directory()?;
    let path = root.path().join("A.sqlite");
    store16(&path, "A")?;
    for _ in 0..2 {
        let db = open_file(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        assert!(!validate_schema(&db, false)?);
        drop(db);
    }
    let before = std::fs::read(&path)?;
    let refused = Store::open_existing_for_tenant(&path, "A", Redactor::new(vec![]), MAX_EVENTS)
        .err()
        .context("the Legacy opener admitted a native Store16")?;
    assert_eq!(
        refused.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert_eq!(std::fs::read(&path)?, before);

    let forged = root.path().join("B.sqlite");
    create(&forged, Uuid::new_v4())?;
    open_file(&forged, OpenFlags::SQLITE_OPEN_READ_WRITE)?.pragma_update(
        None,
        "user_version",
        16,
    )?;
    let db = open_file(&forged, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let refused = validate_schema(&db, false)
        .err()
        .context("a forged Store16 catalog was admitted")?;
    assert_eq!(refused.to_string(), "audit schema object is missing");
    Ok(())
}

/// (b) The complete control validation of a native Store16 replays its
/// inherited projections after its E2 prefix, in an open transaction and on
/// an autocommit connection, again after a reopen. It refuses a projection
/// row that its audit does not prove, and a Store15 under a format 16 header
/// has no native Store16 origin.
#[test]
fn control_validation_replays_a_native_store16_and_refuses_an_unproven_projection()
-> anyhow::Result<()> {
    let root = private_directory()?;
    let path = root.path().join("A.sqlite");
    store16(&path, "A")?;
    for _ in 0..2 {
        let mut db = open_file(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        control::validate(&db)?;
        let (first, limits) = crate::audit::fresh_tenant::native16_origin(&db)?;
        assert_eq!(
            crate::audit::control16_catalog::suffix::verified_audit_prefix(&db, &first, limits)
                .err()
                .context("verified_audit_prefix admitted an autocommit connection")?
                .downcast_ref(),
            Some(&crate::audit::control16_catalog::suffix::SuffixFailure::ProjectionMismatch)
        );
        let tx = db.transaction()?;
        control::validate(&tx)?;
        // After a chain check in the same transaction the chain is not
        // hashed again; an autocommit caller always gets the full check.
        assert!(Store::check_integrity(&tx)?.valid);
        control::validate_after_chain(&tx)?;
        tx.commit()?;
        control::validate_after_chain(&db)?;
    }
    let mut db = open_file(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let tx = db.transaction()?;
    assert_eq!(
        tx.execute("UPDATE events SET hash=?1 WHERE seq=1", ["0".repeat(64)])?,
        1
    );
    let broken_chain = crate::audit::review_startup::verify_store_contents(&tx, "A")
        .err()
        .context("verify_store_contents admitted a broken Store16 chain")?;
    assert_eq!(
        broken_chain.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Mismatch)
    );
    tx.rollback()?;
    let tx = db.transaction()?;
    assert_eq!(
        tx.execute(
            "INSERT INTO worker_mutations(operation_id,worker_id,action,input_hash,event_seq)
             SELECT ?1,NULL,'fixture',?2,seq FROM events WHERE kind='control.egress_flow.genesis'",
            rusqlite::params![Uuid::new_v4().to_string(), "ab".repeat(32)],
        )?,
        1
    );
    let refused = control::validate(&tx)
        .err()
        .context("an unproven projection row was admitted")?;
    assert_eq!(
        refused.to_string(),
        "control projection differs from audit: worker_mutations"
    );
    tx.rollback()?;
    control::validate(&db)?;
    drop(db);

    let forged = root.path().join("B.sqlite");
    create(&forged, Uuid::new_v4())?;
    open_file(&forged, OpenFlags::SQLITE_OPEN_READ_WRITE)?.pragma_update(
        None,
        "user_version",
        16,
    )?;
    let db = open_file(&forged, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let refused = control::validate(&db)
        .err()
        .context("a forged Store16 history was admitted")?;
    assert_eq!(
        refused.to_string(),
        "native tenant genesis differs from the initial control prefix"
    );
    Ok(())
}

/// (c) The owned source format check admits a native Store16, again after a
/// reopen. A Store15 under a format 16 header is refused without the
/// compared mismatch that latches an owner; an unknown format stays one.
#[test]
fn the_owned_format_check_admits_only_a_native_store16() -> anyhow::Result<()> {
    let root = private_directory()?;
    let path = root.path().join("A.sqlite");
    store16(&path, "A")?;
    for _ in 0..2 {
        let db = open_file(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        review_authority::require_owned_format(&db, 16)?;
    }
    let forged = root.path().join("B.sqlite");
    create(&forged, Uuid::new_v4())?;
    open_file(&forged, OpenFlags::SQLITE_OPEN_READ_WRITE)?.pragma_update(
        None,
        "user_version",
        16,
    )?;
    let db = open_file(&forged, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let refused = review_authority::require_owned_format(&db, 16)
        .err()
        .context("a forged Store16 was admitted")?;
    assert_eq!(
        refused.to_string(),
        "native tenant genesis differs from the initial control prefix"
    );
    assert_ne!(
        refused.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Mismatch)
    );
    let unknown = review_authority::require_owned_format(&db, 17)
        .err()
        .context("an unknown format was admitted")?;
    assert_eq!(
        unknown.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Mismatch)
    );

    // A Store16 whose chained genesis no longer records the native creation
    // (rewritten consistently): admission refuses it as Required, without a
    // latch, while the comparison of a retained source sees a Mismatch.
    let lost = root.path().join("C.sqlite");
    store16(&lost, "A")?;
    {
        let db = open_file(&lost, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let (seq, received, previous, payload): (i64, String, String, String) = db.query_row(
            "SELECT seq,received_at,prev_hash,payload FROM events
             WHERE seq=(SELECT genesis_seq FROM control_meta WHERE singleton=1)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let mut event: serde_json::Value = serde_json::from_str(&payload)?;
        event["data"]
            .as_object_mut()
            .context("genesis data")?
            .remove("fresh_tenant")
            .context("native creation")?;
        let payload = serde_json::to_string(&event)?;
        let hash = crate::audit::event_codec::digest(seq, &received, &previous, &payload);
        db.execute(
            "UPDATE events SET payload=?1,hash=?2 WHERE seq=?3",
            rusqlite::params![payload, hash, seq],
        )?;
        db.execute(
            "UPDATE control_meta SET genesis_hash=?1 WHERE singleton=1",
            [&hash],
        )?;
    }
    let db = open_file(&lost, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let origin = crate::audit::fresh_tenant::native16_origin(&db)
        .err()
        .context("a lost native origin was read")?;
    assert_eq!(
        origin.downcast_ref(),
        Some(&crate::audit::fresh_tenant::Native16OriginFailure::Missing)
    );
    let admission = review_authority::require_owned_format(&db, 16)
        .err()
        .context("a Store16 without native origin was admitted")?;
    assert_eq!(
        admission.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    let retained = review_authority::require_retained_owned_format(&db, 16)
        .err()
        .context("a retained Store16 lost its origin unnoticed")?;
    assert_eq!(
        retained.downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Mismatch)
    );
    Ok(())
}

/// (e) Under its scoped identity authority, a native Store16 provisions a
/// local human whose membership grants the broker and worker registry reads:
/// their capability markers belong to its inherited Store15 catalog, not to
/// its physical format. The same file then reopens and replays the grants.
#[test]
fn a_native_store16_grants_the_registry_reads_and_reopens_with_them() -> anyhow::Result<()> {
    use crate::identity::{HumanCapabilityV1, PrincipalRefV1, TrustedControlComponentV1};
    use crate::identity_cli::{LocalProvisionInput, prepare_local_provision};
    for create in PROFILES {
        let native = create(&[TENANT])?;
        let source = native.descriptor.source_id;
        let namespace = native.descriptor.durable_namespace_id.to_string();
        // The declared installer of this installation, as the native
        // initial operator records it; never a credential.
        let actor = PrincipalRefV1::trusted_control(
            native.descriptor.installation_id,
            TrustedControlComponentV1::Installer,
        );
        let secret = "a".repeat(64);
        let provision = prepare_local_provision(LocalProvisionInput {
            namespace: &namespace,
            tenant_id: TENANT,
            name: "Fixture Operator",
            organization: "fixture",
            capabilities: [
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadBrokerRegistry,
                HumanCapabilityV1::ReadWorkerRegistry,
            ]
            .into(),
            secret: &secret,
            actor: &actor,
        })?;
        let bundle = native.open()?;
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_write_epoch()?;
        let receipts = bundle.stores[&source]
            .provision_initial_local_human_scoped(&epoch, &token, &provision)?;
        assert_eq!(receipts.len(), 3);
        drop(epoch);
        drop(token);
        drop(bundle);
        native.assert_cold();
        // The reopen replays the grants in the complete identity validation.
        drop(native.open()?);
    }
    Ok(())
}

/// The `synchronous` setting of the retained Store's own writer connection.
fn writer_synchronous(bundle: &HumanOwnedStartupBundle, source: Uuid) -> anyhow::Result<i64> {
    let db = bundle.stores[&source]
        .db
        .lock()
        .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
    Ok(db.pragma_query_value(None, "synchronous", |row| row.get(0))?)
}

/// The scoped owned supervision of one retained source, as the owned gate
/// reads it: supervision state, the scoped arm lookup and the bearer of the
/// enrolled broker authenticated in its discovery window.
fn serve_owned_supervision(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    format: u32,
) -> anyhow::Result<()> {
    use crate::audit::kubernetes_session::owned_tests::TOKEN;
    use crate::audit::{OwnedBrokerWindow, OwnedRetainedSourceFacts};
    use crate::broker_registry::owned_supervision::OwnedSourceFormatV2;
    let token = bundle.owner.source_token(source)?;
    let store = &bundle.stores[&source];
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    let state = store.supervision_state_scoped(&access)?;
    assert_eq!(state.schema_version, format);
    assert_eq!(
        state.protocols,
        [SupervisionProtocolV1::BrokerSupervisionV1]
    );
    assert!(
        store
            .execution_arm_scoped(&access, &Uuid::new_v4().to_string())?
            .is_none()
    );
    let facts = OwnedRetainedSourceFacts::from_token(&token)?;
    assert_eq!(
        Some(facts.format()),
        OwnedSourceFormatV2::from_verified(format)
    );
    let generation = store.modern_discovery_generation(&access)?;
    let window = OwnedBrokerWindow::new(generation, TOKEN);
    let broker = store.owned_window_authenticate(&access, &window, &facts)?;
    assert_eq!(broker.tenant_id(), TENANT);
    Ok(())
}

/// (f) A native Store16 serves its scoped owned supervision like a Store15:
/// the state names its physical format with the supervision protocol, the
/// scoped arm lookup passes the format gate, and an owned broker enrolled by
/// the identity-authority entries authenticates with the Store16 source
/// format. After a reopen the same broker authenticates again.
#[test]
fn a_native_store16_serves_scoped_owned_supervision_across_a_reopen() -> anyhow::Result<()> {
    use crate::audit::kubernetes_session::owned_tests::enroll;
    for (create, format) in PROFILES.into_iter().zip([15_u32, 16]) {
        let native = create(&[TENANT])?;
        let source = native.descriptor.source_id;
        // A Store16 writer syncs as EXTRA (3), a Store15 one as FULL (2).
        let synchronous = if format == 16 { 3 } else { 2 };
        let bundle = native.open()?;
        assert_eq!(writer_synchronous(&bundle, source)?, synchronous);
        enroll(&bundle, source)?;
        serve_owned_supervision(&bundle, source, format)?;
        drop(bundle);
        native.assert_cold();
        let bundle = native.open()?;
        assert_eq!(writer_synchronous(&bundle, source)?, synchronous);
        serve_owned_supervision(&bundle, source, format)?;
    }
    Ok(())
}

/// A local operator with the metadata and both registry reads, provisioned on
/// a fresh native source under its scoped identity authority.
struct Operator {
    native: Native,
    source: Uuid,
    principal: crate::identity::PrincipalRefV1,
    membership_id: String,
    digest: [u8; 32],
}

impl Operator {
    fn provision(create: fn(&[&str]) -> anyhow::Result<Native>) -> anyhow::Result<Self> {
        use crate::identity::{
            HumanCapabilityV1, IdentityChangeV1, PrincipalRefV1, TrustedControlComponentV1,
        };
        use crate::identity_cli::{LocalProvisionInput, prepare_local_provision};
        use sha2::{Digest, Sha256};
        let native = create(&[TENANT])?;
        let source = native.descriptor.source_id;
        let namespace = native.descriptor.durable_namespace_id.to_string();
        // The declared installer of this installation, as the native
        // initial operator records it; never a credential.
        let actor = PrincipalRefV1::trusted_control(
            native.descriptor.installation_id,
            TrustedControlComponentV1::Installer,
        );
        let secret = "a".repeat(64);
        let provision = prepare_local_provision(LocalProvisionInput {
            namespace: &namespace,
            tenant_id: TENANT,
            name: "Fixture Operator",
            organization: "fixture",
            capabilities: [
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
                HumanCapabilityV1::Export,
                HumanCapabilityV1::LaunchSession,
                HumanCapabilityV1::ReadBrokerRegistry,
                HumanCapabilityV1::ReadWorkerRegistry,
            ]
            .into(),
            secret: &secret,
            actor: &actor,
        })?;
        let IdentityChangeV1::Membership { membership, .. } = &provision.mutations[2].change else {
            anyhow::bail!("the provision's third operation is not its membership");
        };
        let (principal, membership_id) = (
            membership.principal.clone(),
            membership.membership_id.clone(),
        );
        let bundle = native.open()?;
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_write_epoch()?;
        bundle.stores[&source].provision_initial_local_human_scoped(&epoch, &token, &provision)?;
        drop(epoch);
        drop(token);
        drop(bundle);
        Ok(Self {
            native,
            source,
            principal,
            membership_id,
            digest: Sha256::digest(secret.as_bytes()).into(),
        })
    }

    /// One scoped read of the operator's Administration context, on two
    /// successive owned startups of the same file.
    fn read_twice(
        &self,
        read: impl Fn(
            &Store,
            &HumanSourceAccess<'_>,
            &crate::identity::AuthorizedScopeV1,
        ) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        for _ in 0..2 {
            self.native.assert_cold();
            let bundle = self.native.open()?;
            let token = bundle.owner.source_token(self.source)?;
            let epoch = bundle.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &token)?;
            let store = &bundle.stores[&self.source];
            let scope = store.modern_authorize_human_context(
                &access,
                &self.principal,
                &self.membership_id,
                1,
                crate::identity::ContextModeV1::Administration,
            )?;
            read(store, &access, &scope)?;
        }
        Ok(())
    }
}

/// (3) A native Store16 authenticates its local operator and serves its
/// profile: the identity read gates follow its inherited Store15 catalog.
#[test]
fn a_native_store16_authenticates_and_profiles_its_local_operator() -> anyhow::Result<()> {
    for create in PROFILES {
        let operator = Operator::provision(create)?;
        operator.read_twice(|store, access, _| {
            let credential = store
                .modern_authenticate_local_digest(access, &operator.digest)?
                .context("the local operator was not authenticated")?;
            assert_eq!(credential.principal, operator.principal);
            let profile =
                store.modern_human_profile(access, &operator.principal, &Redactor::new(vec![]))?;
            assert!(profile.account.is_some());
            assert!(profile.native_event_content);
            assert_eq!(profile.memberships.len(), 1);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn target_discovery_reopens_named_and_unnamed_targets_on_store15_and_store16() -> anyhow::Result<()>
{
    use crate::control::session_control::{
        ProvisionSessionLaunchTargetV1, SessionLaunchTargetRecordV1,
    };
    use crate::identity::ContextModeV1;
    for create in PROFILES {
        let operator = Operator::provision(create)?;
        let ids = [Uuid::new_v4(), Uuid::new_v4()];
        {
            let bundle = operator.native.open()?;
            let token = bundle.owner.source_token(operator.source)?;
            let epoch = bundle.owner.try_write_epoch()?;
            for (id, name) in ids.into_iter().zip([None, Some("Atelier")]) {
                let execution = crate::control::session_execution::test_material(
                    Uuid::new_v4(),
                    Uuid::new_v4(),
                    "local",
                    "worker:local",
                )
                .execution;
                let target = SessionLaunchTargetRecordV1 {
                    version: 2,
                    launch_target_id: id,
                    revision: 1,
                    tenant_id: TENANT.into(),
                    organization_scope: "fixture".into(),
                    display_name: name.map(str::to_owned),
                    active: true,
                    launchers: vec![operator.principal.clone()],
                    execution: Some(execution),
                };
                if name.is_none() {
                    assert!(serde_json::to_value(&target)?.get("display_name").is_none());
                }
                let cmd = ProvisionSessionLaunchTargetV1 {
                    version: 1,
                    operation_id: Uuid::new_v4(),
                    expected_revision: 0,
                    target,
                };
                bundle.stores[&operator.source]
                    .provision_session_launch_target_scoped(&epoch, &token, &cmd)?;
            }
        }
        operator.read_twice(|store, access, _| {
            let scope = store.modern_authorize_human_context(
                access,
                &operator.principal,
                &operator.membership_id,
                1,
                ContextModeV1::Personal,
            )?;
            let page =
                store.session_launch_targets(access, &scope, 0, 25, &Redactor::new(vec![]))?;
            assert!(!page.has_more);
            assert_eq!(
                serde_json::to_value(page.items)?,
                serde_json::json!([
                    {"launch_target_id":ids[0],"revision":"1","display_name":null},
                    {"launch_target_id":ids[1],"revision":"1","display_name":"Atelier"}
                ])
            );
            assert!(Uuid::parse_str(&page.receipt.audit_event_id).is_ok());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn resource_content_export_reopens_on_store15_and_store16() -> anyhow::Result<()> {
    use crate::identity::{
        HumanReadViewV1, IdentityChangeV1, IdentityMutationV1, PrincipalRefV1, ResourceGrantV1,
        ResourceKindV1, ResourceRefV1, TrustedControlComponentV1,
    };
    for create in PROFILES {
        let operator = Operator::provision(create)?;
        let resource = ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: "native-export".into(),
        };
        let event_id = {
            let bundle = operator.native.open()?;
            let token = bundle.owner.source_token(operator.source)?;
            let epoch = bundle.owner.try_write_epoch()?;
            let store = &bundle.stores[&operator.source];
            let actor = PrincipalRefV1::trusted_control(
                bundle.owner.closure().installation_id,
                TrustedControlComponentV1::Installer,
            );
            let mut event = crate::model::Event::new("fixture.content");
            event.session_id = Some(resource.resource_id.clone());
            event.data = serde_json::json!({"note": "temporary-test-marker"});
            let id = event.id.clone();
            store.seed_fixture_events_scoped(&epoch, &token, vec![event])?;
            store.mutate_identity_scoped(
                &epoch,
                &token,
                &IdentityMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    actor,
                    change: IdentityChangeV1::ResourceGrant {
                        expected_revision: 0,
                        grant: ResourceGrantV1 {
                            version: 1,
                            tenant_id: TENANT.into(),
                            organization_scope: "fixture".into(),
                            resource: resource.clone(),
                            owner: operator.principal.clone(),
                            revision: 1,
                            active: true,
                            shares: vec![],
                        },
                    },
                },
            )?;
            id
        };
        let filter = crate::audit::HumanEventFilterV1 {
            view: HumanReadViewV1::Content,
            resource: Some(resource),
            event_id: None,
            export: true,
            stream: false,
        };
        operator.read_twice(|store, access, scope| {
            let page = store
                .modern_human_events(
                    access,
                    scope,
                    &filter,
                    0,
                    None,
                    1,
                    &Redactor::new(vec!["temporary-test-marker".to_owned()]),
                )?
                .page
                .context("expected an audited export")?;
            assert!(!page.has_more);
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].metadata.id, event_id);
            assert_eq!(
                page.items[0].content.as_ref().unwrap().data["note"],
                "[REDACTED]"
            );
            Uuid::parse_str(&page.receipt.audit_event_id)?;
            Ok(())
        })?;
    }
    Ok(())
}

fn frame_anchors() -> (String, String) {
    ("a".repeat(64), "b".repeat(64))
}

/// (3) The owned human broker registry page of a native Store16.
#[test]
fn a_native_store16_serves_the_owned_human_broker_registry() -> anyhow::Result<()> {
    let (context, version) = frame_anchors();
    for create in PROFILES {
        Operator::provision(create)?.read_twice(|store, access, scope| {
            let frame = crate::audit::human_brokers::HumanBrokerFrameV1::new(&context, &version)?;
            store.owned_human_brokers(
                access,
                scope,
                &frame,
                None,
                10.into(),
                &Redactor::new(vec![]),
            )?;
            Ok(())
        })?;
    }
    Ok(())
}

/// (3) The human worker registry page of a native Store16.
#[test]
fn a_native_store16_serves_the_human_worker_registry() -> anyhow::Result<()> {
    let (context, version) = frame_anchors();
    for create in PROFILES {
        Operator::provision(create)?.read_twice(|store, access, scope| {
            let frame = crate::audit::human_workers::HumanWorkerFrameV1::new(&context, &version)?;
            store.modern_human_workers(
                access,
                scope,
                &frame,
                None,
                10.into(),
                &Redactor::new(vec![]),
            )?;
            Ok(())
        })?;
    }
    Ok(())
}

/// (3) The human usage page of a native Store16.
#[test]
fn a_native_store16_serves_the_human_usage_page() -> anyhow::Result<()> {
    let (context, version) = frame_anchors();
    for create in PROFILES {
        Operator::provision(create)?.read_twice(|store, access, scope| {
            let frame = crate::audit::human_usage::HumanUsageFrameV1::new(&context, &version)?;
            store.modern_human_usage(access, scope, &frame, None, 10, &Redactor::new(vec![]))?;
            Ok(())
        })?;
    }
    Ok(())
}

/// (3) The human summary of a native Store16, registries included.
#[test]
fn a_native_store16_serves_the_human_summary() -> anyhow::Result<()> {
    let (context, version) = frame_anchors();
    for create in PROFILES {
        Operator::provision(create)?.read_twice(|store, access, scope| {
            let frame = crate::audit::human_summary::HumanSummaryFrameV1::new(&context, &version)?;
            let summary = store.modern_human_summary(
                access,
                scope,
                &frame,
                crate::identity::SummaryWindowV1::All,
                &QuotaPolicyV1::default(),
                &Redactor::new(vec![]),
            )?;
            // Both registries are served, not merely granted or unavailable.
            assert!(matches!(
                summary.sections.workers,
                crate::identity::SummarySectionV1::Ready { .. }
            ));
            assert!(matches!(
                summary.sections.brokers,
                crate::identity::SummarySectionV1::Ready { .. }
            ));
            Ok(())
        })?;
    }
    Ok(())
}

/// (3) A native Store16 carries the session preparation capability of its
/// inherited Store15 catalog, again after a reopen.
#[test]
fn a_native_store16_carries_the_session_preparation_capability() -> anyhow::Result<()> {
    for create in PROFILES {
        let native = create(&[TENANT])?;
        let source = native.descriptor.source_id;
        for _ in 0..2 {
            native.assert_cold();
            let bundle = native.open()?;
            let token = bundle.owner.source_token(source)?;
            let epoch = bundle.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &token)?;
            assert!(
                bundle.stores[&source]
                    .with_modern_read(&access, |tx| crate::audit::session_prepare::installed(tx))?
            );
        }
    }
    Ok(())
}

/// An unproven row in any of the nine non-meta E2 projection tables must be
/// refused by direct control validation, verify_store_contents, a live
/// Store16's checked transaction revalidation, and reopen; unscoped legacy
/// Store::integrity() stays closed with ReviewAuthorityFailure::Required.
#[test]
fn control_validation_and_live_store16_refuse_an_unproven_e2_projection_row() -> anyhow::Result<()>
{
    use crate::audit::control16_catalog::suffix::SuffixFailure;
    let native = Native::create_store16(&[TENANT])?;
    let source = native.descriptor.source_id;
    let path = native.descriptor.storage_binding.path();
    let bundle = native.open()?;
    let store = &bundle.stores[&source];
    // Unscoped legacy integrity stays closed on Store16 without latching.
    assert_eq!(
        store
            .integrity()
            .err()
            .context("legacy integrity admitted a native Store16")?
            .downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert!(store.healthy());
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        store.with_modern_read(&access, |_| Ok(()))?;
    }
    {
        let mut external = open_file(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = external.transaction()?;
        let genesis_seq: i64 = tx.query_row(
            "SELECT genesis_seq FROM egress_flow_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(
            tx.execute(
                "INSERT INTO egress_flow_heads(
                     flow_operation_id,broker_id,incarnation_id,session_id,
                     flow_id,phase_revision,state_json,event_seq
                 ) VALUES (?1,?2,?3,?4,1,1,'{}',?5)",
                rusqlite::params![
                    Uuid::new_v4().to_string(),
                    Uuid::new_v4().to_string(),
                    Uuid::new_v4().to_string(),
                    Uuid::new_v4().to_string(),
                    genesis_seq
                ],
            )?,
            1
        );
        tx.commit()?;
    }
    {
        let mut reader = open_file(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let refused = control::validate(&reader)
            .err()
            .context("control::validate admitted an unproven E2 projection row")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::ProjectionMismatch)
        );
        let tx = reader.transaction()?;
        assert!(Store::check_integrity(&tx)?.valid);
        let refused = control::validate_after_chain(&tx)
            .err()
            .context("control::validate_after_chain admitted an unproven E2 projection row")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::ProjectionMismatch)
        );
        let refused = crate::audit::review_startup::verify_store_contents(&tx, TENANT)
            .err()
            .context("verify_store_contents admitted an unproven E2 projection row")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::ProjectionMismatch)
        );
        tx.rollback()?;
    }
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let refused = store
            .with_modern_read(&access, |_| Ok(()))
            .err()
            .context("live Store16 checked transaction admitted an unproven E2 projection row")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::ProjectionMismatch)
        );
        assert!(!store.healthy());
    }
    assert_eq!(
        store
            .integrity()
            .err()
            .context("legacy integrity admitted a native Store16")?
            .downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    drop(bundle);
    native.assert_cold();
    let reopened = native
        .open()
        .err()
        .context("owned startup reopened a Store16 with an unproven E2 projection row")?;
    assert_eq!(
        reopened.downcast_ref(),
        Some(&SuffixFailure::ProjectionMismatch)
    );
    Ok(())
}

/// A post-genesis E2 audit event on a native Store16 must be refused by direct
/// control validation, verify_store_contents, a live Store16's checked
/// transaction revalidation (with AttributedReplayRequired and a latched
/// unhealthy store), and reopen (mapped to NativeStore16StartupRefusal);
/// unscoped legacy Store::integrity() stays closed with Required.
#[test]
fn control_validation_and_live_store16_refuse_a_post_genesis_e2_event() -> anyhow::Result<()> {
    use crate::audit::control16_catalog::suffix::{SuffixFailure, tests::append_fixture};
    use crate::human_authority::startup::NativeStore16StartupRefusal;
    let native = Native::create_store16(&[TENANT])?;
    let source = native.descriptor.source_id;
    let path = native.descriptor.storage_binding.path();
    let bundle = native.open()?;
    let store = &bundle.stores[&source];
    assert_eq!(
        store
            .integrity()
            .err()
            .context("legacy integrity admitted a native Store16")?
            .downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    assert!(store.healthy());
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        store.with_modern_read(&access, |_| Ok(()))?;
    }
    {
        let mut external = open_file(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = external.transaction()?;
        let mut event = crate::model::Event::new("control.egress_context.refused");
        event.coverage = "native".into();
        append_fixture(&tx, event)?;
        tx.commit()?;
    }
    {
        let mut reader = open_file(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let refused = control::validate(&reader)
            .err()
            .context("control::validate admitted a post-genesis E2 event")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::AttributedReplayRequired)
        );
        let tx = reader.transaction()?;
        assert!(Store::check_integrity(&tx)?.valid);
        let refused = control::validate_after_chain(&tx)
            .err()
            .context("control::validate_after_chain admitted a post-genesis E2 event")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::AttributedReplayRequired)
        );
        let refused = crate::audit::review_startup::verify_store_contents(&tx, TENANT)
            .err()
            .context("verify_store_contents admitted a post-genesis E2 event")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::AttributedReplayRequired)
        );
        tx.rollback()?;
    }
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let refused = store
            .with_modern_read(&access, |_| Ok(()))
            .err()
            .context("live Store16 checked transaction admitted a post-genesis E2 event")?;
        assert_eq!(
            refused.downcast_ref(),
            Some(&SuffixFailure::AttributedReplayRequired)
        );
        assert!(!store.healthy());
    }
    assert_eq!(
        store
            .integrity()
            .err()
            .context("legacy integrity admitted a native Store16")?
            .downcast_ref(),
        Some(&review_authority::ReviewAuthorityFailure::Required)
    );
    drop(bundle);
    native.assert_cold();
    let reopened = native
        .open()
        .err()
        .context("owned startup reopened a Store16 with a post-genesis E2 event")?;
    assert_eq!(
        reopened.downcast_ref(),
        Some(&NativeStore16StartupRefusal::AttributedReplayRequired)
    );
    Ok(())
}
