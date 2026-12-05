//! A natively created Store attributes trusted identity work only to the
//! declared `TrustedControl` installer of the installation that created it.
//! Real private SQLite Store15, opened through the owned startup authority.
use super::*;
use crate::audit::event_codec;
use crate::audit::fresh_tenant::TenantOrigin;
use crate::audit::identity::{projection::Record, validate as replay_identity};
use crate::audit::read_test_observer::error_class;
use crate::identity::{
    HumanAccountV1, IdentityChangeV1, IdentityFailureV1, IdentityMutationV1, IdentityReceiptV1,
    LegacyControlRoleV1, PrincipalRefV1, ResourceGrantV1, ResourceKindV1, ResourcePermissionV1,
    ResourceRefV1, ResourceShareV1, TrustedControlComponentV1,
};
use crate::model::Event;
use anyhow::Context;
use rusqlite::{Connection, OpenFlags, params};
use uuid::Uuid;

fn account(namespace: &str) -> IdentityChangeV1 {
    IdentityChangeV1::Account {
        expected_revision: 0,
        account: HumanAccountV1 {
            version: 1,
            principal: PrincipalRefV1::HumanLocal {
                installation_id: namespace.to_owned(),
                account_id: Uuid::new_v4().to_string(),
            },
            display_name: "Named operator".into(),
            revision: 1,
            active: true,
        },
    }
}

fn mutation(actor: PrincipalRefV1, change: IdentityChangeV1) -> IdentityMutationV1 {
    IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor,
        change,
    }
}

/// A well-formed initial Session grant: the only shape the launch component
/// may write, owned by a human and shared with no one.
fn session_grant(namespace: &str, tenant: &str) -> ResourceGrantV1 {
    ResourceGrantV1 {
        version: 1,
        tenant_id: tenant.into(),
        organization_scope: "org-a".into(),
        resource: ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: Uuid::new_v4().to_string(),
        },
        owner: PrincipalRefV1::HumanLocal {
            installation_id: namespace.to_owned(),
            account_id: Uuid::new_v4().to_string(),
        },
        revision: 1,
        active: true,
        shares: vec![],
    }
}

fn grant_change(expected_revision: u64, grant: ResourceGrantV1) -> IdentityChangeV1 {
    IdentityChangeV1::ResourceGrant {
        expected_revision,
        grant,
    }
}

/// Rewrite one event's payload, and its hash when given, keeping the byte quota
/// consistent so that only the check under test can refuse the result.
fn rewrite_event(
    db: &Connection,
    seq: i64,
    payload: &str,
    hash: Option<&str>,
) -> anyhow::Result<()> {
    let old: String = db.query_row("SELECT payload FROM events WHERE seq=?1", [seq], |row| {
        row.get(0)
    })?;
    let delta = i64::try_from(payload.len())? - i64::try_from(old.len())?;
    match hash {
        Some(hash) => db.execute(
            "UPDATE events SET payload=?1,hash=?2 WHERE seq=?3",
            params![payload, hash, seq],
        )?,
        None => db.execute(
            "UPDATE events SET payload=?1 WHERE seq=?2",
            params![payload, seq],
        )?,
    };
    db.execute("UPDATE quota SET bytes=bytes+?1 WHERE id=1", [delta])?;
    Ok(())
}

/// The full owned open's refusal of a tampered store, as text: its error, or
/// the first checked read of a store it opened unhealthy. Contention of the
/// owner is not a refusal of the store and fails the caller.
fn open_refusal(config: &Configuration, source_id: Uuid) -> anyhow::Result<String> {
    let error = match config.open() {
        Err(error) => error,
        Ok(opened) => {
            let store = &opened.stores[&source_id];
            anyhow::ensure!(!store.healthy(), "the tampered store opened healthy");
            let token = opened.owner.source_token(source_id)?;
            let epoch = opened.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &token)?;
            store
                .modern_discovery_generation(&access)
                .err()
                .context("an unhealthy store served a read")?
        }
    };
    anyhow::ensure!(
        error_class(&error) != "owner/human_authority_owner_contended",
        "owner contention, not a refusal of the store: {error:#}"
    );
    Ok(format!("{error:#}"))
}

/// The integrity or anchor refusals a tampered control genesis may meet: the
/// origin reader, the chain, and the review authority's durable-source
/// comparison (`ReviewAuthorityFailure::Mismatch`).
const GENESIS_REFUSALS: [&str; 5] = [
    "tenant control genesis differs from its chained digest",
    "integrity violation",
    "audit integrity failure",
    "tenant genesis origins differ",
    "human source authority differs from durable source",
];

fn legacy_runner() -> PrincipalRefV1 {
    PrincipalRefV1::LegacyControl {
        credential_id: "native-initial-operator".into(),
        role: LegacyControlRoleV1::Runner,
    }
}

/// The audit head and identity operation count, on the Store's own connection.
fn head(store: &Store) -> anyhow::Result<(i64, i64)> {
    let db = store.db.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
    Ok(db.query_row(
        "SELECT max(seq),(SELECT count(*) FROM identity_operations) FROM events",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn permission_denied(error: &anyhow::Error) -> bool {
    error.downcast_ref::<IdentityFailureV1>() == Some(&IdentityFailureV1::PermissionDenied)
}

#[test]
fn native_identity_writes_admit_only_the_installer_of_this_installation() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let path = directory.path().join("tenant.sqlite");
    let installation = Uuid::new_v4();
    let descriptor = create(&path, installation)?;
    let namespace = descriptor.durable_namespace_id.to_string();
    let config = Configuration::for_source(&directory, &descriptor)?;
    let opened = config.open()?;
    let token = opened.owner.source_token(descriptor.source_id)?;
    let store = &opened.stores[&descriptor.source_id];
    let write =
        |actor: PrincipalRefV1, change: IdentityChangeV1| -> anyhow::Result<IdentityReceiptV1> {
            let epoch = opened.owner.try_write_epoch()?;
            store.mutate_identity_scoped(&epoch, &token, &mutation(actor, change))
        };
    let before = head(store)?;
    for (case, actor, change) in [
        ("legacy runner", legacy_runner(), account(&namespace)),
        (
            "installer of another installation",
            PrincipalRefV1::trusted_control(Uuid::new_v4(), TrustedControlComponentV1::Installer),
            account(&namespace),
        ),
        (
            "launch component outside its session grant",
            PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::SessionLaunch),
            account(&namespace),
        ),
    ] {
        let error = write(actor, change)
            .err()
            .with_context(|| format!("{case} was admitted on a native Store"))?;
        assert!(permission_denied(&error), "{case}: {error:#}");
        assert_eq!(head(store)?, before, "{case} changed the audit head");
    }
    let installer =
        PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::Installer);
    let receipt = write(installer.clone(), account(&namespace))?;
    let after = head(store)?;
    assert!(receipt.audit_seq > before.0 && after.0 >= receipt.audit_seq);
    assert_eq!(after.1, before.1 + 1);
    // The source token keeps the owner, and its lock, alive: release both
    // before the reopen below acquires the owner again.
    drop(token);
    drop(opened);

    // The attributed record is the exact declared installer, and the owned
    // startup replays it on reopen.
    let db = read_only(&path)?;
    let payload: String = db.query_row(
        "SELECT payload FROM events WHERE seq=?1 AND kind='control.identity.mutation'",
        [receipt.audit_seq],
        |row| row.get(0),
    )?;
    let event: Event = serde_json::from_str(&payload)?;
    assert_eq!(
        serde_json::from_value::<PrincipalRefV1>(event.data["mutation"]["actor"].clone())?,
        installer
    );
    drop(db);
    let reopened = config.open()?;
    assert!(reopened.stores[&descriptor.source_id].healthy());
    Ok(())
}

#[test]
fn native_identity_replay_refuses_a_legacy_or_foreign_control_record() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let path = directory.path().join("tenant.sqlite");
    let installation = Uuid::new_v4();
    let descriptor = create(&path, installation)?;
    let namespace = descriptor.durable_namespace_id.to_string();
    let config = Configuration::for_source(&directory, &descriptor)?;
    let receipt = {
        let opened = config.open()?;
        let token = opened.owner.source_token(descriptor.source_id)?;
        let epoch = opened.owner.try_write_epoch()?;
        opened.stores[&descriptor.source_id].mutate_identity_scoped(
            &epoch,
            &token,
            &mutation(
                PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::Installer),
                account(&namespace),
            ),
        )?
    };
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let original: String = db.query_row(
        "SELECT payload FROM events WHERE seq=?1",
        [receipt.audit_seq],
        |row| row.get(0),
    )?;
    replay_identity(&db)?;
    // Only the identity replay rule is under test: the rewritten record keeps
    // its own input hash, and the original bytes are restored afterwards.
    for (case, actor) in [
        ("legacy runner", legacy_runner()),
        (
            "installer of another installation",
            PrincipalRefV1::trusted_control(Uuid::new_v4(), TrustedControlComponentV1::Installer),
        ),
    ] {
        let mut event: Event = serde_json::from_str(&original)?;
        let mut record: Record = serde_json::from_value(event.data)?;
        record.mutation.actor = actor;
        record.input_hash = record.mutation.input_hash()?;
        event.data = serde_json::to_value(&record)?;
        rewrite_event(
            &db,
            receipt.audit_seq,
            &serde_json::to_string(&event)?,
            None,
        )?;
        let error = replay_identity(&db)
            .err()
            .with_context(|| format!("{case} replayed on a native Store"))?;
        assert!(permission_denied(&error), "{case}: {error:#}");
    }
    // Leave a forged LegacyControl record in place: stripping the native
    // origin from the control genesis must not turn this tenant into a
    // converted history that admits it.
    let mut forged: Event = serde_json::from_str(&original)?;
    let mut record: Record = serde_json::from_value(forged.data)?;
    record.mutation.actor = legacy_runner();
    record.input_hash = record.mutation.input_hash()?;
    forged.data = serde_json::to_value(&record)?;
    rewrite_event(
        &db,
        receipt.audit_seq,
        &serde_json::to_string(&forged)?,
        None,
    )?;
    assert!(permission_denied(
        &replay_identity(&db)
            .err()
            .context("a forged LegacyControl record replayed")?
    ));
    let (genesis_seq, received, previous, genesis_hash, genesis_payload): (
        i64,
        String,
        String,
        String,
        String,
    ) = db.query_row(
        "SELECT e.seq,e.received_at,e.prev_hash,e.hash,e.payload
         FROM control_meta m JOIN events e ON e.seq=m.genesis_seq WHERE m.singleton=1",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )?;
    let mut genesis: Event = serde_json::from_str(&genesis_payload)?;
    assert!(
        genesis
            .data
            .as_object_mut()
            .context("control genesis data is not an object")?
            .remove("fresh_tenant")
            .is_some()
    );
    let stripped = serde_json::to_string(&genesis)?;
    let rehashed = event_codec::digest(genesis_seq, &received, &previous, &stripped);
    drop(db);
    let tamper = |payload: &str, hash: &str, meta_hash: &str| -> anyhow::Result<()> {
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        rewrite_event(&db, genesis_seq, payload, Some(hash))?;
        db.execute(
            "UPDATE control_meta SET genesis_hash=?1 WHERE singleton=1",
            [meta_hash],
        )?;
        Ok(())
    };
    // The first two are refused by the origin reader itself; the third keeps
    // genesis and control_meta consistent with each other and is refused on
    // the full open path (chain and closure anchor), never admitted.
    for (case, hash, meta_hash, by_reader) in [
        ("stripped origin", &genesis_hash, &genesis_hash, true),
        (
            "stripped and rehashed origin",
            &rehashed,
            &genesis_hash,
            true,
        ),
        (
            "stripped origin with a rewritten control_meta",
            &rehashed,
            &rehashed,
            false,
        ),
    ] {
        tamper(&stripped, hash, meta_hash)?;
        if by_reader {
            let error = replay_identity(&read_only(&path)?)
                .err()
                .with_context(|| format!("{case} admitted a LegacyControl record"))?;
            assert!(
                format!("{error:#}")
                    .contains("tenant control genesis differs from its chained digest"),
                "{case}: {error:#}"
            );
        }
        let refusal = open_refusal(&config, descriptor.source_id)?;
        assert!(
            GENESIS_REFUSALS
                .iter()
                .any(|expected| refusal.contains(expected)),
            "assertion: {case} met an unnamed refusal: {refusal}"
        );
    }
    tamper(&genesis_payload, &genesis_hash, &genesis_hash)?;
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert!(permission_denied(&replay_identity(&db).err().context(
        "the restored origin admitted a LegacyControl record"
    )?));
    rewrite_event(&db, receipt.audit_seq, &original, None)?;
    replay_identity(&db)?;
    drop(db);
    assert!(config.open()?.stores[&descriptor.source_id].healthy());
    Ok(())
}

/// How one malformed launch grant is refused.
enum Refusal {
    /// By the launch component's own shape rule.
    Component,
    /// By the grant's validation, with this message.
    Invalid(&'static str),
    /// By the projection, with this failure.
    Failure(IdentityFailureV1),
}

/// The launch component may write only the initial, unshared, active Session
/// grant of its own tenant, owned by a human; every other shape is refused
/// with the head unchanged. The native launch itself is below.
#[test]
fn the_launch_component_writes_only_an_initial_session_grant() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let installation = Uuid::new_v4();
    let descriptor = create(&directory.path().join("tenant.sqlite"), installation)?;
    let namespace = descriptor.durable_namespace_id.to_string();
    let config = Configuration::for_source(&directory, &descriptor)?;
    let opened = config.open()?;
    let token = opened.owner.source_token(descriptor.source_id)?;
    let store = &opened.stores[&descriptor.source_id];
    let launch =
        PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::SessionLaunch);
    let before = head(store)?;
    let shaped = |shape: &dyn Fn(&mut ResourceGrantV1)| {
        let mut grant = session_grant(&namespace, "A");
        shape(&mut grant);
        grant
    };
    let mut cases: Vec<(&str, IdentityChangeV1, Refusal)> = vec![
        (
            "a share",
            grant_change(
                0,
                shaped(&|grant| {
                    grant.shares = vec![ResourceShareV1 {
                        principal: PrincipalRefV1::HumanLocal {
                            installation_id: namespace.clone(),
                            account_id: Uuid::new_v4().to_string(),
                        },
                        permissions: [ResourcePermissionV1::Metadata].into(),
                    }];
                }),
            ),
            Refusal::Component,
        ),
        (
            "revision 2",
            grant_change(0, shaped(&|grant| grant.revision = 2)),
            Refusal::Component,
        ),
        (
            "a later revision",
            grant_change(1, shaped(&|grant| grant.revision = 2)),
            Refusal::Component,
        ),
        (
            "inactive",
            grant_change(0, shaped(&|grant| grant.active = false)),
            Refusal::Component,
        ),
        (
            "a non-human owner",
            grant_change(0, shaped(&|grant| grant.owner = launch.clone())),
            Refusal::Invalid("invalid grant owner or share count"),
        ),
        (
            "another tenant",
            grant_change(0, session_grant(&namespace, "B")),
            Refusal::Failure(IdentityFailureV1::InvalidRequest),
        ),
    ];
    for kind in [
        ResourceKindV1::Agent,
        ResourceKindV1::Sandbox,
        ResourceKindV1::Project,
    ] {
        cases.push((
            "another resource kind",
            grant_change(0, shaped(&|grant| grant.resource.kind = kind)),
            Refusal::Component,
        ));
    }
    for (case, change, expected) in cases {
        let epoch = opened.owner.try_write_epoch()?;
        let error = store
            .mutate_identity_scoped(&epoch, &token, &mutation(launch.clone(), change))
            .err()
            .with_context(|| format!("{case} was written by the launch component"))?;
        match expected {
            Refusal::Component => assert!(permission_denied(&error), "{case}: {error:#}"),
            Refusal::Invalid(message) => {
                assert!(format!("{error:#}").contains(message), "{case}: {error:#}")
            }
            Refusal::Failure(failure) => assert_eq!(
                error.downcast_ref::<IdentityFailureV1>(),
                Some(&failure),
                "{case}: {error:#}"
            ),
        }
        assert_eq!(head(store)?, before, "{case} changed the audit head");
    }
    Ok(())
}

/// A Store15 converted from a legacy history (adoption path, outside V1)
/// never receives TrustedControl. Removal debt only, not extended:
/// TODO(legacy-removal): delete with the converted fixtures.
#[test]
fn converted_store15_keeps_legacy_control_and_refuses_trusted_control() -> anyhow::Result<()> {
    let mut fixture = Store::owned_control_fixture_for_test(15);
    let bundle = fixture.take_startup();
    let installation = bundle.owner.closure().installation_id;
    let (source_id, namespace) = bundle
        .owner
        .closure()
        .sources
        .iter()
        .find(|source| source.tenant_id.as_deref() == Some("A"))
        .map(|source| (source.source_id, source.durable_namespace_id.to_string()))
        .context("converted tenant A absent")?;
    let token = bundle.owner.source_token(source_id)?;
    let store = bundle
        .stores
        .get(&source_id)
        .context("converted Store absent")?;
    {
        let db = store.db.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
            15
        );
        assert_eq!(TenantOrigin::read(&db)?.native_installation(), None);
    }
    let write =
        |actor: PrincipalRefV1, change: IdentityChangeV1| -> anyhow::Result<IdentityReceiptV1> {
            let epoch = bundle.owner.try_write_epoch()?;
            store.mutate_identity_scoped(&epoch, &token, &mutation(actor, change))
        };
    let before = head(store)?;
    // Each component with the only change it could otherwise write.
    for (component, change) in [
        (TrustedControlComponentV1::Installer, account(&namespace)),
        (
            TrustedControlComponentV1::SessionLaunch,
            grant_change(0, session_grant(&namespace, "A")),
        ),
    ] {
        let error = write(
            PrincipalRefV1::trusted_control(installation, component),
            change,
        )
        .err()
        .with_context(|| format!("{component:?} was admitted on a converted Store"))?;
        assert!(permission_denied(&error), "{component:?}: {error:#}");
        assert_eq!(head(store)?, before, "{component:?} changed the audit head");
    }
    Ok(())
}

/// A native launch preparation, as the gateway would retain it.
struct NativeLauncher {
    principal: PrincipalRefV1,
    scope: crate::identity::AuthorizedScopeV1,
}

/// Provision one launcher on a native Store, attributed to its installer.
fn native_launcher(
    opened: &crate::human_authority::startup::HumanOwnedStartupBundle,
    store: &Store,
    token: &crate::human_authority::OwnedSourceToken,
    installation: Uuid,
    namespace: &str,
) -> anyhow::Result<NativeLauncher> {
    use crate::identity::{
        ContextModeV1, HumanCapabilityV1, LocalCredentialV1, LocalHumanProvisionV1, MembershipV1,
    };
    let installer =
        PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::Installer);
    let IdentityChangeV1::Account { account, .. } = account(namespace) else {
        unreachable!("account() builds an account change");
    };
    let principal = account.principal.clone();
    let membership = MembershipV1 {
        version: 1,
        membership_id: Uuid::new_v4().to_string(),
        principal: principal.clone(),
        tenant_id: "A".into(),
        organization_scope: "org-a".into(),
        revision: 1,
        active: true,
        capabilities: [HumanCapabilityV1::LaunchSession].into(),
    };
    let provision = LocalHumanProvisionV1 {
        version: 1,
        mutations: [
            mutation(
                installer.clone(),
                IdentityChangeV1::Account {
                    expected_revision: 0,
                    account,
                },
            ),
            mutation(
                installer.clone(),
                IdentityChangeV1::Credential {
                    expected_revision: 0,
                    binding: LocalCredentialV1 {
                        version: 1,
                        credential_id: Uuid::new_v4().to_string(),
                        principal: principal.clone(),
                        sha256_digest: format!(
                            "{}{}",
                            Uuid::new_v4().simple(),
                            Uuid::new_v4().simple()
                        ),
                        revision: 1,
                        active: true,
                        expires_at: None,
                    },
                },
            ),
            mutation(
                installer,
                IdentityChangeV1::Membership {
                    expected_revision: 0,
                    membership: membership.clone(),
                },
            ),
        ],
    };
    let epoch = opened.owner.try_write_epoch()?;
    store.provision_local_human_scoped(&epoch, token, &provision)?;
    drop(epoch);
    let revision = {
        let db = store.db.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
        crate::audit::identity::authorization_revision(&db)?
    };
    let scope = crate::identity::authorize_context(
        &principal,
        &membership,
        ContextModeV1::Personal,
        membership.revision,
    )?
    .at_authorization_revision(revision);
    Ok(NativeLauncher { principal, scope })
}

/// The discovery generation the gateway would pass, read under a read epoch.
fn native_generation(
    opened: &crate::human_authority::startup::HumanOwnedStartupBundle,
    store: &Store,
    token: &crate::human_authority::OwnedSourceToken,
) -> anyhow::Result<crate::audit::human_modern::HumanDiscoveryGeneration> {
    let epoch = opened.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, token)?;
    let mut db = store.db.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
    let tx = store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
    let generation = crate::audit::human_modern::discovery_generation(&tx)?;
    drop(tx);
    Ok(generation)
}

/// On a natively created Store15 a real prepare and launch attribute the
/// session grant to the launch component of the installation that created the
/// tenant, never LegacyControl. Native fixture only.
#[test]
fn a_native_launch_grant_is_attributed_to_its_installation_launch_component() -> anyhow::Result<()>
{
    use crate::control::session_control::{
        ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchRequestV1,
        SessionLaunchTargetRecordV1,
    };
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let installation = Uuid::new_v4();
    let descriptor = create(&directory.path().join("tenant.sqlite"), installation)?;
    let namespace = descriptor.durable_namespace_id.to_string();
    let config = Configuration::for_source(&directory, &descriptor)?;
    let opened = config.open()?;
    let token = opened.owner.source_token(descriptor.source_id)?;
    let store = &opened.stores[&descriptor.source_id];
    let launcher = native_launcher(&opened, store, &token, installation, &namespace)?;
    let target = Uuid::new_v4();
    let epoch = opened.owner.try_write_epoch()?;
    store.provision_session_launch_target_scoped(
        &epoch,
        &token,
        &ProvisionSessionLaunchTargetV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            expected_revision: 0,
            target: SessionLaunchTargetRecordV1 {
                display_name: None,
                version: 1,
                launch_target_id: target,
                revision: 1,
                tenant_id: "A".into(),
                organization_scope: "org-a".into(),
                active: true,
                launchers: vec![launcher.principal.clone()],
                execution: None,
            },
        },
    )?;
    drop(epoch);
    let expected = native_generation(&opened, store, &token)?;
    let epoch = opened.owner.try_write_epoch()?;
    let (preparation, _) = store.modern_session_launch_prepare(
        &epoch,
        &token,
        &launcher.scope,
        &SessionLaunchPrepareRequestV1 {
            conversation: None,
            version: 1,
            operation_id: Uuid::new_v4(),
            launch_target_id: target,
            expected_target_revision: 1,
            expires_at: "2126-01-01T00:00:00Z".into(),
        },
        expected,
    )?;
    drop(epoch);
    let expected = native_generation(&opened, store, &token)?;
    let epoch = opened.owner.try_write_epoch()?;
    let (receipt, _) = store.modern_session_launch(
        &epoch,
        &token,
        &launcher.scope,
        &SessionLaunchRequestV1 {
            version: 1,
            operation_id: Uuid::new_v4(),
            launch_target_id: target,
            expected_target_revision: 1,
            preparation_operation_id: preparation.operation_id,
            preparation_input_hash: preparation.input_hash.clone(),
        },
        expected,
    )?;
    drop(epoch);
    let db = store.db.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
    let payload: String = db.query_row(
        "SELECT payload FROM events WHERE seq=?1 AND kind='control.identity.mutation'",
        [receipt.grant_audit_seq],
        |row| row.get(0),
    )?;
    let event: Event = serde_json::from_str(&payload)?;
    assert_eq!(
        serde_json::from_value::<PrincipalRefV1>(event.data["mutation"]["actor"].clone())?,
        PrincipalRefV1::trusted_control(installation, TrustedControlComponentV1::SessionLaunch)
    );
    Ok(())
}
