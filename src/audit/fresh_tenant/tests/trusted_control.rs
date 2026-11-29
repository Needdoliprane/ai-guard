//! A natively created Store attributes trusted identity work only to the
//! declared `TrustedControl` installer of the installation that created it.
//! Real private SQLite Store15, opened through the owned startup authority.
use super::*;
use crate::audit::event_codec;
use crate::audit::identity::{projection::Record, validate as replay_identity};
use crate::identity::{
    HumanAccountV1, IdentityChangeV1, IdentityFailureV1, IdentityMutationV1, IdentityReceiptV1,
    LegacyControlRoleV1, PrincipalRefV1, TrustedControlComponentV1,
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

fn legacy_runner() -> PrincipalRefV1 {
    PrincipalRefV1::LegacyControl {
        credential_id: "native-initial-operator".into(),
        role: LegacyControlRoleV1::Runner,
    }
}

/// Read through the Store's own connection: a second SQLite handle on the
/// file while the owned startup holds it would disturb the owner itself.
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
    drop(opened);

    // The attributed record is the exact declared installer, and the owned
    // startup replays it on reopen.
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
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
        db.execute(
            "UPDATE events SET payload=?1 WHERE seq=?2",
            params![serde_json::to_string(&event)?, receipt.audit_seq],
        )?;
        let error = replay_identity(&db)
            .err()
            .with_context(|| format!("{case} replayed on a native Store"))?;
        assert!(permission_denied(&error), "{case}: {error:#}");
    }
    // The forged LegacyControl record stays in place: stripping the native
    // origin from the control genesis cannot turn this tenant into a converted
    // history, with or without a recomputed genesis digest.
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
    for (case, hash) in [
        ("stripped origin", &genesis_hash),
        ("stripped and rehashed origin", &rehashed),
    ] {
        db.execute(
            "UPDATE events SET payload=?1,hash=?2 WHERE seq=?3",
            params![stripped, hash, genesis_seq],
        )?;
        let error = replay_identity(&db)
            .err()
            .with_context(|| format!("{case} admitted a LegacyControl record"))?;
        assert!(
            format!("{error:#}").contains("tenant control genesis differs from its chained digest"),
            "{case}: {error:#}"
        );
    }
    db.execute(
        "UPDATE events SET payload=?1,hash=?2 WHERE seq=?3",
        params![genesis_payload, genesis_hash, genesis_seq],
    )?;
    assert!(permission_denied(&replay_identity(&db).err().context(
        "the restored origin admitted a LegacyControl record"
    )?));
    db.execute(
        "UPDATE events SET payload=?1 WHERE seq=?2",
        params![original, receipt.audit_seq],
    )?;
    replay_identity(&db)?;
    drop(db);
    assert!(config.open()?.stores[&descriptor.source_id].healthy());
    Ok(())
}

/// A Store15 converted from a legacy history (adoption path, outside V1)
/// keeps its LegacyControl actor and never receives TrustedControl.
/// TODO(legacy-removal): delete with the converted fixtures.
#[test]
fn converted_store15_keeps_legacy_control_and_refuses_trusted_control() -> anyhow::Result<()> {
    let mut fixture = Store::owned_control_fixture_for_test(15);
    let (bundle, _, _) = fixture.take_startup();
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
        assert_eq!(super::super::native_installation(&db)?, None);
    }
    let write = |actor: PrincipalRefV1| -> anyhow::Result<IdentityReceiptV1> {
        let epoch = bundle.owner.try_write_epoch()?;
        store.mutate_identity_scoped(&epoch, &token, &mutation(actor, account(&namespace)))
    };
    for component in [
        TrustedControlComponentV1::Installer,
        TrustedControlComponentV1::SessionLaunch,
    ] {
        let error = write(PrincipalRefV1::trusted_control(installation, component))
            .err()
            .with_context(|| format!("{component:?} was admitted on a converted Store"))?;
        assert!(permission_denied(&error), "{component:?}: {error:#}");
    }
    write(legacy_runner())?;
    Ok(())
}
