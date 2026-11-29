//! G05 store16-open (29 November 2026): a native Store16 opens through the
//! owned startup like a Store15. Each oracle reopens the same file. No Legacy
//! store, migration or fixture authority is involved.
use super::*;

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
    assert!(validate_schema(&db, false).is_err());
    Ok(())
}
