use super::*;
use crate::control::egress_flow::Source16EgressLimitsV1;
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;

fn private_parent() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn limits(open: u32, retained: u32) -> Source16EgressLimitsV1 {
    Source16EgressLimitsV1 {
        max_open_flows: open,
        max_retained_flows: retained,
    }
}

fn token_files(fresh: &FreshDirectory) -> Result<(PrivateFile, PrivateFile)> {
    Ok((
        fresh.0.persistent_create("runner.token", b"")?,
        fresh.0.persistent_create("viewer.token", b"")?,
    ))
}

fn prepare(
    registered: &RegisteredFreshTenant<'_>,
    installation: Uuid,
) -> Result<HumanSourceDescriptorV1> {
    let max_events = 10_000;
    registered.prepare_store(
        installation,
        Redactor::new(vec![]),
        max_events,
        AuditCapacityPolicyV1::resolved(max_events),
    )
}

#[test]
fn store15_registration_preserves_the_private_registry_encoding() -> Result<()> {
    let parent = private_parent()?;
    let output = parent.path().canonicalize()?.join("A");
    let fresh = FreshDirectory::create(&output, None)?;
    let (runner, viewer) = token_files(&fresh)?;
    let registered = fresh.register_tenant("A", FreshTenantProfile::Store15, &runner, &viewer)?;
    let expected = json!({
        "version": 1,
        "tenants": [{
            "tenant_id": "A",
            "data": output.join("events.sqlite"),
            "runner_token_file": runner.path(),
            "viewer_token_file": viewer.path(),
        }],
    });
    assert_eq!(
        registered.file.bytes(),
        serde_json::to_vec(&expected)?.as_slice()
    );
    Ok(())
}

#[test]
fn store16_preparation_binds_each_tenants_registry_to_its_genesis() -> Result<()> {
    let parent = private_parent()?;
    let installation = Uuid::new_v4();
    let mut sources = std::collections::BTreeSet::new();
    for (tenant_id, selected) in [("A", limits(3, 11)), ("B", limits(7, 23))] {
        let output = parent.path().canonicalize()?.join(tenant_id);
        let fresh = FreshDirectory::create(&output, None)?;
        let (runner, viewer) = token_files(&fresh)?;
        let registered = fresh.register_tenant(
            tenant_id,
            FreshTenantProfile::Store16(selected),
            &runner,
            &viewer,
        )?;
        let descriptor = prepare(&registered, installation)?;
        let registry = fresh.0.read_private_file("tenants.json", 4096)?;
        let document: Value = serde_json::from_slice(registry.bytes())?;
        let tenant = &document["tenants"][0];
        assert_eq!(tenant["tenant_id"], tenant_id);
        assert_eq!(
            tenant["source16_egress_limits"],
            serde_json::to_value(selected)?
        );
        assert_eq!(
            tenant["data"],
            serde_json::to_value(descriptor.storage_binding.path())?
        );
        assert_eq!(descriptor.required_format, 16);
        assert!(sources.insert(descriptor.source_id));
        let db = Connection::open_with_flags(
            descriptor.storage_binding.path(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let (payload, stored_limits): (String, String) = db.query_row(
            "SELECT e.payload,m.limits_json FROM egress_flow_meta m
             JOIN events e ON e.seq=m.genesis_seq AND e.hash=m.genesis_hash
             WHERE m.singleton=1 AND e.kind='control.egress_flow.genesis'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let event: Value = serde_json::from_str(&payload)?;
        let genesis = &event["data"];
        assert_eq!(genesis["tenant_id"], tenant["tenant_id"]);
        assert_eq!(genesis["installation_id"], installation.to_string());
        assert_eq!(genesis["source_id"], descriptor.source_id.to_string());
        assert_eq!(
            genesis["namespace"],
            descriptor.durable_namespace_id.to_string()
        );
        assert_eq!(
            genesis["source_anchor"]["seq"],
            descriptor.authority_marker_receipt.seq
        );
        assert_eq!(
            genesis["source_anchor"]["hash"],
            descriptor.authority_marker_receipt.hash
        );
        assert_eq!(genesis["limits"], tenant["source16_egress_limits"]);
        assert_eq!(
            serde_json::from_str::<Value>(&stored_limits)?,
            genesis["limits"]
        );
        assert!(!output.join("closure").try_exists()?);
    }
    Ok(())
}

#[test]
fn invalid_or_changed_store16_limits_refuse_preparation_before_store_creation() -> Result<()> {
    let parent = private_parent()?;
    let output = parent.path().canonicalize()?.join("A");
    let fresh = FreshDirectory::create(&output, None)?;
    let (runner, viewer) = token_files(&fresh)?;
    assert!(
        fresh
            .register_tenant(
                "A",
                FreshTenantProfile::Store16(limits(3, 2)),
                &runner,
                &viewer
            )
            .is_err()
    );
    assert!(!output.join("tenants.json").try_exists()?);

    let registered = fresh.register_tenant(
        "A",
        FreshTenantProfile::Store16(limits(3, 11)),
        &runner,
        &viewer,
    )?;
    let mut changed: Value = serde_json::from_slice(registered.file.bytes())?;
    changed["tenants"][0]["source16_egress_limits"] = serde_json::to_value(limits(7, 23))?;
    std::fs::write(registered.file.path(), serde_json::to_vec(&changed)?)?;
    assert!(prepare(&registered, Uuid::new_v4()).is_err());
    assert!(!registered.database.try_exists()?);
    assert!(!output.join("closure").try_exists()?);
    Ok(())
}

#[test]
fn store16_preparation_preserves_an_occupied_destination() -> Result<()> {
    let parent = private_parent()?;
    let output = parent.path().canonicalize()?.join("A");
    let fresh = FreshDirectory::create(&output, None)?;
    assert!(FreshDirectory::create(&output, None).is_err());
    let (runner, viewer) = token_files(&fresh)?;
    let registered = fresh.register_tenant(
        "A",
        FreshTenantProfile::Store16(limits(3, 11)),
        &runner,
        &viewer,
    )?;
    let occupied = fresh
        .0
        .persistent_create("events.sqlite", b"occupied destination")?;
    assert!(prepare(&registered, Uuid::new_v4()).is_err());
    occupied.persistent_revalidate()?;
    assert!(!output.join("closure").try_exists()?);
    Ok(())
}
