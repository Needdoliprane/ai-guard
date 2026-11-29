use super::*;

fn limits(open: u32, retained: u32) -> Source16EgressLimitsV1 {
    Source16EgressLimitsV1 {
        max_open_flows: open,
        max_retained_flows: retained,
    }
}

fn create_flow_store(
    path: &Path,
    tenant: &str,
    installation: Uuid,
    flow_limits: Source16EgressLimitsV1,
    redactor: Redactor,
) -> anyhow::Result<HumanSourceDescriptorV1> {
    Store::create_fresh_owned_tenant_with_profile(
        path,
        tenant,
        installation,
        redactor,
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        FreshTenantProfile::Store16(flow_limits),
    )
}

fn read_only(path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

#[test]
fn native_store16_genesis_commits_the_selected_tenant_limits_and_prefix() -> anyhow::Result<()> {
    let root = private_directory()?;
    let installation = Uuid::new_v4();
    let mut first_a = None;
    for (tenant, selected, other) in [
        ("A", limits(1, 2), limits(2, 5)),
        ("B", limits(2, 5), limits(1, 2)),
    ] {
        let path = root.path().join(format!("{tenant}.sqlite"));
        let descriptor =
            create_flow_store(&path, tenant, installation, selected, Redactor::new(vec![]))?;
        assert_eq!(descriptor.required_format, 16);
        assert!(descriptor.storage_binding == observe_human_storage_binding(&path)?);
        let db = read_only(&path)?;
        validate_native16_catalog(&db)?;
        let (creation, first) = read_creation(&db)?.context("missing first tenant receipt")?;
        assert_eq!(first.seq, 1);
        assert_eq!(creation.profile, FreshTenantProfile::Store16(selected));
        let receipt = flow_genesis::verify_initial(&db, &first, selected)?;
        assert_eq!(audit_head(&db)?, (receipt.seq, receipt.hash.clone()));
        let event = db.query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE seq=?1",
            [receipt.seq],
            row_event,
        )?;
        let body = &event.event.data;
        assert_eq!(body["format"], 16);
        assert_eq!(body["tenant_id"], tenant);
        assert_eq!(body["source_id"], descriptor.source_id.to_string());
        assert_eq!(body["installation_id"], installation.to_string());
        assert_eq!(
            body["namespace"],
            descriptor.durable_namespace_id.to_string()
        );
        assert_eq!(body["first_receipt"], serde_json::to_value(&first)?);
        assert_eq!(
            body["source_anchor"]["hash"],
            descriptor.authority_marker_receipt.hash
        );
        assert_eq!(body["policy_genesis"]["seq"], receipt.seq - 1);
        assert_eq!(body["policy_genesis"]["hash"], event.prev_hash);
        assert_eq!(body["limits"], serde_json::to_value(selected)?);
        assert!(body.get("migration_id").is_none());
        assert!(body.get("from_format").is_none());
        assert!(flow_genesis::verify_initial(&db, &first, other).is_err());
        if let Some(other_first) = &first_a {
            assert!(flow_genesis::verify_initial(&db, other_first, selected).is_err());
        } else {
            first_a = Some(first.clone());
        }
        assert!(Store::check_integrity(&db)?.valid);
        assert!(validate_schema(&db, false).is_err());
        drop(db);
        if tenant == "A" {
            let directory = Directory::open_existing(root.path())?;
            let configuration = Configuration::for_source(&directory, &descriptor)?;
            let refused = configuration
                .open()
                .err()
                .context("unfinished service profile opened")?;
            assert_eq!(
                refused.downcast_ref(),
                Some(&review_authority::ReviewAuthorityFailure::Required)
            );
        } else {
            let mut probe = Connection::open_with_flags(
                &path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            let tx = probe.transaction()?;
            assert_eq!(
                tx.execute(
                    "UPDATE egress_flow_meta SET limits_json=?1 WHERE singleton=1",
                    [serde_json::to_string(&other)?],
                )?,
                1
            );
            assert!(flow_genesis::verify_initial(&tx, &first, selected).is_err());
            tx.rollback()?;
            assert_eq!(
                flow_genesis::verify_initial(&probe, &first, selected)?,
                receipt
            );
        }
        assert!(
            create_flow_store(&path, tenant, installation, selected, Redactor::new(vec![]))
                .is_err()
        );
        assert_eq!(audit_head(&read_only(&path)?)?, (receipt.seq, receipt.hash));
    }
    Ok(())
}

#[test]
fn native_store16_refuses_invalid_limits_before_creation_and_rolls_back_late_failure()
-> anyhow::Result<()> {
    let root = private_directory()?;
    let path = root.path().join("A.sqlite");
    let installation = Uuid::new_v4();
    for invalid in [
        limits(0, 1),
        limits(2, 1),
        limits(4_097, 8_000),
        limits(1, 100_001),
    ] {
        assert!(
            create_flow_store(&path, "A", installation, invalid, Redactor::new(vec![])).is_err()
        );
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
    }
    let error = create_flow_store(
        &path,
        "A",
        installation,
        limits(1, 2),
        Redactor::new(vec!["control.egress_flow.genesis".into()]),
    )
    .err()
    .context("redacted E2 genesis was accepted")?;
    assert_eq!(
        error.to_string(),
        "native E2 genesis changed during audit preparation"
    );
    let db = read_only(&path)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}
