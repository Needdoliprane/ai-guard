use super::*;
use crate::audit::authentication::{
    ApprovedAuthenticationClientV1, AuthenticationCapacityV1, AuthenticationSourceAccess,
    AuthenticationTenantCapacityV1,
};
use anyhow::Context;

pub(super) fn policy_and_capacity() -> (AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1) {
    (
        AuthenticationAuditPolicyV1 {
            max_records: 128,
            max_serialized_bytes: 2_000_000,
            approved_clients: vec![ApprovedAuthenticationClientV1 {
                issuer: "https://identity.example.test/realm".into(),
                client_id: "public-client".into(),
            }],
        },
        AuthenticationCapacityPlanV1 {
            version: 1,
            unscoped: AuthenticationCapacityV1 {
                max_records: 16,
                max_serialized_bytes: 200_000,
            },
            tenants: vec![AuthenticationTenantCapacityV1 {
                tenant_id: "A".into(),
                capacity: AuthenticationCapacityV1 {
                    max_records: 32,
                    max_serialized_bytes: 1_000_000,
                },
            }],
        },
    )
}

/// Inspect only the fresh files created by this test, after all owned connections drop.
fn checked_head(
    source: &HumanSourceDescriptorV1,
    owner: Option<(Uuid, u64)>,
) -> Result<(i64, String)> {
    let path = source.storage_binding.path();
    assert!(source.storage_binding == observe_human_storage_binding(&path)?);
    let (sql, seq_key, version) = match source.kind {
        HumanSourceKindV1::TenantStore => (
            "SELECT r.snapshot_json,a.hash,h.seq,h.hash FROM review_authority_meta r
             JOIN events a ON a.seq=?1 JOIN events h ON h.seq=(SELECT MAX(seq) FROM events)
             WHERE r.singleton=1",
            "seq",
            15,
        ),
        HumanSourceKindV1::AuthenticationLedger => (
            "SELECT r.snapshot_json,a.hash,h.seq,h.hash FROM authentication_source_authority r
             JOIN authentication_entries a ON a.seq=?1
             JOIN authentication_entries h ON h.seq=(SELECT MAX(seq) FROM authentication_entries)
             WHERE r.singleton=1",
            "sequence",
            1_000_005,
        ),
    };
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        version
    );
    let marker = &source.authority_marker_receipt;
    let (json, hash, seq, head_hash): (String, String, i64, String) =
        db.query_row(sql, [marker.seq], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
    let snapshot: serde_json::Value = serde_json::from_str(&json)?;
    let anchor = &snapshot["anchor"];
    assert_eq!(anchor["version"], 2);
    assert!(anchor.get("from_format").is_none() && anchor.get("migration_id").is_none());
    assert_eq!(
        anchor["installation_id"],
        source.installation_id.to_string()
    );
    assert_eq!(anchor["source_id"], source.source_id.to_string());
    assert_eq!(
        anchor["durable_namespace_id"],
        source.durable_namespace_id.to_string()
    );
    assert_eq!(snapshot["anchor_receipt"][seq_key], marker.seq);
    assert_eq!(snapshot["anchor_receipt"]["hash"], marker.hash);
    assert_eq!(hash, marker.hash);
    let incarnation = snapshot
        .get("incarnation")
        .context("missing incarnation projection")?;
    match owner {
        None => assert!(incarnation.is_null()),
        Some((owner, revision)) => {
            assert_eq!(incarnation[0]["owner_incarnation"], owner.to_string());
            assert_eq!(incarnation[0]["revision"], revision);
        }
    }
    Ok((seq, head_hash))
}

#[test]
fn fresh_store15_and_auth5_share_the_owner_across_native_reopen() -> Result<()> {
    let (_temp, root) = private_directory()?;
    let installation = Uuid::new_v4();
    let store = fresh_source(&root, "A", installation)?;
    let (policy, plan) = policy_and_capacity();
    let fresh = AuthenticationAudit::create_fresh_owned_source(
        &root.path().join("authentication.sqlite"),
        installation,
        policy,
        plan,
        Redactor::new(vec![]),
    )?;
    let auth = fresh.descriptor();
    assert_eq!(store.installation_id, installation);
    assert_eq!(auth.installation_id, installation);
    assert_ne!(auth.source_id, store.source_id);
    assert_ne!(auth.durable_namespace_id, store.durable_namespace_id);
    assert_eq!(auth.authority_marker_receipt.seq, 3);
    let oidc = HumanOidcConfigurationV1 {
        public_config_digest: "cd".repeat(32),
        mapping_revision: 1,
    };
    let union = StartupTestUnion::new(&root, vec![store.clone(), auth.clone()], Some(oidc))?;
    let first_store = checked_head(&store, None)?;
    let first_auth = checked_head(auth, None)?;

    let mut wrong = union.request()?;
    let Some(HumanOwnedSourceOptions::AuthenticationLedger { capacity_plan, .. }) =
        wrong.sources.get_mut(&auth.source_id)
    else {
        anyhow::bail!("missing authentication options in the fresh union");
    };
    capacity_plan.unscoped.max_records += 1;
    capacity_plan.validate()?;
    let Err(refusal) = HumanOwnedStartupBundle::open_native_sqlite(wrong) else {
        anyhow::bail!("native startup accepted a different authentication capacity plan");
    };
    assert_eq!(
        refusal.to_string(),
        "authentication source authority differs from durable source"
    );
    assert_eq!(checked_head(&store, None)?, first_store);
    assert_eq!(checked_head(auth, None)?, first_auth);

    let mut previous = None;
    for revision in 1..=2 {
        let opened = HumanOwnedStartupBundle::open_native_sqlite(union.request()?)?;
        let owner = opened.owner.incarnation();
        assert!(!owner.is_nil() && previous != Some(owner));
        assert_eq!(opened.stores.len(), 1);
        assert!(opened.stores.contains_key(&store.source_id));
        {
            let token = opened.owner.source_token(auth.source_id)?;
            let epoch = opened.owner.try_read_epoch()?;
            let verified = opened
                .authentication
                .as_ref()
                .context("missing owned Auth5")?
                .verify_owned(&AuthenticationSourceAccess::read(&epoch, &token)?)?;
            assert_eq!(verified.namespace_id, auth.durable_namespace_id);
            assert_eq!(verified.records, 3 + revision);
            assert_eq!(verified.head.sequence, verified.records);
        }
        drop(opened);
        checked_head(&store, Some((owner, revision)))?;
        checked_head(auth, Some((owner, revision)))?;
        previous = Some(owner);
    }
    Ok(())
}

#[test]
fn owned_startup_refuses_v4_authentication_ledger_without_writing() -> Result<()> {
    use crate::audit::authentication::AuthenticationAuditFailureV1;

    let (_temp, root) = private_directory()?;
    let auth_dir = root
        .persistent_child("auth-v4", true)?
        .context("auth-v4 dir")?;
    let installation = Uuid::new_v4();
    let store = fresh_source(&root, "A", installation)?;
    let (policy, plan) = policy_and_capacity();
    let auth_path = auth_dir.path().join("authentication.sqlite");
    let v4 = AuthenticationAudit::init_new_v4(
        &auth_path,
        installation,
        policy,
        plan,
        Redactor::new(vec![]),
    )?;
    let verified = v4.verify()?;
    drop(v4);
    let auth_descriptor = HumanSourceDescriptorV1 {
        source_id: Uuid::new_v4(),
        kind: HumanSourceKindV1::AuthenticationLedger,
        installation_id: installation,
        durable_namespace_id: verified.namespace_id,
        tenant_id: None,
        storage_binding: observe_human_storage_binding(&auth_path)?,
        required_format: 5,
        authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
            seq: i64::try_from(verified.head.sequence)?,
            hash: verified.head.hash,
        },
    };
    let oidc = HumanOidcConfigurationV1 {
        public_config_digest: "cd".repeat(32),
        mapping_revision: 1,
    };
    let union = StartupTestUnion::new(&root, vec![store.clone(), auth_descriptor], Some(oidc))?;
    let store_before = checked_head(&store, None)?;
    let store_bytes = fs::read(store.storage_binding.path())?;
    let auth_bytes = fs::read(&auth_path)?;

    for opener in [
        HumanOwnedStartupBundle::open_native_sqlite,
        HumanOwnedStartupBundle::open,
    ] {
        let Err(refusal) = opener(union.request()?) else {
            anyhow::bail!("owned startup accepted a V4 authentication ledger");
        };
        assert_eq!(
            refusal.downcast_ref::<AuthenticationAuditFailureV1>(),
            Some(&AuthenticationAuditFailureV1::Format),
            "unexpected V4 refusal: {refusal}"
        );
        assert_eq!(checked_head(&store, None)?, store_before);
        assert_eq!(fs::read(store.storage_binding.path())?, store_bytes);
        assert_eq!(fs::read(&auth_path)?, auth_bytes);
    }
    Ok(())
}

#[test]
fn owned_startup_refuses_converted_auth4_to_auth5_ledger_without_writing() -> Result<()> {
    use crate::audit::authentication::AuthenticationSourceFailure;
    use crate::human_authority::maintenance::{
        HumanMaintenanceResolvedViewV1, HumanMaintenanceSourceV1, HumanMaintenanceViewV1,
        HumanSourcesMaintenanceConfigurationV1, HumanSourcesMaintenanceGuard,
        HumanSourcesMaintenancePlanV1,
    };

    let (_temp, root) = private_directory()?;
    let auth_dir = root
        .persistent_child("auth-converted", true)?
        .context("auth-converted dir")?;
    let backup_dir = root
        .persistent_child("auth-backup", true)?
        .context("auth-backup dir")?;
    let maint_config_dir = root
        .persistent_child("maint-config", true)?
        .context("maint-config dir")?;
    let installation = Uuid::new_v4();
    let store = fresh_source(&root, "A", installation)?;
    let (policy, plan) = policy_and_capacity();
    let auth_path = auth_dir.path().join("authentication.sqlite");
    let v4 = AuthenticationAudit::init_new_v4(
        &auth_path,
        installation,
        policy.clone(),
        plan,
        Redactor::new(vec![]),
    )?;
    let namespace = v4.verify()?.namespace_id;
    drop(v4);

    let auth_source_id = Uuid::new_v4();
    let auth_binding = observe_human_storage_binding(&auth_path)?;
    let anchor = {
        let maint_files = vec![
            (
                HumanConfigurationFileKindV1::ControlConfiguration,
                maint_config_dir.persistent_create("control.json", b"synthetic control")?,
            ),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                maint_config_dir.persistent_create("technical.json", b"synthetic technical")?,
            ),
            (
                HumanConfigurationFileKindV1::OidcConfiguration,
                maint_config_dir.persistent_create("oidc.json", b"synthetic oidc")?,
            ),
            (
                HumanConfigurationFileKindV1::OidcTrustBundle,
                maint_config_dir.persistent_create("trust.pem", b"synthetic trust")?,
            ),
        ];
        let config_descriptors = maint_files
            .iter()
            .map(|(kind, file)| {
                Ok(HumanConfigurationFileV1 {
                    kind: *kind,
                    storage_binding: observe_human_storage_binding(file.path())?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let maint_config = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ab".repeat(32),
            oidc: Some(HumanOidcConfigurationV1 {
                public_config_digest: "cd".repeat(32),
                mapping_revision: 1,
            }),
            files: config_descriptors,
        };
        let view = HumanMaintenanceViewV1 {
            sources: vec![HumanMaintenanceSourceV1 {
                source_id: auth_source_id,
                kind: HumanSourceKindV1::AuthenticationLedger,
                installation_id: installation,
                durable_namespace_id: namespace,
                tenant_id: None,
                storage_binding: auth_binding.clone(),
                required_format: 5,
            }],
            configuration: maint_config,
        };
        let plan_doc = HumanSourcesMaintenancePlanV1 {
            version: 1,
            migration_id: Uuid::new_v4(),
            installation_id: installation,
            prior: None,
            target: view.clone(),
            prior_active_manifest: None,
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            selected_source_id: None,
        };
        let plan_file =
            root.persistent_create("maint-plan.json", &serde_json::to_vec(&plan_doc)?)?;
        let resolved =
            HumanMaintenanceResolvedViewV1::new(view.sources, view.configuration, maint_files)?;
        let guard = HumanSourcesMaintenanceGuard::acquire(
            plan_file,
            HumanSourcesMaintenanceConfigurationV1::new(None, resolved, None),
        )?;
        let token = guard.target_source(auth_source_id)?;
        let maintenance = AuthenticationAudit::open_review_maintenance(
            &auth_path,
            installation,
            policy,
            Redactor::new(vec![]),
            &token,
        )?;
        maintenance.with_review_maintenance_writer(&token, |writer| {
            let backup =
                writer.prepare_backup(&token, &backup_dir.path().join("authentication.sqlite"))?;
            let receipt = writer.install_format5(&backup)?;
            writer.commit()?;
            Ok(receipt)
        })?
    };

    let converted_descriptor = HumanSourceDescriptorV1 {
        source_id: auth_source_id,
        kind: HumanSourceKindV1::AuthenticationLedger,
        installation_id: installation,
        durable_namespace_id: namespace,
        tenant_id: None,
        storage_binding: auth_binding,
        required_format: 5,
        authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
            seq: i64::try_from(anchor.sequence)?,
            hash: anchor.hash,
        },
    };
    let oidc = HumanOidcConfigurationV1 {
        public_config_digest: "cd".repeat(32),
        mapping_revision: 1,
    };
    let union =
        StartupTestUnion::new(&root, vec![store.clone(), converted_descriptor], Some(oidc))?;
    let store_before = checked_head(&store, None)?;
    let store_bytes = fs::read(store.storage_binding.path())?;
    let auth_bytes = fs::read(&auth_path)?;

    for opener in [
        HumanOwnedStartupBundle::open_native_sqlite,
        HumanOwnedStartupBundle::open,
    ] {
        let Err(refusal) = opener(union.request()?) else {
            anyhow::bail!("owned startup accepted a converted Auth4->Auth5 ledger");
        };
        assert_eq!(
            refusal.downcast_ref::<AuthenticationSourceFailure>(),
            Some(&AuthenticationSourceFailure::NativeOriginRequired),
            "unexpected converted Auth5 refusal: {refusal}"
        );
        assert_eq!(checked_head(&store, None)?, store_before);
        assert_eq!(fs::read(store.storage_binding.path())?, store_bytes);
        assert_eq!(fs::read(&auth_path)?, auth_bytes);
    }
    Ok(())
}
