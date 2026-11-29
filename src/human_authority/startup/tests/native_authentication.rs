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
            1_000_006,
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
