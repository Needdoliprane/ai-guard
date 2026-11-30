//! Native Store15 identity projection, credential uniqueness, tombstone
//! organization retention, and schema/projection tamper-refusal regressions
//! (ported from legacy identity_migration tests).
use super::human_rights_native_tests::{NativeIdentityFixture, by};
use crate::identity::*;
use std::collections::BTreeSet;
use uuid::Uuid;

fn local_principal(installation_id: Uuid, account_id: &str) -> PrincipalRefV1 {
    PrincipalRefV1::HumanLocal {
        installation_id: installation_id.to_string(),
        account_id: account_id.into(),
    }
}

fn human_account(principal: PrincipalRefV1, display_name: &str) -> HumanAccountV1 {
    HumanAccountV1 {
        version: 1,
        principal,
        display_name: display_name.into(),
        revision: 1,
        active: true,
    }
}

#[test]
fn operator_resource_binding_retains_organization_across_tombstone() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let admin_a = local_principal(
        fixture.installation_id,
        "2bc68963-5e8d-4908-8f30-7a4021e4a509",
    );
    let admin_b = local_principal(
        fixture.installation_id,
        "f7e62c9f-54bb-4e99-99b9-99902da33cd6",
    );
    for user in [
        human_account(admin_a.clone(), "Organization A administrator"),
        human_account(admin_b.clone(), "Organization B administrator"),
    ] {
        retained
            .mutate(&retained.control(IdentityChangeV1::Account {
                expected_revision: 0,
                account: user,
            }))
            .unwrap();
    }
    let member_a = MembershipV1 {
        version: 1,
        membership_id: "0c1fd9be-3bb3-4b88-8b2f-769b6f0f0f8a".into(),
        principal: admin_a.clone(),
        tenant_id: "tenant-a".into(),
        organization_scope: "organization-a".into(),
        revision: 1,
        active: true,
        capabilities: BTreeSet::from([
            HumanCapabilityV1::ManageGrants,
            HumanCapabilityV1::ReadContent,
        ]),
    };
    let member_b = MembershipV1 {
        principal: admin_b.clone(),
        membership_id: "95712539-2c42-4b0c-8c2d-5163692700b9".into(),
        organization_scope: "organization-b".into(),
        ..member_a.clone()
    };
    for member in [member_a.clone(), member_b] {
        retained
            .mutate(&retained.control(IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: member,
            }))
            .unwrap();
    }
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: "session-bound-by-control-operator".into(),
    };
    retained.known_session(&resource.resource_id);
    let mut grant = ResourceGrantV1 {
        version: 1,
        tenant_id: "tenant-a".into(),
        organization_scope: "organization-a".into(),
        resource: resource.clone(),
        owner: admin_a.clone(),
        revision: 1,
        active: true,
        shares: vec![],
    };
    let bind = retained.control(IdentityChangeV1::ResourceGrant {
        expected_revision: 0,
        grant: grant.clone(),
    });
    let bind_receipt = retained.mutate(&bind).unwrap();
    let scope = retained
        .authorize(
            &admin_a,
            &member_a.membership_id,
            1,
            ContextModeV1::Personal,
        )
        .unwrap();
    assert!(
        retained
            .authorized_grant(&scope, &resource, ResourcePermissionV1::Content)
            .unwrap()
            .is_some()
    );
    grant.active = false;
    grant.revision = 2;
    let deactivate = by(
        admin_a.clone(),
        IdentityChangeV1::ResourceGrant {
            expected_revision: 1,
            grant: grant.clone(),
        },
    );
    let deactivate_receipt = retained.mutate(&deactivate).unwrap();
    assert_eq!(
        retained.resource_grant(&resource).unwrap(),
        Some(grant.clone())
    );
    assert!(
        retained
            .authorized_grant(&scope, &resource, ResourcePermissionV1::Content)
            .is_err(),
        "deactivation must invalidate the earlier context"
    );
    let fresh_scope = retained
        .authorize(
            &admin_a,
            &member_a.membership_id,
            1,
            ContextModeV1::Personal,
        )
        .unwrap();
    assert!(
        retained
            .authorized_grant(&fresh_scope, &resource, ResourcePermissionV1::Content)
            .unwrap()
            .is_none()
    );
    let mut foreign = grant.clone();
    foreign.organization_scope = "organization-b".into();
    foreign.owner = admin_b.clone();
    foreign.active = true;
    foreign.revision = 3;
    let reassign = by(
        admin_b,
        IdentityChangeV1::ResourceGrant {
            expected_revision: 2,
            grant: foreign,
        },
    );
    let head = retained.head();
    let authorization_revision = retained.authorization_revision().unwrap();
    assert!(retained.mutate(&reassign).is_err());
    assert_eq!(retained.head(), head);
    assert_eq!(
        retained.authorization_revision().unwrap(),
        authorization_revision
    );
    assert_eq!(
        retained.resource_grant(&resource).unwrap(),
        Some(grant.clone())
    );
    grant.active = true;
    grant.revision = 3;
    let reactivate = by(
        admin_a.clone(),
        IdentityChangeV1::ResourceGrant {
            expected_revision: 2,
            grant: grant.clone(),
        },
    );
    let reactivate_receipt = retained.mutate(&reactivate).unwrap();
    let head = retained.head();
    assert_eq!(retained.mutate(&bind).unwrap(), bind_receipt);
    assert_eq!(retained.mutate(&deactivate).unwrap(), deactivate_receipt);
    assert_eq!(retained.mutate(&reactivate).unwrap(), reactivate_receipt);
    assert_eq!(retained.head(), head);
    assert_eq!(
        retained.resource_grant(&resource).unwrap(),
        Some(grant.clone())
    );
    let fresh_scope = retained
        .authorize(
            &admin_a,
            &member_a.membership_id,
            1,
            ContextModeV1::Personal,
        )
        .unwrap();
    assert!(
        retained
            .authorized_grant(&fresh_scope, &resource, ResourcePermissionV1::Content)
            .unwrap()
            .is_some()
    );
    retained.verify_integrity();
    drop(retained);

    let reopened = fixture.open("active-2.json");
    let reopened_head = reopened.head();
    assert_eq!(reopened.mutate(&bind).unwrap(), bind_receipt);
    assert_eq!(reopened.mutate(&reactivate).unwrap(), reactivate_receipt);
    assert_eq!(reopened.head(), reopened_head);
    assert_eq!(reopened.resource_grant(&resource).unwrap(), Some(grant));
    reopened.verify_integrity();
}

#[test]
fn local_credential_digest_binding_is_unique_and_revocation_replays() {
    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let principal = local_principal(
        fixture.installation_id,
        "2bc68963-5e8d-4908-8f30-7a4021e4a509",
    );
    retained
        .mutate(&retained.control(IdentityChangeV1::Account {
            expected_revision: 0,
            account: human_account(principal.clone(), "Synthetic operator"),
        }))
        .unwrap();
    let mut binding = LocalCredentialV1 {
        version: 1,
        credential_id: Uuid::new_v4().to_string(),
        principal,
        sha256_digest: "d".repeat(64),
        revision: 1,
        active: true,
        expires_at: Some("2126-11-02T12:00:00Z".into()),
    };
    let create = retained.control(IdentityChangeV1::Credential {
        expected_revision: 0,
        binding: binding.clone(),
    });
    let receipt = retained.mutate(&create).unwrap();
    assert_eq!(retained.mutate(&create).unwrap(), receipt);
    let mut duplicate = binding.clone();
    duplicate.credential_id = Uuid::new_v4().to_string();
    let head = retained.head();
    assert_eq!(
        retained
            .mutate(&retained.control(IdentityChangeV1::Credential {
                expected_revision: 0,
                binding: duplicate,
            }))
            .unwrap_err()
            .downcast_ref::<IdentityFailureV1>(),
        Some(&IdentityFailureV1::Conflict)
    );
    assert_eq!(retained.head(), head);
    binding.active = false;
    binding.revision = 2;
    retained
        .mutate(&retained.control(IdentityChangeV1::Credential {
            expected_revision: 1,
            binding: binding.clone(),
        }))
        .unwrap();
    retained.verify_integrity();
    drop(retained);

    let reopened = fixture.open("active-2.json");
    reopened.verify_integrity();
    let payload: String = {
        let db = reopened.store.db.lock().unwrap();
        db.query_row(
            "SELECT payload_json FROM identity_credentials WHERE credential_id=?1",
            [binding.credential_id.clone()],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(
        serde_json::from_str::<LocalCredentialV1>(&payload).unwrap(),
        binding
    );
}

#[test]
fn exact_schema_and_identity_projection_tampering_are_refused_without_repair() {
    for tampering in [
        "PRAGMA user_version=14",
        "DROP INDEX identity_memberships_principal",
        "CREATE TABLE identity_extra(value TEXT)",
    ] {
        let fixture = NativeIdentityFixture::new("tenant-a");
        let path = fixture.path();
        {
            let db = rusqlite::Connection::open(&path).unwrap();
            db.execute_batch(tampering).unwrap();
            db.close().map_err(|(_, error)| error).unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        assert!(
            fixture.try_reopen("tampered-schema.json").is_err(),
            "schema tampering `{tampering}` must be refused"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "refusing `{tampering}` must not repair or alter the database"
        );
    }

    let fixture = NativeIdentityFixture::new("tenant-a");
    let retained = fixture.open("active-1.json");
    let principal = local_principal(
        fixture.installation_id,
        "2bc68963-5e8d-4908-8f30-7a4021e4a509",
    );
    let account = human_account(principal.clone(), "Synthetic operator");
    retained
        .mutate(&retained.control(IdentityChangeV1::Account {
            expected_revision: 0,
            account: account.clone(),
        }))
        .unwrap();
    {
        let db = rusqlite::Connection::open(fixture.path()).unwrap();
        let mut altered = account;
        altered.display_name = "Tampered without audit".into();
        db.execute(
            "UPDATE identity_accounts SET payload_json=?1",
            [serde_json::to_string(&altered).unwrap()],
        )
        .unwrap();
        db.close().map_err(|(_, error)| error).unwrap();
    }
    assert!(retained.account(&principal).is_err());
    assert!(!retained.store.healthy());
    drop(retained);
    assert!(
        fixture.try_reopen("active-2.json").is_err(),
        "reopening a store with a tampered identity projection must fail closed"
    );
}
