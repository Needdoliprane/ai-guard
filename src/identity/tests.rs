use super::*;
use std::collections::BTreeSet;

fn local(account: &str) -> PrincipalRefV1 {
    PrincipalRefV1::HumanLocal {
        installation_id: "909d9572-f1a2-4a53-ad8b-a741030a2b18".into(),
        account_id: account.into(),
    }
}

fn first() -> PrincipalRefV1 {
    local("871be6f3-b1a5-4eb9-9c72-989cedb05c43")
}

fn second() -> PrincipalRefV1 {
    local("f7e62c9f-54bb-4e99-99b9-99902da33cd6")
}

fn membership(principal: PrincipalRefV1) -> MembershipV1 {
    MembershipV1 {
        version: 1,
        membership_id: "2cfeaa19-43aa-4666-9584-c0eb81c95366".into(),
        principal,
        tenant_id: "tenant-a".into(),
        organization_scope: "organization-a".into(),
        revision: 3,
        active: true,
        capabilities: BTreeSet::from([
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
            HumanCapabilityV1::Export,
        ]),
    }
}

fn grant() -> ResourceGrantV1 {
    ResourceGrantV1 {
        version: 1,
        tenant_id: "tenant-a".into(),
        resource: ResourceRefV1 {
            kind: ResourceKindV1::Session,
            resource_id: "session-a".into(),
        },
        organization_scope: "organization-a".into(),
        owner: first(),
        revision: 1,
        active: true,
        shares: vec![ResourceShareV1 {
            principal: second(),
            permissions: BTreeSet::from([ResourcePermissionV1::Metadata]),
        }],
    }
}

// A shared resource must never inherit its owner's content/export permissions.
#[test]
fn resource_sharing_does_not_promote_metadata_to_content_or_export() {
    let principal = second();
    let scope = authorize_context(
        &principal,
        &membership(principal.clone()),
        ContextModeV1::Personal,
        3,
    )
    .unwrap();
    let grant = grant();
    assert!(scope.permits_resource(&grant, ResourcePermissionV1::Metadata));
    assert!(!scope.permits_resource(&grant, ResourcePermissionV1::Content));
    assert!(!scope.permits_resource(&grant, ResourcePermissionV1::Export));
}

// Ownership cannot bypass a membership capability or cross a tenant boundary.
#[test]
fn owner_is_bounded_by_membership_and_tenant() {
    let principal = first();
    let mut member = membership(principal.clone());
    member.capabilities = BTreeSet::from([HumanCapabilityV1::ReadMetadata]);
    let scope = authorize_context(&principal, &member, ContextModeV1::Personal, 3).unwrap();
    let mut resource = grant();
    assert!(scope.permits_resource(&resource, ResourcePermissionV1::Metadata));
    assert!(!scope.permits_resource(&resource, ResourcePermissionV1::Content));
    resource.tenant_id = "tenant-b".into();
    assert!(!scope.permits_resource(&resource, ResourcePermissionV1::Metadata));
}

// Administration is explicitly selected and does not imply access to contents.
#[test]
fn administration_requires_explicit_scope_and_does_not_read_private_content() {
    let principal = second();
    let mut member = membership(principal.clone());
    assert!(authorize_context(&principal, &member, ContextModeV1::Administration, 3).is_err());
    member
        .capabilities
        .insert(HumanCapabilityV1::ManageMemberships);
    member
        .capabilities
        .insert(HumanCapabilityV1::ReadTenantMetadata);
    let scope = authorize_context(&principal, &member, ContextModeV1::Administration, 3).unwrap();
    let mut resource = grant();
    resource.shares.clear();
    assert!(scope.permits_resource(&resource, ResourcePermissionV1::Metadata));
    assert!(!scope.permits_resource(&resource, ResourcePermissionV1::Content));
    assert!(!scope.permits_resource(&resource, ResourcePermissionV1::Export));
    let personal = authorize_context(&principal, &member, ContextModeV1::Personal, 3).unwrap();
    assert!(!personal.permits_resource(&resource, ResourcePermissionV1::Metadata));
    assert!(!personal.has_capability(HumanCapabilityV1::ManageMemberships));
}

// Previously issued contexts cannot survive principal or membership changes.
#[test]
fn context_refuses_revoked_stale_or_different_principal() {
    let principal = first();
    let mut member = membership(principal.clone());
    assert!(authorize_context(&second(), &member, ContextModeV1::Personal, 3).is_err());
    assert!(authorize_context(&principal, &member, ContextModeV1::Personal, 2).is_err());
    member.active = false;
    assert!(authorize_context(&principal, &member, ContextModeV1::Personal, 3).is_err());
}

// Neither a shared key nor an empty OIDC subject is a named human principal.
#[test]
fn human_membership_rejects_legacy_control_and_invalid_oidc_identity() {
    let legacy = PrincipalRefV1::LegacyControl {
        credential_id: "legacy-key-a".into(),
        role: LegacyControlRoleV1::Runner,
    };
    assert!(membership(legacy).validate().is_err());
    let oidc = PrincipalRefV1::HumanOidc {
        issuer: "https://identity.example.test/realms/a".into(),
        subject: String::new(),
    };
    assert!(membership(oidc).validate().is_err());
    let a = PrincipalRefV1::HumanOidc {
        issuer: "https://identity.example.test/realms/a".into(),
        subject: "same-subject".into(),
    };
    let b = PrincipalRefV1::HumanOidc {
        issuer: "https://identity.example.test/realms/b".into(),
        subject: "same-subject".into(),
    };
    assert_ne!(a, b);
}

// Duplicate sharing entries must be rejected instead of combined ambiguously.
#[test]
fn resource_grant_rejects_ambiguous_shares_and_disabled_grants() {
    let mut resource = grant();
    resource.shares.push(resource.shares[0].clone());
    assert!(resource.validate().is_err());
    let principal = first();
    let scope = authorize_context(
        &principal,
        &membership(principal.clone()),
        ContextModeV1::Personal,
        3,
    )
    .unwrap();
    resource = grant();
    resource.active = false;
    assert!(!scope.permits_resource(&resource, ResourcePermissionV1::Metadata));
}

// The declared trusted-control actor is never a human principal: no account,
// membership or local credential can bind it, so no authentication path can
// produce it. Its wire form is closed.
#[test]
fn trusted_control_is_a_declared_actor_and_never_a_credential_holder() {
    let installation = uuid::Uuid::from_u128(7);
    for component in [
        TrustedControlComponentV1::Installer,
        TrustedControlComponentV1::SessionLaunch,
    ] {
        let actor = PrincipalRefV1::trusted_control(installation, component);
        actor.validate().unwrap();
        assert!(!actor.is_human());
        let account = HumanAccountV1 {
            version: 1,
            principal: actor.clone(),
            display_name: "Not a person".into(),
            revision: 1,
            active: true,
        };
        assert!(account.validate().is_err());
        // Positive control: the same account with a human principal is valid.
        HumanAccountV1 {
            principal: first(),
            ..account.clone()
        }
        .validate()
        .unwrap();
        let member = membership(actor.clone());
        assert!(member.validate().is_err());
        // The actor cannot authorize a context even over a membership naming it,
        // where a human principal can.
        assert_eq!(
            authorize_context(&actor, &member, ContextModeV1::Personal, 3).err(),
            Some(IdentityFailureV1::IdentityUnavailable)
        );
        authorize_context(&first(), &membership(first()), ContextModeV1::Personal, 3).unwrap();
        let credential = LocalCredentialV1 {
            version: 1,
            credential_id: "a5c7a7b0-4e3c-4a4c-9a35-1f9d2d6f2c11".into(),
            principal: actor.clone(),
            sha256_digest: "a".repeat(64),
            revision: 1,
            active: true,
            expires_at: None,
        };
        assert!(credential.validate().is_err());
        // Positive control: the same credential bound to a local account is valid.
        LocalCredentialV1 {
            principal: first(),
            ..credential.clone()
        }
        .validate()
        .unwrap();
    }
    let wire = serde_json::json!({
        "kind": "trusted_control",
        "installation_id": installation.to_string(),
        "component": "installer",
        "local_uid": 501,
    });
    let decoded: PrincipalRefV1 = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    let mut extra = wire.clone();
    extra["credential_id"] = serde_json::json!("injected");
    assert!(serde_json::from_value::<PrincipalRefV1>(extra).is_err());
    let mut unknown = wire;
    unknown["component"] = serde_json::json!("runner");
    assert!(serde_json::from_value::<PrincipalRefV1>(unknown).is_err());
    let malformed = PrincipalRefV1::TrustedControl {
        installation_id: "not-a-uuid".into(),
        component: TrustedControlComponentV1::Installer,
        local_uid: 0,
    };
    assert!(malformed.validate().is_err());
}

#[test]
fn display_name_and_organization_reject_bidi_and_invisible_format_controls() {
    let forbidden_chars = [
        '\u{061C}', '\u{200B}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}',
        '\u{202D}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        '\u{FEFF}',
    ];
    for ch in forbidden_chars {
        let mut account = HumanAccountV1 {
            version: 1,
            principal: first(),
            display_name: format!("Eve Admin{ch}"),
            revision: 1,
            active: true,
        };
        assert!(
            account.validate().is_err(),
            "display_name must reject U+{:04X}",
            ch as u32
        );
        account.display_name = "Alice Vérifiée — 日本語".into();
        account.validate().unwrap();

        let mut member = membership(first());
        member.organization_scope = format!("org{ch}admin");
        assert!(
            member.validate().is_err(),
            "organization_scope must reject U+{:04X}",
            ch as u32
        );

        let mut resource = grant();
        resource.organization_scope = format!("org{ch}scope");
        assert!(
            resource.validate().is_err(),
            "grant organization_scope must reject U+{:04X}",
            ch as u32
        );
    }
}
