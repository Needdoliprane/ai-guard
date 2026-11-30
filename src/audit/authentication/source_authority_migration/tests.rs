//! Real private SQLite/FS fixtures; no provider or live OIDC registry.
use super::*;
use crate::control_fs::Directory;
use crate::human_authority::{
    HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1, HumanConfigurationFileV1,
    HumanOidcConfigurationV1, HumanStorageProfileV1, SourceStorageBindingV1,
};
use std::{ffi::OsStr, os::unix::fs::PermissionsExt};

fn storage_binding(parent: &Directory, name: &str) -> SourceStorageBindingV1 {
    let (parent_device, parent_inode) = parent.physical_identity().unwrap();
    let (source_device, source_inode) = parent
        .private_entry(OsStr::new(name))
        .unwrap()
        .unwrap()
        .physical_identity();
    SourceStorageBindingV1 {
        parent_path: parent.path().to_owned(),
        file_name: name.into(),
        parent_device,
        parent_inode,
        source_device,
        source_inode,
    }
}
fn policy_and_capacity(
    unscoped_records: u64,
) -> (AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1) {
    let policy = AuthenticationAuditPolicyV1 {
        max_records: 128,
        max_serialized_bytes: 2_000_000,
        approved_clients: vec![ApprovedAuthenticationClientV1 {
            issuer: "https://identity.example.test/realm".into(),
            client_id: "public-client".into(),
        }],
    };
    let plan = AuthenticationCapacityPlanV1 {
        version: 1,
        unscoped: AuthenticationCapacityV1 {
            max_records: unscoped_records,
            max_serialized_bytes: 200_000,
        },
        tenants: vec![AuthenticationTenantCapacityV1 {
            tenant_id: "A".into(),
            capacity: AuthenticationCapacityV1 {
                max_records: 32,
                max_serialized_bytes: 1_000_000,
            },
        }],
    };
    (policy, plan)
}

type PrivateConfigurationFiles =
    Vec<(HumanConfigurationFileKindV1, crate::control_fs::PrivateFile)>;

fn private_configuration(
    configuration: &Directory,
) -> (HumanAuthorityConfigurationV1, PrivateConfigurationFiles) {
    let kinds = [
        HumanConfigurationFileKindV1::ControlConfiguration,
        HumanConfigurationFileKindV1::OidcConfiguration,
        HumanConfigurationFileKindV1::OidcTrustBundle,
    ];
    let mut files = Vec::new();
    let mut descriptors = Vec::new();
    for (index, kind) in kinds.into_iter().enumerate() {
        let name = format!("config-{index}.json");
        files.push((
            kind,
            configuration
                .persistent_create(&name, b"private synthetic configuration")
                .unwrap(),
        ));
        descriptors.push(HumanConfigurationFileV1 {
            kind,
            storage_binding: storage_binding(configuration, &name),
        });
    }
    let configuration = HumanAuthorityConfigurationV1 {
        control_config_revision: 1,
        public_config_digest: "ab".repeat(32),
        oidc: Some(HumanOidcConfigurationV1 {
            public_config_digest: "cd".repeat(32),
            mapping_revision: 1,
        }),
        files: descriptors,
    };
    (configuration, files)
}

// Break: a trusted marker hash hides a divergent materialized authority/floor.
#[test]
fn v5_replay_rejects_marker_projection_and_floor_divergence() {
    let fixture = OwnedFixture::native(8);
    let path = fixture.source.descriptor().storage_binding.path();
    let installation = fixture.source.descriptor().installation_id;
    let policy = fixture.audit.inner.policy.clone();
    drop(fixture.audit);
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE authentication_source_authority SET wall_floor='1970-01-01T00:00:00.000000000Z'",
        [],
    )
    .unwrap();
    db.close().unwrap();
    assert!(
        AuthenticationAudit::open_review_startup(
            &path,
            installation,
            policy,
            Redactor::new(vec![]),
            &fixture.source,
        )
        .is_err()
    );
}

struct OwnedFixture {
    _temporary: tempfile::TempDir,
    owner: crate::human_authority::OwnedHumanSources,
    source: OwnedSourceToken,
    audit: AuthenticationAudit,
}
impl OwnedFixture {
    fn native(unscoped_records: u64) -> Self {
        use crate::human_authority::{
            HumanAuthorityClosureV1, HumanSourcesConfigurationV1, OwnedHumanSources,
        };
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let source_dir = root.persistent_child("source", true).unwrap().unwrap();
        let config_dir = root
            .persistent_child("configuration", true)
            .unwrap()
            .unwrap();
        let installation = Uuid::new_v4();
        let (policy, plan) = policy_and_capacity(unscoped_records);
        let path = source_dir.path().join("authentication.sqlite");
        let fresh = AuthenticationAudit::create_fresh_owned_source(
            &path,
            installation,
            policy.clone(),
            plan,
            Redactor::new(vec![]),
        )
        .unwrap();
        let descriptor = fresh.descriptor().clone();
        let (configuration, files) = private_configuration(&config_dir);
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: installation,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: vec![descriptor.clone()],
            configuration: configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let manifest = root
            .persistent_create("authority.json", &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        let owner = OwnedHumanSources::acquire(
            manifest,
            HumanSourcesConfigurationV1::new(vec![descriptor.clone()], configuration, files)
                .unwrap(),
        )
        .unwrap();
        let source = owner.source_token(descriptor.source_id).unwrap();
        let epoch = owner.try_write_epoch().unwrap();
        let startup = AuthenticationAudit::open_review_startup(
            &path,
            installation,
            policy,
            Redactor::new(vec![]),
            &source,
        )
        .unwrap();
        startup
            .append_incarnation(&epoch, &source, Uuid::new_v4(), 0)
            .unwrap();
        let audit = startup.retain(&epoch, &source).unwrap();
        drop(epoch);
        OwnedFixture {
            _temporary: temporary,
            owner,
            source,
            audit,
        }
    }
}
fn binding() -> AuthenticationSessionBindingV1 {
    AuthenticationSessionBindingV1 {
        session_id: Uuid::new_v4(),
        generation: 1,
        principal: PrincipalRefV1::HumanOidc {
            issuer: "https://identity.example.test/realm".into(),
            subject: "private-fixture".into(),
        },
        issuer: "https://identity.example.test/realm".into(),
        client_id: "public-client".into(),
        kind: OidcSessionKindV1::NativeCli,
        access_fingerprint: AuthenticationTokenFingerprintV1::access_token(
            "synthetic-private-access",
        ),
        refresh_fingerprint: Some(AuthenticationTokenFingerprintV1::refresh_token(
            "synthetic-private-refresh",
        )),
        expires_at_unix_seconds: 4_000_000_000,
    }
}
fn intention(
    b: &AuthenticationSessionBindingV1,
    action: AuthenticationActionV1,
) -> AuthenticationRecordV1 {
    AuthenticationRecordV1 {
        operation_id: Uuid::new_v4(),
        action,
        phase: AuthenticationPhaseV1::Intention,
        issuer: b.issuer.clone(),
        client_id: b.client_id.clone(),
        principal: Some(b.principal.clone()),
        transaction_id: None,
        session_id: Some(b.session_id),
        causal: None,
    }
}
fn result(
    record: &AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    principal: PrincipalRefV1,
    outcome: AuthenticationOutcomeV1,
    reason: AuthenticationReasonV1,
) -> AuthenticationRecordV1 {
    AuthenticationRecordV1 {
        phase: AuthenticationPhaseV1::Result { outcome, reason },
        causal: Some(receipt),
        principal: Some(principal),
        ..record.clone()
    }
}
fn admit_owned(
    f: &OwnedFixture,
    epoch: &HumanSourcesWriteEpoch,
    b: &AuthenticationSessionBindingV1,
) {
    let record = AuthenticationRecordV1 {
        principal: None,
        ..intention(b, AuthenticationActionV1::SessionAdmission)
    };
    let candidates = AuthenticationTenantCandidatesV1::from_verified_memberships(
        b.principal.clone(),
        vec!["A".into()],
    )
    .unwrap();
    let pending = f
        .audit
        .begin_verified_initial_with_candidates_owned(
            epoch,
            &f.source,
            record.clone(),
            b.principal.clone(),
            b.access_fingerprint,
            candidates,
        )
        .unwrap();
    f.audit
        .admit_session_owned(
            epoch,
            &f.source,
            result(
                &record,
                pending.receipt,
                b.principal.clone(),
                AuthenticationOutcomeV1::Succeeded,
                AuthenticationReasonV1::Verified,
            ),
            b.clone(),
        )
        .unwrap();
}
// Break: accepting a foreign epoch/source or permitting a reader to mutate.
#[test]
fn v5_requires_exact_source_epoch_and_current_incarnation() {
    let f = OwnedFixture::native(8);
    let foreign = OwnedFixture::native(8);
    let reader = f.owner.try_read_epoch().unwrap();
    let access = AuthenticationSourceAccess::read(&reader, &f.source).unwrap();
    assert_eq!(f.audit.format_version_owned(&access).unwrap(), 5);
    let wrong = foreign.owner.try_read_epoch().unwrap();
    assert!(AuthenticationSourceAccess::read(&wrong, &f.source).is_err());
    let foreign_access = AuthenticationSourceAccess::read(&wrong, &foreign.source).unwrap();
    assert!(f.audit.verify_owned(&foreign_access).is_err());
    assert!(access.check(true).is_err());
    assert!(
        f.audit.verify_owned(&access).is_ok(),
        "foreign access must not latch the healthy source"
    );
    drop(access);
    drop(reader);
    let epoch = f.owner.try_write_epoch().unwrap();
    let b = binding();
    admit_owned(&f, &epoch, &b);
    let access = AuthenticationSourceAccess::write(&epoch, &f.source).unwrap();
    assert_eq!(
        f.audit
            .session_current_owned(&access, b.session_id)
            .unwrap()
            .unwrap()
            .binding,
        b
    );
    assert!(
        f.audit.verify().is_err(),
        "active modern handles still reject the legacy API"
    );
    assert!(f.audit.verify_owned(&access).is_ok());
}
// Break: spending/dropping the independent native logout or refresh terminal promise.
#[test]
fn v5_native_logout_and_refresh_keep_existing_capacity_contract() {
    let f = OwnedFixture::native(8);
    let epoch = f.owner.try_write_epoch().unwrap();
    let b = binding();
    admit_owned(&f, &epoch, &b);
    let refresh = intention(&b, AuthenticationActionV1::Refresh);
    let pending = f
        .audit
        .refresh_pending_owned(
            &epoch,
            &f.source,
            refresh.clone(),
            b.generation,
            b.access_fingerprint,
        )
        .unwrap();
    let logout = intention(&b, AuthenticationActionV1::Logout);
    let logout_receipt = f
        .audit
        .begin_native_logout_during_refresh_owned(
            &epoch,
            &f.source,
            logout.clone(),
            b.clone(),
            refresh.operation_id,
            pending.receipt.clone(),
        )
        .unwrap();
    let closed = f
        .audit
        .close_session_owned(
            &epoch,
            &f.source,
            result(
                &refresh,
                pending.receipt.clone(),
                b.principal.clone(),
                AuthenticationOutcomeV1::Failed,
                AuthenticationReasonV1::ProviderUnavailable,
            ),
            b.generation,
            b.access_fingerprint,
        )
        .unwrap();
    let end = f
        .audit
        .record_native_logout_after_refresh_closed_owned(
            &epoch,
            &f.source,
            result(
                &logout,
                logout_receipt.clone(),
                b.principal.clone(),
                AuthenticationOutcomeV1::Succeeded,
                AuthenticationReasonV1::UserRequested,
            ),
            b.clone(),
            refresh.operation_id,
            pending.receipt.clone(),
            closed.clone(),
        )
        .unwrap();
    assert_eq!(
        f.audit
            .record_native_logout_after_refresh_closed_owned(
                &epoch,
                &f.source,
                result(
                    &logout,
                    logout_receipt,
                    b.principal.clone(),
                    AuthenticationOutcomeV1::Succeeded,
                    AuthenticationReasonV1::UserRequested
                ),
                b.clone(),
                refresh.operation_id,
                pending.receipt,
                closed
            )
            .unwrap(),
        end
    );
    let access = AuthenticationSourceAccess::write(&epoch, &f.source).unwrap();
    assert!(matches!(
        f.audit
            .session_current_owned(&access, b.session_id)
            .unwrap()
            .unwrap()
            .state,
        AuthenticationSessionStateV1::Closed { .. }
    ));
    assert_eq!(
        f.audit
            .capacity_plan_owned(&access)
            .unwrap()
            .unwrap()
            .unscoped
            .max_records,
        8
    );
}
// Break: returning an ACK after the epoch expires, or losing a known committed floor.
#[test]
fn v5_commit_floor_survives_late_ack_refusal() {
    let f = OwnedFixture::native(8);
    let epoch = f.owner.try_write_epoch().unwrap();
    let b = binding();
    let record = AuthenticationRecordV1 {
        principal: None,
        ..intention(&b, AuthenticationActionV1::SessionAdmission)
    };
    let before = f.audit.inner.state.lock().unwrap().floor.clone();
    *f.audit.inner.postcommit_hook.lock().unwrap() =
        Some(Box::new(|| std::thread::sleep(Duration::from_millis(2100))));
    let candidates = AuthenticationTenantCandidatesV1::from_verified_memberships(
        b.principal.clone(),
        vec!["A".into()],
    )
    .unwrap();
    let error = f
        .audit
        .begin_verified_initial_with_candidates_owned(
            &epoch,
            &f.source,
            record.clone(),
            b.principal.clone(),
            b.access_fingerprint,
            candidates,
        )
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<crate::human_authority::HumanAuthorityFailure>(),
        Some(&crate::human_authority::HumanAuthorityFailure::EpochExpired)
    );
    let committed = f.audit.inner.state.lock().unwrap().floor.clone();
    assert_eq!(committed.sequence, before.sequence + 1);
    drop(epoch);
    let epoch = f.owner.try_write_epoch().unwrap();
    let candidates = AuthenticationTenantCandidatesV1::from_verified_memberships(
        b.principal.clone(),
        vec!["A".into()],
    )
    .unwrap();
    let retry = f
        .audit
        .begin_verified_initial_with_candidates_owned(
            &epoch,
            &f.source,
            record,
            b.principal,
            b.access_fingerprint,
            candidates,
        )
        .unwrap();
    assert!(!retry.inserted);
    assert_eq!(retry.receipt, committed);
}

// Break: an owner restart treats the previous process's incarnation as current.
#[test]
fn new_owner_requires_real_new_incarnation_before_retention() {
    use crate::human_authority::{HumanSourcesConfigurationV1, OwnedHumanSources};
    let fixture = OwnedFixture::native(8);
    let closure = fixture.source.closure().clone();
    let path = closure.sources[0].storage_binding.path();
    let installation = closure.installation_id;
    let policy = fixture.audit.inner.policy.clone();
    let root = Directory::open_existing(fixture._temporary.path()).unwrap();
    let manifest = root
        .persistent_read("authority.json", 512 * 1024, &[])
        .unwrap()
        .unwrap();
    let files = closure
        .configuration
        .files
        .iter()
        .map(|descriptor| {
            let parent = Directory::open_existing(&descriptor.storage_binding.parent_path).unwrap();
            (
                descriptor.kind,
                parent
                    .persistent_read(&descriptor.storage_binding.file_name, 1_048_576, &[])
                    .unwrap()
                    .unwrap(),
            )
        })
        .collect();
    let actual = HumanSourcesConfigurationV1::new(
        closure.sources.clone(),
        closure.configuration.clone(),
        files,
    )
    .unwrap();
    drop(fixture.audit);
    drop(fixture.source);
    drop(fixture.owner);
    let owner = OwnedHumanSources::acquire(manifest, actual).unwrap();
    let source = owner.source_token(closure.sources[0].source_id).unwrap();
    let epoch = owner.try_write_epoch().unwrap();
    let startup = AuthenticationAudit::open_review_startup(
        &path,
        installation,
        policy.clone(),
        Redactor::new(vec![]),
        &source,
    )
    .unwrap();
    assert!(startup.retain(&epoch, &source).is_err());
    // A mere non-current incarnation is a refused access, not a source latch.
    let startup = AuthenticationAudit::open_review_startup(
        &path,
        installation,
        policy,
        Redactor::new(vec![]),
        &source,
    )
    .unwrap();
    // A restart reads the real predecessor revision, without treating its
    // previous owner incarnation as current execution authority.
    assert_eq!(
        startup
            .current_incarnation_revision(&epoch, &source)
            .unwrap(),
        1
    );
    let operation = Uuid::new_v4();
    let receipt = startup
        .append_incarnation(&epoch, &source, operation, 1)
        .unwrap();
    assert_eq!(
        startup
            .append_incarnation(&epoch, &source, operation, 1)
            .unwrap(),
        receipt
    );
    assert_eq!(
        startup
            .current_incarnation_revision(&epoch, &source)
            .unwrap(),
        2
    );
    let audit = startup.retain(&epoch, &source).unwrap();
    let access = AuthenticationSourceAccess::write(&epoch, &source).unwrap();
    assert_eq!(audit.verify_owned(&access).unwrap().head, receipt);
    assert!(
        audit
            .session_current_owned(&access, Uuid::new_v4())
            .unwrap()
            .is_none()
    );
}

// Break: using raw SQLite version5 as though it were the logical generation5.
#[test]
fn v5_rejects_raw_generation_as_sqlite_user_version() {
    let fixture = OwnedFixture::native(8);
    let path = fixture.source.descriptor().storage_binding.path();
    let installation = fixture.source.descriptor().installation_id;
    let policy = fixture.audit.inner.policy.clone();
    drop(fixture.audit);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", 5).unwrap();
    db.close().unwrap();
    assert!(
        AuthenticationAudit::open_review_startup(
            &path,
            installation,
            policy,
            Redactor::new(vec![]),
            &fixture.source,
        )
        .is_err()
    );
}

#[path = "tests/review_regressions.rs"]
mod review_regressions;

#[path = "tests/fresh_genesis.rs"]
mod fresh_genesis;

#[path = "tests/frame.rs"]
mod frame;
