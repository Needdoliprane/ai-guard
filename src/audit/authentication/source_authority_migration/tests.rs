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
        Self::native_with(policy_and_capacity(unscoped_records))
    }
    fn native_with(
        (policy, plan): (AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1),
    ) -> Self {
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
    *f.audit.inner.postcommit_hook.lock().unwrap() = Some(Box::new(|| {
        std::thread::sleep(crate::human_authority::MAX_EPOCH_TIME + Duration::from_millis(200))
    }));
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

type CasAuditRows = Vec<(i64, String, String, String, String)>;

fn cas_audit_rows(db: &rusqlite::Connection, sql: &str) -> CasAuditRows {
    let mut statement = db.prepare(sql).unwrap();
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[derive(Debug, PartialEq, Eq)]
struct AuthCasObservation {
    projection: String,
    projection_hash: String,
    wall_floor: String,
    audit: CasAuditRows,
    quota: (i64, i64),
}

fn observe_auth_cas(db: &rusqlite::Connection) -> AuthCasObservation {
    let (projection, projection_hash, wall_floor) = db
        .query_row(
            "SELECT snapshot_json,snapshot_hash,wall_floor FROM authentication_source_authority WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let audit = cas_audit_rows(
        db,
        "SELECT seq,received_at,prev_hash,hash,payload FROM authentication_entries ORDER BY seq",
    );
    let quota = db
        .query_row(
            "SELECT records,bytes FROM authentication_quota WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    AuthCasObservation {
        projection,
        projection_hash,
        wall_floor,
        audit,
        quota,
    }
}

fn assert_cas_projection_current(
    projection: &str,
    owner: &crate::human_authority::OwnedHumanSources,
    revision: u64,
) {
    let snapshot: serde_json::Value = serde_json::from_str(projection).unwrap();
    assert_eq!(
        snapshot["incarnation"][0]["owner_incarnation"],
        serde_json::json!(owner.incarnation())
    );
    assert_eq!(
        snapshot["incarnation"][0]["revision"],
        serde_json::json!(revision)
    );
}

#[tokio::test]
async fn auth5_startup_stale_cas_refuses_without_changing_revision_head_incarnation_or_floor() {
    use crate::human_authority::{
        HumanAuthorityClosureV1, HumanSourceKindV1, OwnedHumanSources,
        native_fixture::NativeFixture, startup::HumanOwnedSourceOptions,
    };
    let fixture = NativeFixture::new_owned();
    let mut request = fixture.owned_request();
    let descriptor = HumanAuthorityClosureV1::from_bytes(request.manifest.bytes())
        .unwrap()
        .sources
        .into_iter()
        .find(|source| source.kind == HumanSourceKindV1::AuthenticationLedger)
        .unwrap();
    assert_eq!(descriptor.required_format, 5);
    let HumanOwnedSourceOptions::AuthenticationLedger {
        redactor,
        policy,
        capacity_plan,
    } = request.sources.remove(&descriptor.source_id).unwrap()
    else {
        panic!("authentication fixture option required")
    };
    let owner = OwnedHumanSources::acquire(request.manifest, request.configuration).unwrap();
    let source = owner.source_token(descriptor.source_id).unwrap();
    let startup = AuthenticationAudit::open_review_startup(
        &descriptor.storage_binding.path(),
        descriptor.installation_id,
        policy,
        redactor,
        &source,
    )
    .unwrap();
    startup.require_capacity_plan(&capacity_plan).unwrap();
    let observer = rusqlite::Connection::open_with_flags(
        descriptor.storage_binding.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let predecessor = {
        let epoch = owner.try_write_epoch().unwrap();
        startup
            .current_incarnation_revision(&epoch, &source)
            .unwrap()
    };
    let accepted = {
        let epoch = owner.try_write_epoch().unwrap();
        startup
            .append_incarnation(&epoch, &source, Uuid::new_v4(), predecessor)
            .unwrap()
    };
    let current = predecessor.checked_add(1).unwrap();
    let before = observe_auth_cas(&observer);
    let floor = startup.durable_wall_floor().unwrap();
    assert_eq!(
        (
            u64::try_from(before.audit.last().unwrap().0).unwrap(),
            before.audit.last().unwrap().3.as_str()
        ),
        (accepted.sequence, accepted.hash.as_str())
    );
    assert_cas_projection_current(&before.projection, &owner, current);
    let stale_operation = Uuid::new_v4();
    {
        let epoch = owner.try_write_epoch().unwrap();
        epoch.validate_source(&source).unwrap();
        assert_eq!(
            startup
                .current_incarnation_revision(&epoch, &source)
                .unwrap(),
            current
        );
        let refusal = startup
            .append_incarnation(&epoch, &source, stale_operation, predecessor)
            .unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "authentication source authority differs from durable source"
        );
        assert!(
            refusal
                .downcast_ref::<crate::human_authority::HumanAuthorityFailure>()
                .is_none()
        );
        epoch.validate_source(&source).unwrap();
    }
    assert_eq!(observe_auth_cas(&observer), before);
    assert_eq!(startup.durable_wall_floor().unwrap(), floor);
    {
        let epoch = owner.try_write_epoch().unwrap();
        assert_eq!(
            startup
                .current_incarnation_revision(&epoch, &source)
                .unwrap(),
            current
        );
        let corrected = startup
            .append_incarnation(&epoch, &source, stale_operation, current)
            .unwrap();
        assert!(corrected.sequence > accepted.sequence);
        assert_eq!(
            startup
                .current_incarnation_revision(&epoch, &source)
                .unwrap(),
            current + 1
        );
    }
    drop(startup);
    drop(observer);
    owner.begin_close();
    owner.drain().await.unwrap();
}

// CLD-088: one realm account without membership retries verified admissions,
// each ending rejected, until unscoped refuses one for capacity.
fn flood_non_member(f: &OwnedFixture) -> usize {
    for attempts in 0..1_000 {
        let epoch = f.owner.try_write_epoch().unwrap();
        let b = AuthenticationSessionBindingV1 {
            session_id: Uuid::new_v4(),
            access_fingerprint: AuthenticationTokenFingerprintV1::access_token(&format!(
                "synthetic-non-member-{attempts}"
            )),
            ..binding()
        };
        let initial = AuthenticationRecordV1 {
            principal: None,
            ..intention(&b, AuthenticationActionV1::SessionAdmission)
        };
        let candidates = AuthenticationTenantCandidatesV1::from_verified_memberships(
            b.principal.clone(),
            vec![],
        )
        .unwrap();
        let pending = match f.audit.begin_verified_initial_with_candidates_owned(
            &epoch,
            &f.source,
            initial.clone(),
            b.principal.clone(),
            b.access_fingerprint,
            candidates,
        ) {
            Ok(pending) => pending,
            Err(error) => {
                assert_eq!(
                    error.downcast_ref::<AuthenticationAuditFailureV1>(),
                    Some(&AuthenticationAuditFailureV1::Capacity),
                    "attempt {attempts} refused by {error:#}"
                );
                return attempts;
            }
        };
        f.audit
            .append_typed_owned(
                &epoch,
                &f.source,
                result(
                    &initial,
                    pending.receipt,
                    b.principal,
                    AuthenticationOutcomeV1::Rejected,
                    AuthenticationReasonV1::NoMembership,
                ),
            )
            .unwrap();
    }
    panic!("the unscoped part never refused an attempt");
}

// Appends startup incarnations until the ledger refuses one for capacity.
fn count_startups(f: OwnedFixture) -> u64 {
    let path = f.source.descriptor().storage_binding.path();
    let installation = f.source.descriptor().installation_id;
    let policy = f.audit.inner.policy.clone();
    drop(f.audit);
    let startup = AuthenticationAudit::open_review_startup(
        &path,
        installation,
        policy,
        Redactor::new(vec![]),
        &f.source,
    )
    .unwrap();
    let mut startups = 0;
    loop {
        let epoch = f.owner.try_write_epoch().unwrap();
        if let Err(error) =
            startup.append_incarnation(&epoch, &f.source, Uuid::new_v4(), startups + 1)
        {
            assert_eq!(
                error.downcast_ref::<AuthenticationAuditFailureV1>(),
                Some(&AuthenticationAuditFailureV1::Capacity),
                "startup {startups} refused by {error:#}"
            );
            return startups;
        }
        startups += 1;
    }
}

#[test]
fn non_member_flood_cannot_spend_the_startup_incarnation_half() {
    let fixture = OwnedFixture::native(16);
    let attempts = flood_non_member(&fixture);
    let startups = count_startups(fixture);
    assert!(
        startups >= 16 / 2,
        "{attempts} non-member attempts left {startups} startups"
    );
}

// Same guarantee when serialized bytes, not records, bind the unscoped part.
#[test]
fn non_member_flood_cannot_spend_the_startup_byte_half() {
    let byte_bound = || {
        let (mut policy, mut plan) = policy_and_capacity(10_000);
        policy.max_records += 10_000;
        plan.unscoped.max_serialized_bytes = 120_000;
        OwnedFixture::native_with((policy, plan))
    };
    let unflooded = count_startups(byte_bound());
    let fixture = byte_bound();
    let attempts = flood_non_member(&fixture);
    let startups = count_startups(fixture);
    assert!(
        startups * 2 >= unflooded,
        "{attempts} byte-bound attempts left {startups} of {unflooded} startups"
    );
}

// Break: charging an authority incarnation consumes the already-promised unscoped terminal slot.
#[test]
fn authority_charge_preserves_existing_unscoped_terminal_promise() {
    use crate::human_authority::{HumanSourcesConfigurationV1, OwnedHumanSources};

    // Unscoped capacity = 8: 1 native anchor + 1 rev-1 incarnation + 1 unscoped initial
    // + 1 reserved terminal promise fill the half an attempt may use; four more
    // startups then leave zero spare slots for another incarnation.
    let fixture = OwnedFixture::native(8);
    let path = fixture.source.descriptor().storage_binding.path();
    let installation = fixture.source.descriptor().installation_id;
    let policy = fixture.audit.inner.policy.clone();
    let b = binding();
    let initial = AuthenticationRecordV1 {
        principal: None,
        ..intention(&b, AuthenticationActionV1::SessionAdmission)
    };
    let candidates =
        AuthenticationTenantCandidatesV1::from_verified_memberships(b.principal.clone(), vec![])
            .unwrap();
    let epoch = fixture.owner.try_write_epoch().unwrap();
    let pending = fixture
        .audit
        .begin_verified_initial_with_candidates_owned(
            &epoch,
            &fixture.source,
            initial.clone(),
            b.principal.clone(),
            b.access_fingerprint,
            candidates,
        )
        .unwrap();
    drop(fixture.audit);

    let startup = AuthenticationAudit::open_review_startup(
        &path,
        installation,
        policy.clone(),
        Redactor::new(vec![]),
        &fixture.source,
    )
    .unwrap();
    for revision in 1..5 {
        startup
            .append_incarnation(&epoch, &fixture.source, Uuid::new_v4(), revision)
            .unwrap();
    }
    let access = AuthenticationSourceAccess::write(&epoch, &fixture.source).unwrap();
    let before = startup
        .retain(&epoch, &fixture.source)
        .unwrap()
        .verify_owned(&access)
        .unwrap();

    let startup = AuthenticationAudit::open_review_startup(
        &path,
        installation,
        policy,
        Redactor::new(vec![]),
        &fixture.source,
    )
    .unwrap();
    let error = startup
        .append_incarnation(&epoch, &fixture.source, Uuid::new_v4(), 5)
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<AuthenticationAuditFailureV1>(),
        Some(&AuthenticationAuditFailureV1::Capacity)
    );
    let audit = startup.retain(&epoch, &fixture.source).unwrap();
    let access = AuthenticationSourceAccess::write(&epoch, &fixture.source).unwrap();
    assert_eq!(audit.verify_owned(&access).unwrap(), before);
    audit
        .append_typed_owned(
            &epoch,
            &fixture.source,
            result(
                &initial,
                pending.receipt,
                b.principal,
                AuthenticationOutcomeV1::Rejected,
                AuthenticationReasonV1::NoMembership,
            ),
        )
        .unwrap();
    let access = AuthenticationSourceAccess::write(&epoch, &fixture.source).unwrap();
    assert_eq!(
        audit.verify_owned(&access).unwrap().records,
        before.records + 1
    );
    assert_eq!(audit.format_version_owned(&access).unwrap(), 5);
    drop(epoch);
    drop(audit);

    // Reopening under a brand-new owner while an unscoped terminal promise is pending
    // must likewise refuse append_incarnation with Capacity without mutating SQLite.
    let reopen_fixture = OwnedFixture::native(8);
    let closure = reopen_fixture.source.closure().clone();
    let reopen_path = closure.sources[0].storage_binding.path();
    let reopen_installation = closure.installation_id;
    let reopen_policy = reopen_fixture.audit.inner.policy.clone();
    let b2 = binding();
    let initial2 = AuthenticationRecordV1 {
        principal: None,
        ..intention(&b2, AuthenticationActionV1::SessionAdmission)
    };
    let candidates2 =
        AuthenticationTenantCandidatesV1::from_verified_memberships(b2.principal.clone(), vec![])
            .unwrap();
    {
        let epoch2 = reopen_fixture.owner.try_write_epoch().unwrap();
        reopen_fixture
            .audit
            .begin_verified_initial_with_candidates_owned(
                &epoch2,
                &reopen_fixture.source,
                initial2,
                b2.principal,
                b2.access_fingerprint,
                candidates2,
            )
            .unwrap();
        drop(reopen_fixture.audit);
        let startup = AuthenticationAudit::open_review_startup(
            &reopen_path,
            reopen_installation,
            reopen_policy.clone(),
            Redactor::new(vec![]),
            &reopen_fixture.source,
        )
        .unwrap();
        for revision in 1..5 {
            startup
                .append_incarnation(&epoch2, &reopen_fixture.source, Uuid::new_v4(), revision)
                .unwrap();
        }
    }
    let observer = rusqlite::Connection::open_with_flags(
        &reopen_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .unwrap();
    let before_reopen = observe_auth_cas(&observer);
    let root = Directory::open_existing(reopen_fixture._temporary.path()).unwrap();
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
    drop(reopen_fixture.source);
    drop(reopen_fixture.owner);
    let new_owner = OwnedHumanSources::acquire(manifest, actual).unwrap();
    let new_source = new_owner
        .source_token(closure.sources[0].source_id)
        .unwrap();
    let new_epoch = new_owner.try_write_epoch().unwrap();
    let new_startup = AuthenticationAudit::open_review_startup(
        &reopen_path,
        reopen_installation,
        reopen_policy,
        Redactor::new(vec![]),
        &new_source,
    )
    .unwrap();
    let reopen_err = new_startup
        .append_incarnation(&new_epoch, &new_source, Uuid::new_v4(), 5)
        .unwrap_err();
    assert_eq!(
        reopen_err.downcast_ref::<AuthenticationAuditFailureV1>(),
        Some(&AuthenticationAuditFailureV1::Capacity)
    );
    assert_eq!(observe_auth_cas(&observer), before_reopen);
}

#[path = "tests/review_regressions.rs"]
mod review_regressions;

#[path = "tests/fresh_genesis.rs"]
mod fresh_genesis;

#[path = "tests/frame.rs"]
mod frame;
