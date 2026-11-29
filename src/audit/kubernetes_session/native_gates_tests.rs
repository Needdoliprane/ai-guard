//! G11 Source17 (29 November 2026): the Kubernetes V2 session capabilities
//! of a fresh native Store15, after the B1, C1 and D1 decisions.
//!
//! The native V1 catalog carries the V2 reservation family and, since D1,
//! the effect ledger family (four tables and their genesis bound to the
//! Store's first receipt). The owned grant admits exactly one authority, a
//! Kubernetes one included (B1). The session entries admit the native format
//! only through the owned scope (C1): the unscoped schema gate still refuses
//! it, the unscoped transaction refuses an owned source and the Legacy effect
//! maintenance refuses it too, each without trace. A reopen of the same file
//! appends only the owned startup's own incarnation record.
//!
//! This oracle describes the source; it qualifies no session, cluster or
//! runtime.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, HumanSourceAccess, WorkloadAuditPolicyV1,
        fresh_tenant::FreshTenantProfile, review_authority::ReviewAuthorityFailure,
    },
    broker_registry::{BrokerAuthorityV1, BrokerGrantMutationV1, BrokerRegistryFailureV1},
    control_fs::{Directory, PrivateFile},
    human_authority::{
        HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
        HumanConfigurationFileV1, HumanSourceDescriptorV1, HumanSourcesConfigurationV1,
        HumanStorageProfileV1,
        startup::{
            HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
            observe_human_storage_binding,
        },
    },
    redaction::Redactor,
};
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};
use uuid::Uuid;

const MAX_EVENTS: u64 = 10_000;
pub(in crate::audit) const TENANT: &str = "A";

pub(in crate::audit) struct Native {
    _temporary: tempfile::TempDir,
    pub(in crate::audit) directory: Directory,
    pub(in crate::audit) descriptor: HumanSourceDescriptorV1,
    pub(in crate::audit) descriptors: Vec<HumanSourceDescriptorV1>,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    manifest: PrivateFile,
    closure: HumanAuthorityClosureV1,
    /// The E2 limits of each Store16 source; empty for Store15.
    limits: BTreeMap<Uuid, crate::control::egress_flow::Source16EgressLimitsV1>,
}

/// The tenant E2 limits of the Store16 profile variant.
pub(in crate::audit) const STORE16_LIMITS: crate::control::egress_flow::Source16EgressLimitsV1 =
    crate::control::egress_flow::Source16EgressLimitsV1 {
        max_open_flows: 1,
        max_retained_flows: 2,
    };

impl Native {
    /// A new private directory, a fresh native Store15 for tenant A and the
    /// one-source manifest of its installation.
    pub(in crate::audit) fn create() -> anyhow::Result<Self> {
        Self::create_many(&[TENANT])
    }

    /// One installation with a fresh native Store15 per tenant, in order.
    pub(in crate::audit) fn create_many(tenants: &[&str]) -> anyhow::Result<Self> {
        Self::create_profile(tenants, FreshTenantProfile::Store15)
    }

    /// The same installation with a fresh native Store16 per tenant: the
    /// Store15 catalog plus the tenant E2 limits (G05 store16-open).
    pub(in crate::audit) fn create_store16(tenants: &[&str]) -> anyhow::Result<Self> {
        Self::create_profile(tenants, FreshTenantProfile::Store16(STORE16_LIMITS))
    }

    fn create_profile(tenants: &[&str], profile: FreshTenantProfile) -> anyhow::Result<Self> {
        let format = match profile {
            FreshTenantProfile::Store15 => 15,
            FreshTenantProfile::Store16(_) => 16,
        };
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
        let directory = Directory::open_existing(temporary.path())?;
        let installation = Uuid::new_v4();
        let mut descriptors = Vec::new();
        let mut limits = BTreeMap::new();
        for tenant in tenants {
            let descriptor = Store::create_fresh_owned_tenant_with_profile(
                &directory.path().join(format!("{tenant}.sqlite")),
                tenant,
                installation,
                Redactor::new(vec![]),
                MAX_EVENTS,
                AuditCapacityPolicyV1::resolved(MAX_EVENTS),
                profile,
            )?;
            assert_eq!(descriptor.required_format, format);
            if let FreshTenantProfile::Store16(selected) = profile {
                limits.insert(descriptor.source_id, selected);
            }
            descriptors.push(descriptor);
        }
        let descriptor = descriptors[0].clone();
        let files = vec![
            (
                HumanConfigurationFileKindV1::ControlConfiguration,
                directory.persistent_create("control.json", b"synthetic control")?,
            ),
            (
                HumanConfigurationFileKindV1::TechnicalCredentials,
                directory
                    .persistent_create("technical.json", b"synthetic technical configuration")?,
            ),
        ];
        let bindings = files
            .iter()
            .map(|(kind, file)| {
                Ok(HumanConfigurationFileV1 {
                    kind: *kind,
                    storage_binding: observe_human_storage_binding(file.path())?,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: descriptor.installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: descriptors.clone(),
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc: None,
                files: bindings,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        // The closure lists its sources in ascending identifier order, as
        // native setup publishes them; `descriptors` keeps the tenant order.
        closure.sources.sort_by_key(|source| source.source_id);
        closure.closure_digest = closure.compute_digest()?;
        let manifest =
            directory.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            _temporary: temporary,
            directory,
            descriptor,
            descriptors,
            files,
            manifest,
            closure,
            limits,
        })
    }

    /// Before a reopen, every Store16 of the union has no SQLite companion
    /// left, so a refused reopen comes from the startup and never from a
    /// connection or bundle still held by the test.
    pub(in crate::audit) fn assert_cold(&self) {
        for descriptor in &self.descriptors {
            if descriptor.required_format != 16 {
                continue;
            }
            for suffix in ["-journal", "-wal", "-shm"] {
                let mut name = descriptor.storage_binding.path().into_os_string();
                name.push(suffix);
                // No entry of that name at all, a dangling link included.
                assert!(
                    matches!(
                        std::fs::symlink_metadata(&name),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    ),
                    "a SQLite companion {suffix} remains before the reopen"
                );
            }
        }
    }

    /// The real owned startup of the native file, as the gateway opens it:
    /// a Store16 union goes through its cold preflight with its tenant limits.
    pub(in crate::audit) fn open(&self) -> anyhow::Result<HumanOwnedStartupBundle> {
        let options = || {
            let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
            HumanOwnedSourceOptions::TenantStore {
                redactor: Redactor::new(vec![]),
                max_events: MAX_EVENTS,
                workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
                capacity,
                retention: Default::default(),
            }
        };
        let request = HumanOwnedStartupRequest {
            manifest: self.manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                self.closure.sources.clone(),
                self.closure.configuration.clone(),
                self.files.clone(),
            )?,
            sources: self
                .descriptors
                .iter()
                .map(|descriptor| (descriptor.source_id, options()))
                .collect(),
        };
        // Without limits this is exactly `open_native_sqlite`.
        HumanOwnedStartupBundle::open_native_sqlite_with_limits(request, &self.limits)
    }
}

/// Count, head and physical format of the store, plus the presence of the
/// two Kubernetes session families, all read in one scoped transaction.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    events: i64,
    head: (i64, String),
    format: i64,
    effect_ledger: bool,
    effect_tables: i64,
}

fn observe(bundle: &HumanOwnedStartupBundle, source: Uuid) -> anyhow::Result<Observed> {
    let token = bundle.owner.source_token(source)?;
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    bundle.stores[&source].with_modern_read(&access, |tx| {
        Ok(Observed {
            events: tx.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?,
            head: audit_head(tx)?,
            format: tx.pragma_query_value(None, "user_version", |row| row.get(0))?,
            effect_ledger: super::effects::enabled(tx)?,
            effect_tables: tx.query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN
                 ('kubernetes_session_effect_meta','kubernetes_session_effects',
                  'kubernetes_session_claims','kubernetes_session_effect_states')",
                [],
                |row| row.get(0),
            )?,
        })
    })
}

/// Kind and previous hash of every event after `seq`, in order.
fn appended_after(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    seq: i64,
) -> anyhow::Result<Vec<(String, String)>> {
    let token = bundle.owner.source_token(source)?;
    let epoch = bundle.owner.try_read_epoch()?;
    let access = HumanSourceAccess::read(&epoch, &token)?;
    bundle.stores[&source].with_modern_read(&access, |tx| {
        let mut statement =
            tx.prepare("SELECT kind,prev_hash FROM events WHERE seq>?1 ORDER BY seq")?;
        let rows = statement
            .query_map([seq], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
}

fn grant(kind: BrokerRuntimeKindV1) -> BrokerGrantMutationV1 {
    BrokerGrantMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        broker_id: Uuid::new_v4().to_string(),
        expected_revision: None,
        credential_id: Uuid::new_v4().to_string(),
        incarnation_id: Uuid::new_v4().to_string(),
        authorities: vec![BrokerAuthorityV1 {
            authority_id: "g11-native-gate-authority".into(),
            runtime_kind: kind,
        }],
        lease_seconds: 30,
        not_after: "2100-01-01T00:00:00.000Z".into(),
    }
}

fn owned_grant(
    bundle: &HumanOwnedStartupBundle,
    source: Uuid,
    mutation: &BrokerGrantMutationV1,
) -> anyhow::Result<()> {
    let token = bundle.owner.source_token(source)?;
    let epoch = bundle.owner.try_write_epoch()?;
    bundle.stores[&source]
        .owned_broker_grant(&epoch, &token, mutation)
        .map(|_| ())
}

#[test]
fn fresh_native_store15_carries_the_kubernetes_v2_capabilities_only_through_the_owned_scope()
-> anyhow::Result<()> {
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let initial = observe(&bundle, source)?;
    assert_eq!(initial.format, 15);
    assert!(initial.effect_ledger, "D1: native effect genesis");
    assert_eq!(initial.effect_tables, 4, "D1: the four effect tables");

    // C1. Both families are installed natively; only the owned gate admits
    // them, the unscoped gate keeps the Legacy formats.
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        bundle.stores[&source].with_modern_read(&access, |tx| {
            let (seq, hash) = migration::genesis(tx, TENANT)?;
            assert!(seq > 1 && hash.len() == 64);
            super::effects::validate(tx)?;
            owned::require_owned_schema(tx)?;
            let refused = require_schema(tx).expect_err("unscoped gate admitted Store15");
            assert!(
                matches!(
                    refused.downcast_ref::<Failure>(),
                    Some(Failure::MigrationRequired)
                ),
                "{refused:#}"
            );
            require_replay_schema(tx)?;
            Ok(())
        })?;
    }

    // An unscoped transaction refuses the owned source before any work.
    {
        let store = &bundle.stores[&source];
        let mut db = store
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        match store.begin_checked(&mut db) {
            Ok(_) => panic!("an owned Store15 opened an unscoped transaction"),
            Err(refused) => assert!(
                matches!(
                    refused.downcast_ref::<ReviewAuthorityFailure>(),
                    Some(ReviewAuthorityFailure::Required)
                ),
                "{refused:#}"
            ),
        }
    }

    // The Legacy effect maintenance refuses it at the same gate, without
    // creating a backup.
    let backup = native.directory.path().join("effects-backup.sqlite");
    let Err(refused) = bundle.stores[&source].enable_kubernetes_session_effects_v1(&backup) else {
        panic!("effect maintenance accepted an owned Store15");
    };
    assert!(
        matches!(
            refused.downcast_ref::<ReviewAuthorityFailure>(),
            Some(ReviewAuthorityFailure::Required)
        ),
        "{refused:#}"
    );
    assert!(!backup.exists(), "no backup destination created");

    // B1 keeps exactly one authority per owned grant.
    let mut two = grant(BrokerRuntimeKindV1::Kubernetes);
    two.authorities.push(BrokerAuthorityV1 {
        authority_id: "g11-native-gate-second-authority".into(),
        runtime_kind: BrokerRuntimeKindV1::Kubernetes,
    });
    let refused =
        owned_grant(&bundle, source, &two).expect_err("owned grant admitted two authorities");
    assert!(
        matches!(
            refused.downcast_ref::<BrokerRegistryFailureV1>(),
            Some(BrokerRegistryFailureV1::InvalidRequest)
        ),
        "{refused:#}"
    );
    assert_eq!(observe(&bundle, source)?, initial, "refusals left no trace");

    // The same file reopens through the owned startup. Its only new event is
    // the startup's own incarnation record, chained to the refusals' head.
    drop(bundle);
    let bundle = native.open()?;
    let reopened = observe(&bundle, source)?;
    assert_eq!(
        appended_after(&bundle, source, initial.head.0)?,
        [(
            crate::audit::review_authority::INCARNATION_KIND.to_owned(),
            initial.head.1.clone()
        )]
    );
    assert_eq!(reopened.events, initial.events + 1);
    assert_eq!(
        (
            reopened.format,
            reopened.effect_ledger,
            reopened.effect_tables
        ),
        (initial.format, initial.effect_ledger, initial.effect_tables),
    );

    // B1: the owned grant admits one Kubernetes authority on the same
    // source and epoch.
    owned_grant(&bundle, source, &grant(BrokerRuntimeKindV1::Kubernetes))?;
    let granted = observe(&bundle, source)?;
    assert!(granted.events > reopened.events && granted.head != reopened.head);
    assert_eq!(granted.format, 15);
    Ok(())
}

/// C1 on Store16, read from the file itself: the owned gate admits the
/// native Store16 (Store15 plus the tenant E2 limits), the unscoped gate still
/// refuses it, D1 installed the effect family and the shared quota reader
/// counts its Store15 projections. The owned startup of a Store16 source and
/// its owned entries run through `Native::create_store16` (G05
/// store16-open): F activation and its regressions, scoped supervision, broker
/// enrollment and authentication, identity grants.
#[test]
fn fresh_native_store16_admits_the_owned_session_gate_and_reads_its_quota() -> anyhow::Result<()> {
    let temporary = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
    let directory = Directory::open_existing(temporary.path())?;
    let path = directory.path().join("tenant16.sqlite");
    let descriptor = Store::create_fresh_owned_tenant_with_profile(
        &path,
        TENANT,
        Uuid::new_v4(),
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        crate::audit::fresh_tenant::FreshTenantProfile::Store16(
            crate::control::egress_flow::Source16EgressLimitsV1 {
                max_open_flows: 1,
                max_retained_flows: 1,
            },
        ),
    )?;
    assert_eq!(descriptor.required_format, 16);
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        16
    );
    assert_eq!(crate::audit::fresh_tenant::inherited_format(&db)?, 15);
    owned::require_owned_schema(&db)?;
    let refused = require_schema(&db).expect_err("unscoped gate admitted Store16");
    assert!(matches!(
        refused.downcast_ref::<Failure>(),
        Some(Failure::MigrationRequired)
    ));
    assert!(super::effects::enabled(&db)?);
    let usage = crate::audit::control::quota_usage(&db, &crate::control::QuotaPolicyV1::default())?;
    assert_eq!(
        (
            usage.held_workers,
            usage.held_cpu_millis,
            usage.held_memory_bytes
        ),
        (0, 0, 0)
    );
    Ok(())
}

/// C1/C3: a format 16 header without a native Store16 origin is never read
/// as Store15: the inherited format, the owned session gate and the shared
/// quota reader all refuse it.
#[test]
fn a_format16_header_without_native_origin_is_refused_everywhere() -> anyhow::Result<()> {
    let db = Connection::open_in_memory()?;
    db.pragma_update(None, "user_version", 16)?;
    assert!(crate::audit::fresh_tenant::inherited_format(&db).is_err());
    assert!(owned::require_owned_schema(&db).is_err());
    assert!(
        crate::audit::control::quota_usage(&db, &crate::control::QuotaPolicyV1::default()).is_err()
    );
    Ok(())
}
