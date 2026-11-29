//! G11 Source17 (29 November 2026): what a fresh native Store15 admits for
//! the Kubernetes V2 sessions before the capability arbitration.
//!
//! The native V1 catalog already carries the V2 reservation family (its
//! three objects and genesis) and no effect ledger. Four gates stand between
//! that catalog and an owned broker port: the owned grant refuses a
//! Kubernetes authority, the reservation and effect entries admit only the
//! Legacy formats 11 to 13, their unscoped transactions refuse an owned
//! source, and the existing effect maintenance refuses it too. Each refusal
//! leaves the audit head unchanged; a reopen of the same file appends only
//! the owned startup's own incarnation record and installs no capability.
//! A Docker grant on the same source and write epoch is the contrast that
//! isolates the Kubernetes refusal.
//!
//! This oracle describes the source; it qualifies no session, cluster or
//! runtime. A change that admits one of these capabilities updates it in the
//! same commit.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, HumanSourceAccess, WorkloadAuditPolicyV1,
        review_authority::ReviewAuthorityFailure,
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
const TENANT: &str = "A";

struct Native {
    _temporary: tempfile::TempDir,
    directory: Directory,
    descriptor: HumanSourceDescriptorV1,
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    manifest: PrivateFile,
    closure: HumanAuthorityClosureV1,
}

impl Native {
    /// A new private directory, a fresh native Store15 for tenant A and the
    /// one-source manifest of its installation.
    fn create() -> anyhow::Result<Self> {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
        let directory = Directory::open_existing(temporary.path())?;
        let descriptor = Store::create_fresh_owned_tenant(
            &directory.path().join("tenant.sqlite"),
            TENANT,
            Uuid::new_v4(),
            Redactor::new(vec![]),
            MAX_EVENTS,
            AuditCapacityPolicyV1::resolved(MAX_EVENTS),
        )?;
        assert_eq!(descriptor.required_format, 15);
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
            sources: vec![descriptor.clone()],
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc: None,
                files: bindings,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
        };
        closure.closure_digest = closure.compute_digest()?;
        let manifest =
            directory.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            _temporary: temporary,
            directory,
            descriptor,
            files,
            manifest,
            closure,
        })
    }

    /// The real owned startup of the native file, as the gateway opens it.
    fn open(&self) -> anyhow::Result<HumanOwnedStartupBundle> {
        let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
        let options = HumanOwnedSourceOptions::TenantStore {
            redactor: Redactor::new(vec![]),
            max_events: MAX_EVENTS,
            workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
            capacity,
            retention: Default::default(),
        };
        HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
            manifest: self.manifest.clone(),
            configuration: HumanSourcesConfigurationV1::new(
                self.closure.sources.clone(),
                self.closure.configuration.clone(),
                self.files.clone(),
            )?,
            sources: BTreeMap::from([(self.descriptor.source_id, options)]),
        })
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
                "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name GLOB 'kubernetes_session_effect*'",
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
fn fresh_native_store15_admits_no_kubernetes_v2_session_capability_before_arbitration()
-> anyhow::Result<()> {
    let native = Native::create()?;
    let source = native.descriptor.source_id;
    let bundle = native.open()?;
    let initial = observe(&bundle, source)?;
    assert_eq!(initial.format, 15);
    assert!(!initial.effect_ledger, "no native effect genesis");
    assert_eq!(initial.effect_tables, 0, "no native effect table");

    // C. The reservation family is installed natively, yet its mutating
    // entries admit only the Legacy formats; its replay reader admits 15.
    {
        let token = bundle.owner.source_token(source)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        bundle.stores[&source].with_modern_read(&access, |tx| {
            let (seq, hash) = migration::genesis(tx, TENANT)?;
            assert!(seq > 1 && hash.len() == 64);
            let refused = require_schema(tx).expect_err("native mutation schema admitted");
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

    // E. Every Kubernetes session entry opens an unscoped transaction, which
    // an owned Store15 refuses before any lease, read or write.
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

    // D. The existing effect maintenance refuses the owned source at the
    // same unscoped gate, before its format check and before any backup.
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

    // B. The owned grant refuses a Kubernetes authority in its identity
    // authority entry.
    let refused = owned_grant(&bundle, source, &grant(BrokerRuntimeKindV1::Kubernetes))
        .expect_err("owned grant admitted a Kubernetes authority");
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
        "reopened without a Kubernetes capability"
    );

    // Contrast: the same entry, source and epoch admit a Docker authority,
    // so the refusal above is the Kubernetes gate and nothing else.
    owned_grant(&bundle, source, &grant(BrokerRuntimeKindV1::Docker))?;
    let granted = observe(&bundle, source)?;
    assert!(granted.events > reopened.events && granted.head != reopened.head);
    assert_eq!(granted.format, 15);
    assert!(!granted.effect_ledger && granted.effect_tables == 0);
    Ok(())
}
