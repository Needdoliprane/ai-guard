use super::*;
use crate::control::{
    AdmissionV1, ControlFailure, QuotaPolicyV1, SecurityPresetV1, SupervisedAdmissionV1,
    SupervisionProtocolV1,
};
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanConfigurationFileKindV1,
    HumanConfigurationFileV1, HumanSourcesConfigurationV1, HumanStorageProfileV1,
    startup::{
        HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
        observe_human_storage_binding,
    },
};
use std::os::unix::fs::PermissionsExt;

const MAX_EVENTS: u64 = 10_000;

mod flow;
mod framing;
mod store16_open;
mod trusted_control;

fn read_only(path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

pub(in crate::audit) fn private_directory() -> anyhow::Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?)
}

pub(in crate::audit) fn create(
    path: &Path,
    installation: Uuid,
) -> anyhow::Result<HumanSourceDescriptorV1> {
    Store::create_fresh_owned_tenant(
        path,
        "A",
        installation,
        Redactor::new(vec![]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
    )
}

/// A native Store15 behind its real owned closure and startup.
pub(in crate::audit) struct Configuration {
    files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    manifest: PrivateFile,
    closure: HumanAuthorityClosureV1,
}

impl Configuration {
    pub(in crate::audit) fn for_source(
        directory: &Directory,
        source: &HumanSourceDescriptorV1,
    ) -> anyhow::Result<Self> {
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
        let config_files = files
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
            installation_id: source.installation_id,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: vec![source.clone()],
            configuration: HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ab".repeat(32),
                oidc: None,
                files: config_files,
            },
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest()?;
        let manifest =
            directory.persistent_create("manifest.json", &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            manifest,
            closure,
            files,
        })
    }

    pub(in crate::audit) fn open(&self) -> anyhow::Result<HumanOwnedStartupBundle> {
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
            sources: BTreeMap::from([(self.closure.sources[0].source_id, options)]),
        })
    }
}

fn assert_inactive_supervision_refuses_reservation(
    store: &Store,
    access: &HumanSourceAccess<'_>,
    namespace: &str,
) -> anyhow::Result<()> {
    let quota = QuotaPolicyV1::default();
    let unreserved_head = || {
        store.with_modern_read(access, |tx| {
            let state = store.supervision_state_checked(tx)?;
            assert_eq!(state.schema_version, 15);
            assert_eq!(state.control_namespace_uuid.as_deref(), Some(namespace));
            assert_eq!(
                state.protocols,
                [SupervisionProtocolV1::BrokerSupervisionV1]
            );
            assert!(!state.active);
            let usage = control::quota_usage(tx, &quota)?;
            assert_eq!(usage.held_workers, 0);
            assert_eq!(usage.held_cpu_millis, 0);
            assert_eq!(usage.held_memory_bytes, 0);
            let rows: (i64, i64, i64) = tx.query_row(
                "SELECT (SELECT COUNT(*) FROM workers), (SELECT COUNT(*) FROM worker_mutations),
                        (SELECT COUNT(*) FROM worker_supervision)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(rows, (0, 0, 0));
            audit_head(tx)
        })
    };
    let before = unreserved_head()?;
    // The fixture receipt is deliberately unissued here. The lease must refuse
    // a well-formed new operation before the Store looks up a decision receipt.
    let mut admission: AdmissionV1 = serde_json::from_str(include_str!(
        "../../../tests/fixtures/control/admission-fixed-sandbox-v1.json"
    ))?;
    admission.operation_id = Uuid::new_v4().to_string();
    admission.launch.authority_id = Uuid::new_v4().to_string();
    admission.launch.security_preset = SecurityPresetV1::FixedSandboxV2;
    let request = SupervisedAdmissionV1 {
        version: 1,
        protocol: SupervisionProtocolV1::BrokerSupervisionV1,
        intent_hash: "ab".repeat(32),
        admission,
    };
    request.validate()?;
    let policy = policy::Policy::default();
    let decision = policy::evaluate(&policy, &request.admission.decision_request);
    assert_eq!(decision.outcome, Outcome::Allow);
    let error = store
        .admit_supervised_scoped(access, &request, &policy, decision, Value::Null, &quota)
        .expect_err("inactive native supervision accepted a new reservation");
    assert_eq!(
        error.downcast_ref::<ControlFailure>(),
        Some(&ControlFailure::SupervisionInactive)
    );
    assert_eq!(unreserved_head()?, before);
    Ok(())
}

#[test]
fn native_store15_reopens_twice_through_owned_startup() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let path = directory.path().join("tenant.sqlite");
    let installation = Uuid::new_v4();
    let descriptor = create(&path, installation)?;
    assert!(descriptor.storage_binding == observe_human_storage_binding(&path)?);
    assert_eq!(descriptor.tenant_id.as_deref(), Some("A"));
    assert_eq!(descriptor.installation_id, installation);
    assert_eq!(descriptor.required_format, 15);
    let config = Configuration::for_source(&directory, &descriptor)?;
    let mut previous_incarnation = None;
    let namespace = descriptor.durable_namespace_id.to_string();
    let mut first_supervision = None;
    for revision in 1..=2 {
        let opened = config.open()?;
        let token = opened.owner.source_token(descriptor.source_id)?;
        let epoch = opened.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let store = &opened.stores[&descriptor.source_id];
        let supervision = store.with_modern_read(&access, |tx| {
            let (creation, first) = read_creation(tx)?.context("native control genesis missing")?;
            assert_eq!(first.seq, 1);
            assert_eq!(creation.source_id, descriptor.source_id);
            assert_eq!(creation.installation_id, installation);
            let source = review_authority::replay(tx)?;
            assert_eq!(source.incarnation_revision(), revision);
            control::channel_origin::assert_owned_configuration_prefix(
                tx,
                &source,
                &config.closure.configuration.public_config_digest,
                &mut previous_incarnation,
            )?;
            assert_eq!(
                source.anchor_receipt.seq,
                descriptor.authority_marker_receipt.seq
            );
            assert_eq!(
                source.anchor_receipt.hash,
                descriptor.authority_marker_receipt.hash
            );
            assert_eq!(source.anchor.first_receipt.as_ref(), Some(&first));
            for kind in [
                kubernetes_session::GENESIS_KIND,
                broker_registry::checkpoint_genesis::GENESIS_KIND,
                "control.kubernetes.create.recovery.genesis",
                "control.egress_policy.genesis",
            ] {
                let payload: String =
                    tx.query_row("SELECT payload FROM events WHERE kind=?1", [kind], |r| {
                        r.get(0)
                    })?;
                let event: Event = serde_json::from_str(&payload)?;
                assert_eq!(event.data["first_receipt"], serde_json::to_value(&first)?);
                assert!(
                    ["migration_id", "from_format", "from_schema"]
                        .iter()
                        .all(|field| event.data.get(*field).is_none())
                );
            }
            assert!(human_rights::installed(tx)? && session_prepare::installed(tx)?);
            egress::validate(tx)?;
            let marker = tx.query_row(
                "SELECT e.seq,e.received_at,e.prev_hash,e.hash,e.payload
                 FROM supervision_meta m JOIN events e ON e.seq=m.genesis_seq AND e.hash=m.genesis_hash
                 WHERE m.singleton=1 AND m.protocol=?1",
                [supervision_genesis::PROTOCOL],
                row_event,
            )?;
            supervision_genesis::validate(&marker, &namespace)?;
            verify_native_event_bytes(tx, &marker)?;
            assert!(first.seq < marker.seq && marker.seq < source.anchor_receipt.seq);
            Ok((marker.seq, marker.hash))
        })?;
        match &first_supervision {
            Some(first) => assert_eq!(&supervision, first),
            None => first_supervision = Some(supervision),
        }
        assert_inactive_supervision_refuses_reservation(store, &access, &namespace)?;
    }
    Ok(())
}

#[test]
fn existing_or_substituted_tenant_storage_never_becomes_a_fresh_origin() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let directory = Directory::open_existing(temporary.path())?;
    let path = directory.path().join("tenant.sqlite");
    let installation = Uuid::new_v4();
    let mut descriptor = create(&path, installation)?;
    let original = std::fs::read(&path)?;
    assert!(create(&path, installation).is_err());
    assert_eq!(std::fs::read(&path)?, original);

    let copy = directory.path().join("copied.sqlite");
    std::fs::copy(&path, &copy)?;
    descriptor.storage_binding = observe_human_storage_binding(&copy)?;
    let config = Configuration::for_source(&directory, &descriptor)?;
    let error = config
        .open()
        .err()
        .context("copied database was accepted")?;
    assert!(
        error
            .chain()
            .any(|cause| cause.to_string()
                == "native tenant storage differs from its initial binding")
    );
    assert_eq!(std::fs::read(&copy)?, original);

    let unfinished = directory.persistent_create("unfinished.sqlite", b"")?;
    assert!(create(unfinished.path(), installation).is_err());
    unfinished.revalidate()?;
    let companion = directory.persistent_create("orphan.sqlite-wal", b"synthetic companion")?;
    assert!(create(&directory.path().join("orphan.sqlite"), installation).is_err());
    companion.revalidate()?;
    assert!(
        directory
            .private_entry(std::ffi::OsStr::new("orphan.sqlite"))?
            .is_none()
    );
    Ok(())
}

#[test]
fn native_genesis_failure_rolls_back_catalog_and_keeps_the_reserved_file() -> anyhow::Result<()> {
    let temporary = private_directory()?;
    let path = temporary.path().join("tenant.sqlite");
    let installation = Uuid::new_v4();
    // Force the E1 appender to reject its prepared event after all earlier
    // catalog and authority writes in the same transaction.
    let failed = Store::create_fresh_owned_tenant(
        &path,
        "A",
        installation,
        Redactor::new(vec!["control.egress_policy.genesis".into()]),
        MAX_EVENTS,
        AuditCapacityPolicyV1::resolved(MAX_EVENTS),
    );
    let error = failed.err().context("redacted genesis was accepted")?;
    assert!(error.is::<egress::EgressStoreFailure>());
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    drop(db);
    assert!(create(&path, installation).is_err());
    Ok(())
}
