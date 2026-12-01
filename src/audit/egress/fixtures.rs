//! Source-only candidate regressions. Root admits the frozen files to offline QA.
use super::*;
use crate::audit::review_authority as authority;
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::{
    HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanAuthorityMarkerReceiptV1,
    HumanConfigurationFileKindV1, HumanConfigurationFileV1, HumanSourceDescriptorV1,
    HumanSourceKindV1, HumanSourcesConfigurationV1, HumanStorageProfileV1, OwnedHumanSources,
    SourceStorageBindingV1,
    maintenance::{
        HumanMaintenanceSourceV1, HumanMaintenanceViewV1, HumanSourcesMaintenancePlanV1,
    },
};
use std::{ffi::OsStr, os::unix::fs::PermissionsExt};
use uuid::Uuid;

struct BaseFixture {
    _temporary: tempfile::TempDir,
    root: Directory,
    stores: Vec<Store>,
    plan: HumanSourcesMaintenancePlanV1,
    plan_file: PrivateFile,
    configuration_files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
}

fn binding(parent: &Directory, name: &str) -> SourceStorageBindingV1 {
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

impl BaseFixture {
    fn new(tenants: &[&str]) -> Self {
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
            .unwrap();
        let root = Directory::open_existing(temporary.path()).unwrap();
        let installation_id = Uuid::new_v4();
        let mut stores = Vec::new();
        let mut sources = Vec::new();
        for (index, tenant) in tenants.iter().enumerate() {
            let parent = root
                .persistent_child(&format!("source-{index}"), true)
                .unwrap()
                .unwrap();
            let store = Store::open_for_tenant(
                &parent.path().join("tenant.sqlite"),
                tenant,
                Redactor::new(vec![]),
                10_000,
            )
            .unwrap();
            for target in 3..=13 {
                store
                    .migrate_control_version(
                        &root.path().join(format!("history-{index}-{target}.sqlite")),
                        target - 1,
                        target,
                    )
                    .unwrap();
            }
            sources.push(HumanMaintenanceSourceV1 {
                source_id: Uuid::from_u128(index as u128 + 1),
                kind: HumanSourceKindV1::TenantStore,
                installation_id,
                durable_namespace_id: authority::namespace(&store.db.lock().unwrap()).unwrap(),
                tenant_id: Some((*tenant).into()),
                storage_binding: binding(&parent, "tenant.sqlite"),
                required_format: 15,
            });
            stores.push(store);
        }
        let config = root
            .persistent_child("configuration", true)
            .unwrap()
            .unwrap();
        let control = config
            .persistent_create("control.json", b"synthetic configuration")
            .unwrap();
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: "ac".repeat(32),
            oidc: None,
            files: vec![HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: binding(&config, "control.json"),
            }],
        };
        let plan = HumanSourcesMaintenancePlanV1 {
            version: 1,
            migration_id: Uuid::new_v4(),
            installation_id,
            prior: None,
            target: HumanMaintenanceViewV1 {
                sources,
                configuration,
            },
            prior_active_manifest: None,
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            selected_source_id: None,
        };
        let plan_file = config
            .persistent_create("maintenance.json", &serde_json::to_vec(&plan).unwrap())
            .unwrap();
        Self {
            _temporary: temporary,
            root,
            stores,
            plan,
            plan_file,
            configuration_files: vec![(
                HumanConfigurationFileKindV1::ControlConfiguration,
                control,
            )],
        }
    }

    /// Test-only SQLite seed advancing legacy fixture stores from 13 to 14
    /// without invoking removed production migration entrypoints.
    fn migrate_all(&self) -> Vec<authority::AuthorityReceiptV1> {
        self.stores
            .iter()
            .zip(&self.plan.target.sources)
            .map(|(store, source)| {
                let mut db = store.db.lock().unwrap();
                let tx = db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .unwrap();
                let prefix = audit_head(&tx).unwrap();
                for (_, _, sql) in authority::SCHEMA
                    .iter()
                    .chain(super::super::review_binding::SCHEMA.iter())
                {
                    tx.execute_batch(sql).unwrap();
                }
                tx.pragma_update(None, "user_version", 14).unwrap();
                let record = authority::SourceAnchorV1 {
                    version: 1,
                    protocol: authority::SOURCE_PROTOCOL.into(),
                    from_format: Some(13),
                    format: 14,
                    migration_id: Some(self.plan.migration_id),
                    first_receipt: None,
                    installation_id: source.installation_id,
                    source_id: source.source_id,
                    kind: source.kind,
                    tenant_id: store.tenant_id().into(),
                    durable_namespace_id: source.durable_namespace_id,
                    previous_seq: prefix.0,
                    previous_hash: prefix.1,
                };
                let receipt = authority::append_record(
                    store,
                    &tx,
                    self.plan.migration_id,
                    authority::AuthorityRecordV1::SourceAnchor(record),
                    None,
                )
                .unwrap();
                tx.commit().unwrap();
                receipt
            })
            .collect()
    }

    fn owner(
        &self,
        receipts: &[authority::AuthorityReceiptV1],
        file_name: &str,
        format: u32,
    ) -> OwnedHumanSources {
        let sources: Vec<_> = self
            .plan
            .target
            .sources
            .iter()
            .zip(receipts)
            .map(|(source, receipt)| HumanSourceDescriptorV1 {
                source_id: source.source_id,
                kind: source.kind,
                installation_id: source.installation_id,
                durable_namespace_id: source.durable_namespace_id,
                tenant_id: source.tenant_id.clone(),
                storage_binding: source.storage_binding.clone(),
                required_format: format,
                authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                    seq: receipt.seq,
                    hash: receipt.hash.clone(),
                },
            })
            .collect();
        let mut closure = HumanAuthorityClosureV1 {
            version: 1,
            installation_id: self.plan.installation_id,
            closure_id: Uuid::from_u128(9000),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: sources.clone(),
            configuration: self.plan.target.configuration.clone(),
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: Vec::new(),
        };
        closure.closure_digest = closure.compute_digest().unwrap();
        let config = Directory::open_existing(self.plan_file.path().parent().unwrap()).unwrap();
        let manifest = config
            .persistent_create(file_name, &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        OwnedHumanSources::acquire(
            manifest,
            HumanSourcesConfigurationV1::new(
                sources,
                closure.configuration,
                self.configuration_files.clone(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn startup(&self, index: usize, source: &OwnedSourceToken) -> ReviewStoreStartup {
        let descriptor = &self.plan.target.sources[index];
        Store::open_review_startup_for_tenant(
            &descriptor.storage_binding.path(),
            descriptor.tenant_id.as_deref().unwrap(),
            Redactor::new(vec![]),
            160,
            source,
        )
        .unwrap()
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct Rows {
    pub(super) heads: usize,
    pub(super) revisions: usize,
    pub(super) operations: usize,
    pub(super) reservations: usize,
    chain: (i64, String),
    quota: i64,
    all: Vec<Vec<rusqlite::types::Value>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FillClass {
    Ordinary,
    Control,
    Identity,
}
#[derive(Debug)]
pub(super) struct SaturationObservation {
    pub(super) accepted: u64,
    pub(super) before_events: u64,
    pub(super) before_bytes: u64,
    pub(super) at_events: u64,
    pub(super) at_bytes: u64,
    pub(super) event_limit: u64,
}
enum FillRequest {
    Identity(Box<crate::identity::IdentityMutationV1>),
    Event(Box<Event>),
}

pub(super) fn require_saturation_cause(
    class: FillClass,
    error: anyhow::Error,
) -> anyhow::Result<()> {
    let expected = match class {
        FillClass::Identity => {
            error.downcast_ref::<EgressStoreFailure>()
                == Some(&EgressStoreFailure::AuditReservationExhausted)
        }
        FillClass::Ordinary | FillClass::Control => {
            error.downcast_ref::<AuditCapacityFailureV1>()
                == Some(&AuditCapacityFailureV1::OrdinaryWriteBudgetExhausted)
        }
    };
    if expected {
        Ok(())
    } else {
        Err(error.context("audit filler stopped without its expected typed capacity refusal"))
    }
}
pub(super) struct Fixture {
    _temporary: tempfile::TempDir,
    configuration_files: Vec<(HumanConfigurationFileKindV1, PrivateFile)>,
    installation_id: Uuid,
    native: bool,
    pub(super) owner: OwnedHumanSources,
    pub(super) sources: Vec<OwnedSourceToken>,
    pub(super) stores: Vec<Arc<Store>>,
    pub(super) scope: crate::identity::AuthorizedScopeV1,
    other_scope: crate::identity::AuthorizedScopeV1,
    membership: crate::identity::MembershipV1,
    account: crate::identity::HumanAccountV1,
    policy_start: u64,
    policy_end: u64,
}

impl Fixture {
    pub(super) fn new(limits: EgressStoreLimitsV1) -> Self {
        use crate::identity::{
            ContextModeV1, HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, MembershipV1,
            PrincipalRefV1,
        };
        let native = limits == EgressStoreLimitsV1::default();
        let (temporary, installation_id, configuration_files, owner, sources, stores) = if native {
            let temporary = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap())
                .unwrap();
            let root = Directory::open_existing(temporary.path()).unwrap();
            let installation_id = Uuid::new_v4();
            let tenants = ["A", "B"];
            let mut descriptors = Vec::new();
            for (index, tenant) in tenants.iter().enumerate() {
                let parent = root
                    .persistent_child(&format!("source-{index}"), true)
                    .unwrap()
                    .unwrap();
                let descriptor = Store::create_fresh_owned_tenant(
                    &parent.path().join("tenant.sqlite"),
                    tenant,
                    installation_id,
                    Redactor::new(vec![]),
                    10_000,
                    AuditCapacityPolicyV1::resolved(10_000),
                )
                .unwrap();
                descriptors.push(descriptor);
            }
            let config = root
                .persistent_child("configuration", true)
                .unwrap()
                .unwrap();
            let control = config
                .persistent_create("control.json", b"synthetic configuration")
                .unwrap();
            let configuration = HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "ac".repeat(32),
                oidc: None,
                files: vec![HumanConfigurationFileV1 {
                    kind: HumanConfigurationFileKindV1::ControlConfiguration,
                    storage_binding: binding(&config, "control.json"),
                }],
            };
            let configuration_files =
                vec![(HumanConfigurationFileKindV1::ControlConfiguration, control)];
            let mut closure_sources = descriptors.clone();
            closure_sources.sort_by_key(|source| source.source_id);
            let mut closure = HumanAuthorityClosureV1 {
                version: 1,
                installation_id,
                closure_id: Uuid::from_u128(9000),
                closure_revision: 1,
                closure_digest: String::new(),
                sources: closure_sources.clone(),
                configuration: configuration.clone(),
                supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
                mysql_sources: Vec::new(),
            };
            closure.closure_digest = closure.compute_digest().unwrap();
            let manifest = config
                .persistent_create("active15.json", &serde_json::to_vec(&closure).unwrap())
                .unwrap();
            let owner = OwnedHumanSources::acquire(
                manifest,
                HumanSourcesConfigurationV1::new(
                    closure_sources,
                    configuration,
                    configuration_files.clone(),
                )
                .unwrap(),
            )
            .unwrap();
            let sources = descriptors
                .iter()
                .map(|s| owner.source_token(s.source_id).unwrap())
                .collect::<Vec<_>>();
            let stores = sources
                .iter()
                .map(|source| {
                    let d = source.descriptor();
                    let startup = Store::open_review_startup_with_origin(
                        &d.storage_binding.path(),
                        d.tenant_id.as_deref().unwrap(),
                        Redactor::new(vec![]),
                        160,
                        source,
                        true,
                    )
                    .unwrap();
                    let epoch = owner.try_write_epoch().unwrap();
                    startup
                        .append_incarnation(&epoch, source, Uuid::new_v4(), 0)
                        .unwrap();
                    Arc::new(startup.retain(&epoch, source).unwrap())
                })
                .collect::<Vec<_>>();
            (
                temporary,
                installation_id,
                configuration_files,
                owner,
                sources,
                stores,
            )
        } else {
            let base = BaseFixture::new(&["A", "B"]);
            for (index, store) in base.stores.iter().enumerate() {
                if !store.human_rights_installed().unwrap() {
                    store
                        .migrate_human_rights_v2(
                            &base
                                .root
                                .path()
                                .join(format!("fixture-before-rights-{index}.sqlite")),
                        )
                        .unwrap();
                }
            }
            let anchors = base.migrate_all();
            migrate15(&base, &limits);
            let owner = base.owner(&anchors, "active15.json", 15);
            let sources = base
                .plan
                .target
                .sources
                .iter()
                .map(|s| owner.source_token(s.source_id).unwrap())
                .collect::<Vec<_>>();
            let stores = sources
                .iter()
                .enumerate()
                .map(|(i, source)| {
                    let startup = base.startup(i, source);
                    let epoch = owner.try_write_epoch().unwrap();
                    startup
                        .append_incarnation(&epoch, source, Uuid::new_v4(), 0)
                        .unwrap();
                    Arc::new(startup.retain(&epoch, source).unwrap())
                })
                .collect::<Vec<_>>();
            (
                base._temporary,
                base.plan.installation_id,
                base.configuration_files,
                owner,
                sources,
                stores,
            )
        };
        let installation = installation_id.to_string();
        let account = HumanAccountV1 {
            version: 1,
            principal: PrincipalRefV1::HumanLocal {
                installation_id: installation.clone(),
                account_id: Uuid::from_u128(0xA001).to_string(),
            },
            display_name: "Synthetic operator A".into(),
            revision: 1,
            active: true,
        };
        let membership = MembershipV1 {
            version: 1,
            membership_id: Uuid::from_u128(0xA002).to_string(),
            principal: account.principal.clone(),
            tenant_id: "A".into(),
            organization_scope: "synthetic-org".into(),
            revision: 1,
            active: true,
            capabilities: [
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
                HumanCapabilityV1::ReadTenantMetadata,
                HumanCapabilityV1::ApproveEgress,
            ]
            .into_iter()
            .collect(),
        };
        let actor = identity_actor(native, installation_id);
        for change in [
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: account.clone(),
            },
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: membership.clone(),
            },
        ] {
            mutate(&owner, &sources[0], &stores[0], actor.clone(), change);
        }
        let other_account = HumanAccountV1 {
            version: 1,
            principal: PrincipalRefV1::HumanLocal {
                installation_id: installation,
                account_id: Uuid::from_u128(0xB001).to_string(),
            },
            display_name: "Synthetic operator B".into(),
            revision: 1,
            active: true,
        };
        let other_membership = MembershipV1 {
            version: 1,
            membership_id: Uuid::from_u128(0xB002).to_string(),
            principal: other_account.principal.clone(),
            tenant_id: "B".into(),
            organization_scope: "synthetic-org".into(),
            revision: 1,
            active: true,
            capabilities: [
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
                HumanCapabilityV1::ReadTenantMetadata,
                HumanCapabilityV1::ApproveEgress,
            ]
            .into_iter()
            .collect(),
        };
        for change in [
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: other_account.clone(),
            },
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: other_membership.clone(),
            },
        ] {
            mutate(&owner, &sources[1], &stores[1], actor.clone(), change);
        }
        let scope = {
            let epoch = owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &sources[0]).unwrap();
            stores[0]
                .modern_authorize_human_context(
                    &access,
                    &account.principal,
                    &membership.membership_id,
                    membership.revision,
                    ContextModeV1::Administration,
                )
                .unwrap()
        };
        let other_scope = {
            let epoch = owner.try_read_epoch().unwrap();
            let access = HumanSourceAccess::read(&epoch, &sources[1]).unwrap();
            stores[1]
                .modern_authorize_human_context(
                    &access,
                    &other_account.principal,
                    &other_membership.membership_id,
                    other_membership.revision,
                    ContextModeV1::Administration,
                )
                .unwrap()
        };
        let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap();
        Self {
            _temporary: temporary,
            configuration_files,
            installation_id,
            native,
            owner,
            sources,
            stores,
            scope,
            other_scope,
            membership,
            account,
            policy_start: now.saturating_sub(60_000),
            policy_end: now + 600_000,
        }
    }
    pub(super) fn replace(
        &self,
        selector: EgressPolicySelectorV1,
        revision: u64,
        epoch: u64,
        destinations: &[&str],
    ) -> EgressReplacePolicyV1 {
        self.replace_with_id(Uuid::new_v4(), selector, revision, epoch, destinations)
    }
    pub(super) fn replace_with_id(
        &self,
        id: Uuid,
        selector: EgressPolicySelectorV1,
        revision: u64,
        epoch: u64,
        destinations: &[&str],
    ) -> EgressReplacePolicyV1 {
        let authorities = destinations
            .iter()
            .map(|d| Authority::parse_connect(d).unwrap())
            .collect::<Vec<_>>();
        let ceiling = if matches!(selector, EgressPolicySelectorV1::Session(_)) {
            let db = self.stores[0].db.lock().unwrap();
            let projection = replay(&db).unwrap();
            let head = projection
                .heads
                .get(&EgressPolicySelectorV1::Tenant)
                .unwrap();
            Some(
                EgressTenantCeilingV1::new(
                    head.policy.revision(),
                    head.epoch,
                    head.policy.core().unwrap().digest(),
                )
                .unwrap(),
            )
        } else {
            None
        };
        EgressReplacePolicyV1::new(
            id,
            selector,
            revision,
            epoch,
            EgressPolicyV1::new(
                revision + 1,
                self.policy_start,
                self.policy_end,
                &authorities,
                PolicyLimits::default(),
            )
            .unwrap(),
            ceiling,
        )
        .unwrap()
    }
    pub(super) fn large_replace(&self) -> EgressReplacePolicyV1 {
        let destinations = (0..128)
            .map(|i| {
                format!(
                    "{}{}.{}.{}.test:443",
                    "a".repeat(58),
                    i,
                    "b".repeat(63),
                    "c".repeat(63)
                )
            })
            .collect::<Vec<_>>();
        self.replace(
            EgressPolicySelectorV1::Tenant,
            1,
            1,
            &destinations.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }
    pub(super) fn install(
        &self,
        request: &EgressReplacePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        self.install_on(&self.stores[0], request)
    }
    fn current_scope(&self, access: &HumanSourceAccess<'_>) -> crate::identity::AuthorizedScopeV1 {
        self.stores[0]
            .modern_authorize_human_context(
                access,
                &self.account.principal,
                &self.membership.membership_id,
                self.membership.revision,
                crate::identity::ContextModeV1::Administration,
            )
            .unwrap_or_else(|_| self.scope.clone())
    }
    pub(super) fn install_on(
        &self,
        store: &Store,
        request: &EgressReplacePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        let source = &self.sources[0];
        let access = HumanSourceAccess::write(&epoch, source)?;
        let scope = self.current_scope(&access);
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let expected = crate::control::egress_policy::EgressPolicyExpectedScopeV1::new(
            self.stores[0].tenant_id(),
            &source.descriptor().durable_namespace_id.to_string(),
        )?;
        store.egress_replace_policy_scoped(&epoch, source, &scope, &expected, generation, request)
    }
    pub(super) fn install_with_other_credential(
        &self,
        request: &EgressReplacePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &self.sources[0])?;
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let expected = crate::control::egress_policy::EgressPolicyExpectedScopeV1::new(
            self.stores[0].tenant_id(),
            &self.sources[0]
                .descriptor()
                .durable_namespace_id
                .to_string(),
        )?;
        self.stores[0].egress_replace_policy_scoped(
            &epoch,
            &self.sources[0],
            &self.other_scope,
            &expected,
            generation,
            request,
        )
    }
    pub(super) fn revoke_control_binding(&self) {
        let mut revoked = self.membership.clone();
        revoked.revision += 1;
        revoked.active = false;
        mutate(
            &self.owner,
            &self.sources[0],
            &self.stores[0],
            identity_actor(self.native, self.installation_id),
            crate::identity::IdentityChangeV1::Membership {
                expected_revision: self.membership.revision,
                membership: revoked,
            },
        );
    }
    pub(super) fn advance_clock_floor(&self) {
        let epoch = self.owner.try_write_epoch().unwrap();
        let access = HumanSourceAccess::write(&epoch, &self.sources[0]).unwrap();
        let store = &self.stores[0];
        let mut db = store.db.lock().unwrap();
        let tx = store
            .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
            .unwrap();
        let event = Event::new("fixture.future_clock");
        let (event, payload) = store.prepare_event(event).unwrap();
        store
            .append_with_capacity_class_at(
                &tx,
                event,
                payload,
                capacity::Class::ControlWrite,
                chrono::Utc::now() + chrono::Duration::seconds(60),
            )
            .unwrap();
        store.commit_checked(tx).unwrap();
    }
    pub(super) fn assert_expired_head_terminal_transition(&self) {
        let db = self.stores[0].db.lock().unwrap();
        let projection = replay(&db).unwrap();
        let stored:StoredEvent=db.query_row("SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind='control.egress_policy.replaced' ORDER BY seq DESC LIMIT 1",[],row_event).unwrap();
        let original: MutationRecord = serde_json::from_value(stored.event.data).unwrap();
        let change = Change::Revoke {
            operation_id: Uuid::new_v4(),
            selector: EgressPolicySelectorV1::Tenant,
            expected_revision: 1,
            expected_epoch: 1,
        };
        let record = MutationRecord {
            version: 1,
            tenant_id: "A".into(),
            input_hash: MutationRecord::input_hash("A", &original.actor, &change).unwrap(),
            actor: original.actor,
            change,
            tenant_ceiling: None,
            after_epoch: 2,
        };
        assert_eq!(
            projection
                .preflight(&record, self.policy_end + 1)
                .unwrap()
                .state,
            EgressPolicyStateV1::RevokeRequested
        );
    }
    pub(super) fn revoke(
        &self,
        request: &EgressRevokePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &self.sources[0])?;
        let scope = self.current_scope(&access);
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let expected = crate::control::egress_policy::EgressPolicyExpectedScopeV1::new(
            self.stores[0].tenant_id(),
            &self.sources[0]
                .descriptor()
                .durable_namespace_id
                .to_string(),
        )?;
        self.stores[0].egress_revoke_policy_scoped(
            &epoch,
            &self.sources[0],
            &scope,
            &expected,
            generation,
            request,
        )
    }
    pub(super) fn rows(&self, index: usize) -> Rows {
        self.rows_for(&self.stores[index])
    }
    /// Full diagnostic under the same genuine modern source capability as
    /// normal scoped Store reads. The legacy integrity entrance stays closed.
    /// No authority is reconstructed from the policy tables or their receipt.
    pub(super) fn integrity_with_source(
        &self,
        store: &Store,
        index: usize,
    ) -> anyhow::Result<Integrity> {
        let epoch = self.owner.try_read_epoch()?;
        let source = self
            .sources
            .get(index)
            .context("fixture source index unavailable")?;
        let access = HumanSourceAccess::read(&epoch, source)?;
        let mut db = store
            .db
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let tx = store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
        tx.require_business_access()?;
        validate_schema(&tx, false)?;
        Store::validate_metadata(&tx, store.tenant_id())?;
        let integrity = Store::check_integrity(&tx)?;
        if integrity.valid {
            control::validate(&tx)?;
        }
        tx.require_business_access()?;
        epoch.validate_source(source)?;
        store.commit_checked(tx)?;
        epoch.validate_source(source)?;
        Ok(integrity)
    }
    /// Synthetic imported/corrupt history through the private checked appender.
    /// This bypasses public ingestion only inside this fixture and claims no
    /// new HTTP/worker reachability. No policy projection is materialized.
    pub(super) fn append_history_event(&self, kind: &str) -> anyhow::Result<()> {
        append_history_event(&self.stores[0], &self.owner, &self.sources[0], kind)
    }
    pub(super) fn assert_genesis_anchor_order_and_impossible_history(&self) {
        let db = self.stores[0].db.lock().unwrap();
        let stored:StoredEvent=db.query_row("SELECT seq,received_at,prev_hash,hash,payload FROM events WHERE kind='control.egress_policy.genesis'",[],row_event).unwrap();
        let mut genesis: Genesis = serde_json::from_value(stored.event.data).unwrap();
        require_genesis_anchor_order(&genesis, stored.seq).unwrap();
        let authority = review_authority::replay(&db).unwrap();
        assert_eq!(genesis.source_anchor, authority.anchor_receipt);
        // Preserve predecessor adjacency while moving the candidate genesis
        // before its referenced original14 anchor: this impossible ordering
        // must fail independently of the existing adjacency check.
        genesis.previous_seq = genesis.source_anchor.seq - 1;
        let error = require_genesis_anchor_order(&genesis, genesis.source_anchor.seq).unwrap_err();
        assert_eq!(
            error.downcast_ref::<EgressStoreFailure>(),
            Some(&EgressStoreFailure::Integrity)
        );
    }
    pub(super) fn rows_for(&self, store: &Store) -> Rows {
        let db = store.db.lock().unwrap();
        let count = |table: &str| -> anyhow::Result<usize> {
            let count: i64 =
                db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
            usize::try_from(count).context("fixture SQL count is negative or outside usize range")
        };
        let mut all = Vec::new();
        for (table, columns) in [
            ("egress_policy_meta", 5),
            ("egress_policy_revisions", 6),
            ("egress_policy_heads", 6),
            ("egress_policy_operations", 5),
            ("egress_policy_reservations", 4),
        ] {
            all.extend(
                db.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
                    .unwrap()
                    .query_map([], |r| {
                        (0..columns)
                            .map(|i| r.get(i))
                            .collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap(),
            );
        }
        Rows {
            heads: count("egress_policy_heads").unwrap(),
            revisions: count("egress_policy_revisions").unwrap(),
            operations: count("egress_policy_operations").unwrap(),
            reservations: count("egress_policy_reservations").unwrap(),
            chain: audit_head(&db).unwrap(),
            quota: db
                .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
                .unwrap(),
            all,
        }
    }
    pub(super) fn try_reopen(&self, index: usize) -> anyhow::Result<Store> {
        self.try_reopen_redactor(index, Redactor::new(vec![]))
    }
    fn try_reopen_redactor(&self, index: usize, redactor: Redactor) -> anyhow::Result<Store> {
        let source = &self.sources[index];
        let d = source.descriptor();
        let startup = Store::open_review_startup_with_origin(
            &d.storage_binding.path(),
            d.tenant_id.as_deref().unwrap(),
            redactor,
            160,
            source,
            self.native,
        )?;
        let epoch = self.owner.try_write_epoch()?;
        startup.retain(&epoch, source)
    }
    pub(super) fn reopen(&self, index: usize) -> Store {
        self.try_reopen(index).unwrap()
    }
    pub(super) fn reopen_with_redactor(&self, redactor: Redactor) -> Store {
        self.try_reopen_redactor(0, redactor).unwrap()
    }
    fn fill_request(&self, class: FillClass, index: u64) -> anyhow::Result<FillRequest> {
        if class == FillClass::Identity {
            let mut account: crate::identity::HumanAccountV1 = identity::json_row(
                &self.stores[0].db.lock().unwrap(),
                "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
                &self.account.principal.key()?,
            )?
            .context("filler account missing")?;
            let expected_revision = account.revision;
            account.revision = account
                .revision
                .checked_add(1)
                .context("fixture revision exhausted")?;
            Ok(FillRequest::Identity(Box::new(
                crate::identity::IdentityMutationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    actor: identity_actor(self.native, self.installation_id),
                    change: crate::identity::IdentityChangeV1::Account {
                        expected_revision,
                        account,
                    },
                },
            )))
        } else {
            let mut event = Event::new("fixture.capacity");
            event.data = json!({"index":index});
            Ok(FillRequest::Event(Box::new(event)))
        }
    }
    fn attempt_fill(
        &self,
        class: FillClass,
        source: &OwnedSourceToken,
        request: &FillRequest,
    ) -> anyhow::Result<()> {
        let epoch = self.owner.try_write_epoch()?;
        let store = &self.stores[0];
        match request {
            FillRequest::Identity(mutation) => {
                store.mutate_identity_scoped(&epoch, source, mutation)?;
                Ok(())
            }
            FillRequest::Event(event) => {
                let access = HumanSourceAccess::write(&epoch, source)?;
                let mut db = store.db.lock().unwrap();
                let tx =
                    store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
                let (event, payload) = store.prepare_event(event.as_ref().clone())?;
                let admission = match class {
                    FillClass::Ordinary => capacity::Class::OrdinaryWrite,
                    FillClass::Control => capacity::Class::ControlWrite,
                    FillClass::Identity => anyhow::bail!(
                        "identity filler must use the real identity mutation entrance"
                    ),
                };
                store.append_with_capacity_class(&tx, event, payload, admission)?;
                store.commit_checked(tx)
            }
        }
    }
    fn saturation_event_limit(&self, class: FillClass) -> anyhow::Result<u64> {
        let store = &self.stores[0];
        let db = store.db.lock().unwrap();
        let held: i64 = db.query_row(
            "SELECT coalesce(sum(events),0) FROM egress_policy_reservations",
            [],
            |r| r.get(0),
        )?;
        ensure(held > 0)?;
        let class_reserve = match class {
            FillClass::Ordinary => store
                .capacity_policy
                .control_reserve
                .events
                .checked_add(store.capacity_policy.identity_reserve.events)
                .context("fixture reserve overflow")?,
            FillClass::Control => store.capacity_policy.identity_reserve.events,
            FillClass::Identity => 0,
        };
        store
            .max_events
            .checked_sub(u64::try_from(held)?)
            .and_then(|n| n.checked_sub(class_reserve))
            .context("fixture event boundary is invalid")
    }
    fn saturate_using_source(
        &self,
        class: FillClass,
        source: &OwnedSourceToken,
    ) -> anyhow::Result<SaturationObservation> {
        let (before_events, before_bytes) = self.audit_occupancy();
        for accepted in 0..512u64 {
            let request = self.fill_request(class, accepted)?;
            let before_attempt = self.rows(0);
            match self.attempt_fill(class, source, &request) {
                Ok(()) => {
                    let (events, bytes) = self.audit_occupancy();
                    ensure(
                        events
                            == u64::try_from(before_attempt.chain.0)?
                                .checked_add(1)
                                .context("fixture event count overflow")?
                            && bytes > u64::try_from(before_attempt.quota)?,
                    )?;
                }
                Err(error) => {
                    require_saturation_cause(class, error)?;
                    ensure(accepted > 0 && self.rows(0) == before_attempt)?;
                    let (at_events, at_bytes) = self.audit_occupancy();
                    let event_limit = self.saturation_event_limit(class)?;
                    ensure(
                        at_events == event_limit
                            && at_events.checked_sub(before_events) == Some(accepted)
                            && at_bytes > before_bytes,
                    )?;
                    let repeat = self
                        .attempt_fill(class, source, &request)
                        .err()
                        .context("the same refused fill operation unexpectedly succeeded")?;
                    require_saturation_cause(class, repeat)?;
                    ensure(self.rows(0) == before_attempt)?;
                    return Ok(SaturationObservation {
                        accepted,
                        before_events,
                        before_bytes,
                        at_events,
                        at_bytes,
                        event_limit,
                    });
                }
            }
        }
        anyhow::bail!("bounded audit filler did not reach the exact capacity boundary")
    }
    pub(super) fn saturate_audit(&self, class: FillClass) -> anyhow::Result<SaturationObservation> {
        self.saturate_using_source(class, &self.sources[0])
    }
    pub(super) fn saturate_audit_with_foreign_source(
        &self,
        class: FillClass,
    ) -> anyhow::Result<SaturationObservation> {
        self.saturate_using_source(class, &self.sources[1])
    }
    pub(super) fn audit_occupancy(&self) -> (u64, u64) {
        let db = self.stores[0].db.lock().unwrap();
        let (events, serialized_bytes): (i64, i64) = db
            .query_row(
                "SELECT count(*),coalesce(sum(length(CAST(payload AS BLOB))),0) FROM events",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let quota_bytes: i64 = db
            .query_row("SELECT bytes FROM quota WHERE id=1", [], |r| r.get(0))
            .unwrap();
        let events = u64::try_from(events)
            .context("fixture event count is negative")
            .unwrap();
        let serialized_bytes = u64::try_from(serialized_bytes)
            .context("fixture serialized byte count is negative")
            .unwrap();
        let quota_bytes = u64::try_from(quota_bytes)
            .context("fixture quota byte count is negative")
            .unwrap();
        assert_eq!(events, u64::try_from(audit_head(&db).unwrap().0).unwrap());
        assert_eq!(serialized_bytes, quota_bytes);
        (events, quota_bytes)
    }
    pub(super) fn reservation(
        &self,
        selector: &EgressPolicySelectorV1,
    ) -> anyhow::Result<Option<(u64, u64)>> {
        let (kind, id) = selector.sql();
        let reservation:Option<(i64,i64)>=self.stores[0].db.lock().unwrap().query_row("SELECT events,bytes FROM egress_policy_reservations WHERE scope_kind=?1 AND scope_id=?2",params![kind,id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        reservation
            .map(|(events, bytes)| -> anyhow::Result<(u64, u64)> {
                Ok((
                    u64::try_from(events).context("fixture reservation event count is negative")?,
                    u64::try_from(bytes).context("fixture reservation byte count is negative")?,
                ))
            })
            .transpose()
    }
    pub(super) fn exhaust_policy_audit(&self) {
        self.saturate_audit(FillClass::Identity).unwrap();
    }
    pub(super) fn force_sqlite_full(&self) {
        let db = self.stores[0].db.lock().unwrap();
        let pages: i64 = db
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .unwrap();
        db.pragma_update(None, "max_page_count", pages).unwrap();
    }
    fn session_grant(
        &self,
        selector: &EgressPolicySelectorV1,
        active: bool,
        revision: u64,
    ) -> crate::identity::ResourceGrantV1 {
        let EgressPolicySelectorV1::Session(id) = selector else {
            panic!("session fixture requires a session")
        };
        crate::identity::ResourceGrantV1 {
            version: 1,
            tenant_id: "A".into(),
            organization_scope: self.membership.organization_scope.clone(),
            resource: crate::identity::ResourceRefV1 {
                kind: crate::identity::ResourceKindV1::Session,
                resource_id: id.clone(),
            },
            owner: self.account.principal.clone(),
            revision,
            active,
            shares: vec![],
        }
    }
    pub(super) fn create_session_in_org(
        &self,
        selector: &EgressPolicySelectorV1,
        organization_scope: &str,
    ) {
        let EgressPolicySelectorV1::Session(id) = selector else {
            panic!("session required")
        };
        let owner_principal = if organization_scope == self.membership.organization_scope {
            self.account.principal.clone()
        } else {
            use crate::identity::{
                HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, MembershipV1, PrincipalRefV1,
            };
            let owner_account = HumanAccountV1 {
                version: 1,
                principal: PrincipalRefV1::HumanLocal {
                    installation_id: self.installation_id.to_string(),
                    account_id: Uuid::new_v4().to_string(),
                },
                display_name: format!("Synthetic session owner {organization_scope}"),
                revision: 1,
                active: true,
            };
            let owner_membership = MembershipV1 {
                version: 1,
                membership_id: Uuid::new_v4().to_string(),
                principal: owner_account.principal.clone(),
                tenant_id: "A".into(),
                organization_scope: organization_scope.to_owned(),
                revision: 1,
                active: true,
                capabilities: std::collections::BTreeSet::from([
                    HumanCapabilityV1::ReadMetadata,
                    HumanCapabilityV1::LaunchSession,
                ]),
            };
            mutate(
                &self.owner,
                &self.sources[0],
                &self.stores[0],
                identity_actor(self.native, self.installation_id),
                IdentityChangeV1::Account {
                    expected_revision: 0,
                    account: owner_account.clone(),
                },
            );
            mutate(
                &self.owner,
                &self.sources[0],
                &self.stores[0],
                identity_actor(self.native, self.installation_id),
                IdentityChangeV1::Membership {
                    expected_revision: 0,
                    membership: owner_membership,
                },
            );
            owner_account.principal
        };
        {
            let epoch = self.owner.try_write_epoch().unwrap();
            let access = HumanSourceAccess::write(&epoch, &self.sources[0]).unwrap();
            let store = &self.stores[0];
            let mut db = store.db.lock().unwrap();
            let tx = store
                .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
                .unwrap();
            let mut event = Event::new("fixture.session_created");
            event.session_id = Some(id.clone());
            let (event, payload) = store.prepare_event(event).unwrap();
            store.append_in_transaction(&tx, event, payload).unwrap();
            store.commit_checked(tx).unwrap();
        }
        let mut grant = self.session_grant(selector, true, 1);
        grant.organization_scope = organization_scope.to_owned();
        grant.owner = owner_principal;
        mutate(
            &self.owner,
            &self.sources[0],
            &self.stores[0],
            identity_actor(self.native, self.installation_id),
            crate::identity::IdentityChangeV1::ResourceGrant {
                expected_revision: 0,
                grant,
            },
        );
    }
    pub(super) fn create_org_admin_scope(
        &self,
        organization_scope: &str,
    ) -> crate::identity::AuthorizedScopeV1 {
        use crate::identity::{
            ContextModeV1, HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, MembershipV1,
            PrincipalRefV1,
        };
        let account = HumanAccountV1 {
            version: 1,
            principal: PrincipalRefV1::HumanLocal {
                installation_id: self.installation_id.to_string(),
                account_id: Uuid::new_v4().to_string(),
            },
            display_name: format!("Synthetic operator {organization_scope}"),
            revision: 1,
            active: true,
        };
        let membership = MembershipV1 {
            version: 1,
            membership_id: Uuid::new_v4().to_string(),
            principal: account.principal.clone(),
            tenant_id: "A".into(),
            organization_scope: organization_scope.to_owned(),
            revision: 1,
            active: true,
            capabilities: [
                HumanCapabilityV1::ReadMetadata,
                HumanCapabilityV1::ReadContent,
                HumanCapabilityV1::ReadTenantMetadata,
                HumanCapabilityV1::ApproveEgress,
            ]
            .into_iter()
            .collect(),
        };
        let actor = identity_actor(self.native, self.installation_id);
        for change in [
            IdentityChangeV1::Account {
                expected_revision: 0,
                account: account.clone(),
            },
            IdentityChangeV1::Membership {
                expected_revision: 0,
                membership: membership.clone(),
            },
        ] {
            mutate(
                &self.owner,
                &self.sources[0],
                &self.stores[0],
                actor.clone(),
                change,
            );
        }
        let epoch = self.owner.try_read_epoch().unwrap();
        let access = HumanSourceAccess::read(&epoch, &self.sources[0]).unwrap();
        self.stores[0]
            .modern_authorize_human_context(
                &access,
                &account.principal,
                &membership.membership_id,
                membership.revision,
                ContextModeV1::Administration,
            )
            .unwrap()
    }
    pub(super) fn inspect(
        &self,
        selector: EgressPolicySelectorV1,
    ) -> anyhow::Result<crate::control::egress_policy::EgressPolicyInspectionV1> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.sources[0])?;
        let scope = self.current_scope(&access);
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let request =
            crate::control::egress_policy::EgressPolicyInspectionRequestV1::new(selector)?;
        self.stores[0].modern_egress_policy_inspection(&access, &scope, generation, &request)
    }
    pub(super) fn inspect_as(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        selector: EgressPolicySelectorV1,
    ) -> anyhow::Result<crate::control::egress_policy::EgressPolicyInspectionV1> {
        let epoch = self.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &self.sources[0])?;
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let request =
            crate::control::egress_policy::EgressPolicyInspectionRequestV1::new(selector)?;
        self.stores[0].modern_egress_policy_inspection(&access, scope, generation, &request)
    }
    pub(super) fn install_as(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        request: &EgressReplacePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        let source = &self.sources[0];
        let access = HumanSourceAccess::write(&epoch, source)?;
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let expected = crate::control::egress_policy::EgressPolicyExpectedScopeV1::new(
            self.stores[0].tenant_id(),
            &source.descriptor().durable_namespace_id.to_string(),
        )?;
        self.stores[0]
            .egress_replace_policy_scoped(&epoch, source, scope, &expected, generation, request)
    }
    pub(super) fn revoke_as(
        &self,
        scope: &crate::identity::AuthorizedScopeV1,
        request: &EgressRevokePolicyV1,
    ) -> anyhow::Result<EgressPolicyReceiptV1> {
        let epoch = self.owner.try_write_epoch()?;
        let source = &self.sources[0];
        let access = HumanSourceAccess::write(&epoch, source)?;
        let generation = self.stores[0].modern_discovery_generation(&access)?;
        let expected = crate::control::egress_policy::EgressPolicyExpectedScopeV1::new(
            self.stores[0].tenant_id(),
            &source.descriptor().durable_namespace_id.to_string(),
        )?;
        self.stores[0]
            .egress_revoke_policy_scoped(&epoch, source, scope, &expected, generation, request)
    }
    pub(super) fn create_session(&self, selector: &EgressPolicySelectorV1) {
        let EgressPolicySelectorV1::Session(id) = selector else {
            panic!("session required")
        };
        {
            let epoch = self.owner.try_write_epoch().unwrap();
            let access = HumanSourceAccess::write(&epoch, &self.sources[0]).unwrap();
            let store = &self.stores[0];
            let mut db = store.db.lock().unwrap();
            let tx = store
                .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
                .unwrap();
            let mut event = Event::new("fixture.session_created");
            event.session_id = Some(id.clone());
            let (event, payload) = store.prepare_event(event).unwrap();
            store.append_in_transaction(&tx, event, payload).unwrap();
            store.commit_checked(tx).unwrap();
        }
        mutate(
            &self.owner,
            &self.sources[0],
            &self.stores[0],
            identity_actor(self.native, self.installation_id),
            crate::identity::IdentityChangeV1::ResourceGrant {
                expected_revision: 0,
                grant: self.session_grant(selector, true, 1),
            },
        );
    }
    pub(super) fn end_session(&self, selector: &EgressPolicySelectorV1) {
        mutate(
            &self.owner,
            &self.sources[0],
            &self.stores[0],
            identity_actor(self.native, self.installation_id),
            crate::identity::IdentityChangeV1::ResourceGrant {
                expected_revision: 1,
                grant: self.session_grant(selector, false, 2),
            },
        );
    }
    pub(super) fn current_intersection_allows(
        &self,
        selector: &EgressPolicySelectorV1,
        destination: &str,
    ) -> bool {
        let db = self.stores[0].db.lock().unwrap();
        let p = replay(&db).unwrap();
        let Some(tenant) = p.heads.get(&EgressPolicySelectorV1::Tenant) else {
            return false;
        };
        let Some(session) = p.heads.get(selector) else {
            return false;
        };
        tenant.state == EgressPolicyStateV1::Active
            && session.state == EgressPolicyStateV1::Active
            && matches!(
                tenant.policy.core().unwrap().evaluate(
                    &session.policy.core().unwrap(),
                    &Authority::parse_connect(destination).unwrap(),
                    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap()
                ),
                crate::egress::PolicyDecision::PolicyAllowed(_)
            )
    }
    pub(super) fn corrupt_projection(&self, table: &str) {
        let db = self.stores[0].db.lock().unwrap();
        let sql = match table {
            "egress_policy_meta" => "UPDATE egress_policy_meta SET limits_json='{}'",
            "egress_policy_heads" => "UPDATE egress_policy_heads SET epoch=epoch+1",
            "egress_policy_operations" => "UPDATE egress_policy_operations SET receipt_json='{}'",
            "egress_policy_reservations" => "DELETE FROM egress_policy_reservations",
            "egress_policy_revisions" => {
                "UPDATE egress_policy_revisions SET policy_digest=printf('%064d',0)"
            }
            _ => panic!("unknown fixture projection"),
        };
        db.execute(sql, []).unwrap();
    }
}

fn identity_actor(native: bool, installation_id: Uuid) -> crate::identity::PrincipalRefV1 {
    if native {
        crate::identity::PrincipalRefV1::trusted_control(
            installation_id,
            crate::identity::TrustedControlComponentV1::Installer,
        )
    } else {
        crate::identity::PrincipalRefV1::LegacyControl {
            credential_id: "synthetic-control".into(),
            role: crate::identity::LegacyControlRoleV1::Runner,
        }
    }
}

fn mutate(
    owner: &OwnedHumanSources,
    source: &OwnedSourceToken,
    store: &Store,
    actor: crate::identity::PrincipalRefV1,
    change: crate::identity::IdentityChangeV1,
) {
    let epoch = owner.try_write_epoch().unwrap();
    let mutation = crate::identity::IdentityMutationV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        actor,
        change,
    };
    store
        .mutate_identity_scoped(&epoch, source, &mutation)
        .unwrap();
}

fn append_history_event(
    store: &Store,
    owner: &OwnedHumanSources,
    source: &OwnedSourceToken,
    kind: &str,
) -> anyhow::Result<()> {
    let epoch = owner.try_write_epoch()?;
    let access = HumanSourceAccess::write(&epoch, source)?;
    let mut db = store.db.lock().unwrap();
    let tx = store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
    let mut event = Event::new(kind);
    event.coverage = "native".into();
    let (event, payload) = store.prepare_event(event)?;
    store.append_in_transaction(&tx, event, payload)?;
    store.commit_checked(tx)
}

/// Test-only SQLite seed advancing legacy fixture stores from 14 to 15
/// without invoking removed production migration entrypoints.
fn migrate15(base: &BaseFixture, limits: &EgressStoreLimitsV1) {
    let migration_id = Uuid::new_v4();
    for (store, source) in base.stores.iter().zip(&base.plan.target.sources) {
        let mut db = store.db.lock().unwrap();
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let prefix = audit_head(&tx).unwrap();
        let anchor = authority::replay(&tx).unwrap();
        let g = Genesis {
            version: 1,
            from_format: Some(14),
            format: 15,
            migration_id: Some(migration_id),
            first_receipt: None,
            tenant_id: store.tenant_id().into(),
            source_id: source.source_id,
            namespace: source.durable_namespace_id,
            source_anchor: anchor.anchor_receipt,
            previous_seq: prefix.0,
            previous_hash: prefix.1,
            limits: limits.clone(),
        };
        let clock = workload::capture_control_time(&tx).unwrap();
        let prepared = genesis::prepare(store, &g, &clock).unwrap();
        for (_, _, sql) in SCHEMA {
            tx.execute_batch(sql).unwrap();
        }
        tx.pragma_update(None, "user_version", 15).unwrap();
        genesis::append(store, &tx, prepared, &clock, limits).unwrap();
        tx.commit().unwrap();
    }
}

pub(crate) struct OwnedControlFixture {
    base: BaseFixture,
    bundle: Option<crate::human_authority::startup::HumanOwnedStartupBundle>,
    operator_a_token: String,
    operator_b_token: String,
    operator_a_membership: crate::identity::MembershipV1,
}

fn owned_control_startup_request(
    base: &BaseFixture,
    closure: &HumanAuthorityClosureV1,
    manifest: PrivateFile,
) -> crate::human_authority::startup::HumanOwnedStartupRequest {
    use crate::human_authority::startup::{HumanOwnedSourceOptions, HumanOwnedStartupRequest};

    let redactor = Redactor::new(vec!["synthetic-A-viewer".into()]);
    let configuration = HumanSourcesConfigurationV1::new(
        closure.sources.clone(),
        closure.configuration.clone(),
        base.configuration_files.clone(),
    )
    .unwrap();
    let sources = closure
        .sources
        .iter()
        .map(|source| {
            let capacity = AuditCapacityPolicyV1::resolved(10_000);
            (
                source.source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor: redactor.clone(),
                    max_events: 10_000,
                    workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
                    capacity,
                    retention: crate::relay::RelayRetentionPolicyV1::default(),
                },
            )
        })
        .collect();
    HumanOwnedStartupRequest {
        manifest,
        configuration,
        sources,
    }
}

impl OwnedControlFixture {
    pub(crate) fn take_startup(
        &mut self,
    ) -> crate::human_authority::startup::HumanOwnedStartupBundle {
        self.bundle
            .take()
            .expect("fixture startup may be consumed once")
    }

    pub(crate) fn operator_token(&self) -> &str {
        &self.operator_a_token
    }

    pub(crate) fn operator_b_token(&self) -> &str {
        &self.operator_b_token
    }

    pub(crate) fn operator_a_membership(&self) -> &crate::identity::MembershipV1 {
        &self.operator_a_membership
    }

    pub(crate) fn reopen_claim_copy(
        &self,
        original: crate::human_authority::startup::HumanOwnedStartupBundle,
        source_id: Uuid,
        copy: &std::path::Path,
    ) -> crate::human_authority::startup::HumanOwnedStartupBundle {
        use crate::human_authority::startup::{
            HumanOwnedStartupBundle, observe_human_storage_binding,
        };

        let mut closure = original.owner.closure().clone();
        drop(original);
        let descriptor = closure
            .sources
            .iter_mut()
            .find(|source| source.source_id == source_id)
            .unwrap();
        let copied_binding = observe_human_storage_binding(copy).unwrap();
        assert_ne!(
            copied_binding.source_identity(),
            descriptor.storage_binding.source_identity()
        );
        descriptor.storage_binding = copied_binding;
        closure.closure_revision += 1;
        closure.closure_digest = closure.compute_digest().unwrap();
        // Only a fixture publishes this manifest. Startup must validate the
        // preserved anchor against the new physical binding itself.
        let config =
            Directory::open_existing(self.base.plan_file.path().parent().unwrap()).unwrap();
        let manifest = config
            .persistent_create("claim-copy.json", &serde_json::to_vec(&closure).unwrap())
            .unwrap();
        HumanOwnedStartupBundle::open(owned_control_startup_request(
            &self.base, &closure, manifest,
        ))
        .unwrap()
    }
}

fn provision_fixture_operator(
    bundle: &crate::human_authority::startup::HumanOwnedStartupBundle,
    source_index: usize,
    tenant_id: &str,
    bearer: &str,
    account_id: Uuid,
    membership_id: Uuid,
) -> crate::identity::MembershipV1 {
    use crate::identity::{
        HumanAccountV1, HumanCapabilityV1, IdentityChangeV1, LocalCredentialV1, MembershipV1,
        PrincipalRefV1,
    };
    use sha2::{Digest, Sha256};
    let source = bundle
        .owner
        .source_token(bundle.owner.closure().sources[source_index].source_id)
        .unwrap();
    let store = bundle.stores.get(&source.source_id()).unwrap();
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: bundle.owner.closure().installation_id.to_string(),
        account_id: account_id.to_string(),
    };
    let account = HumanAccountV1 {
        version: 1,
        principal: principal.clone(),
        display_name: format!("Synthetic operator {tenant_id}"),
        revision: 1,
        active: true,
    };
    let credential = LocalCredentialV1 {
        version: 1,
        credential_id: Uuid::new_v4().to_string(),
        principal: principal.clone(),
        sha256_digest: hex::encode(Sha256::digest(bearer.as_bytes())),
        revision: 1,
        active: true,
        expires_at: None,
    };
    let membership = MembershipV1 {
        version: 1,
        membership_id: membership_id.to_string(),
        principal,
        tenant_id: tenant_id.into(),
        organization_scope: "synthetic-org".into(),
        revision: 1,
        active: true,
        capabilities: [
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
            HumanCapabilityV1::ReadTenantMetadata,
            HumanCapabilityV1::ApproveEgress,
        ]
        .into_iter()
        .collect(),
    };
    for change in [
        IdentityChangeV1::Account {
            expected_revision: 0,
            account,
        },
        IdentityChangeV1::Credential {
            expected_revision: 0,
            binding: credential,
        },
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: membership.clone(),
        },
    ] {
        mutate(
            &bundle.owner,
            &source,
            store,
            identity_actor(false, bundle.owner.closure().installation_id),
            change,
        );
    }
    membership
}

impl Store {
    pub(crate) fn owned_control_fixture_for_test(format: u32) -> OwnedControlFixture {
        Self::owned_control_fixture_with_legacy_setup_for_test(format, |_| {})
    }

    pub(crate) fn owned_control_fixture_with_legacy_setup_for_test(
        format: u32,
        setup: impl FnOnce(&Store),
    ) -> OwnedControlFixture {
        use crate::human_authority::startup::HumanOwnedStartupBundle;
        assert_eq!(format, 15, "SQLite format 14 was removed in V1");
        let base = BaseFixture::new(&["A", "B"]);
        // Test-only causal setup on the actual live legacy A Store, before
        // owned migration/startup deliberately reopen an inactive lease.
        setup(&base.stores[0]);
        for (index, store) in base.stores.iter().enumerate() {
            if !store.human_rights_installed().unwrap() {
                store
                    .migrate_human_rights_v2(
                        &base
                            .root
                            .path()
                            .join(format!("before-rights-{index}.sqlite")),
                    )
                    .unwrap();
            }
        }
        let anchors = base.migrate_all();
        if format == 15 {
            migrate15(&base, &EgressStoreLimitsV1::default());
        }
        let owner = base.owner(&anchors, "a0-active.json", format);
        let closure = owner.closure().clone();
        // Release the actual temporary owner before the genuine startup opens
        // its retained consumer and CAS incarnation. No lock is fabricated.
        drop(owner);
        let manifest = PrivateFile::open(
            &base.root.path().join("configuration/a0-active.json"),
            1024 * 1024,
        )
        .unwrap();
        let bundle =
            HumanOwnedStartupBundle::open(owned_control_startup_request(&base, &closure, manifest))
                .unwrap();
        let operator_a_token = crate::identity::generate_local_credential().unwrap();
        let operator_b_token = crate::identity::generate_local_credential().unwrap();
        let operator_a_membership = provision_fixture_operator(
            &bundle,
            0,
            "A",
            &operator_a_token,
            Uuid::from_u128(0xA101),
            Uuid::from_u128(0xA102),
        );
        let _ = provision_fixture_operator(
            &bundle,
            1,
            "B",
            &operator_b_token,
            Uuid::from_u128(0xB101),
            Uuid::from_u128(0xB102),
        );
        OwnedControlFixture {
            base,
            bundle: Some(bundle),
            operator_a_token,
            operator_b_token,
            operator_a_membership,
        }
    }

    pub(crate) fn assert_owned_egress_format_for_test(
        &self,
        epoch: &crate::human_authority::HumanSourcesReadEpoch,
        source: &OwnedSourceToken,
        expected_format: u32,
    ) -> (String, bool) {
        let access = HumanSourceAccess::read(epoch, source).unwrap();
        let mut db = self.db.try_lock().unwrap();
        let tx = self
            .begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)
            .unwrap();
        let actual: u32 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(actual, expected_format);
        let namespace = authority::namespace(&tx).unwrap().to_string();
        if matches!(expected_format, 15 | 16) {
            let anchored: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM egress_policy_meta m JOIN events e ON e.seq=m.genesis_seq AND e.hash=m.genesis_hash WHERE m.singleton=1)",
                [], |row| row.get(0),
            ).unwrap();
            assert!(
                anchored,
                "format15/16 must come from its actual anchored E1 genesis/migration"
            );
        }
        let active = tx.lease.active;
        self.commit_checked(tx).unwrap();
        epoch.check().unwrap();
        (namespace, active)
    }
}

// Exact retained-connection probes for A0 negative fixtures only.
impl Store {
    #[cfg(test)]
    pub(crate) fn owned_control_set_busy_timeout_for_test(
        &self,
        milliseconds: u64,
    ) -> anyhow::Result<()> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("fixture Store mutex poisoned"))?;
        db.busy_timeout(std::time::Duration::from_millis(milliseconds))?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn owned_control_busy_timeout_for_test(&self) -> anyhow::Result<i64> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("fixture Store mutex poisoned"))?;
        Ok(db.pragma_query_value(None, "busy_timeout", |row| row.get(0))?)
    }
}

// Keep the real audit-private migration call inside its test-only module.
impl Store {
    #[cfg(test)]
    pub(crate) fn owned_control_migrate_legacy_fixture_for_test(
        &self,
        backups: &std::path::Path,
    ) -> anyhow::Result<()> {
        for target in 3..=13 {
            self.migrate_control_version(
                &backups.join(format!("history-{target}.sqlite")),
                target - 1,
                target,
            )?;
        }
        Ok(())
    }
}
