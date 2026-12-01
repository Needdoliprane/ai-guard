//! Reopen one complete, already provisioned human source union.
//! Configuration is expected input; actual retained source APIs prove startup.
use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, NativeContentsPreflight, ReviewStoreStartup, Store,
        WorkloadAuditPolicyV1,
        authentication::{
            AuthenticationAudit, AuthenticationAuditPolicyV1, AuthenticationCapacityPlanV1,
            AuthenticationReviewStartup,
        },
    },
    control::Source16EgressLimitsV1,
    control_fs::SQLITE_INITIALIZATION_LOCK_NAME,
    redaction::Redactor,
};
use anyhow::{Result, ensure};

/// A metadata snapshot for expected configuration only. It owns no lock or
/// SQLite connection and cannot authenticate a source across this TOCTOU gap.
/// acquire/startup must revalidate the real retained filesystem and source.
pub fn observe_human_storage_binding(path: &std::path::Path) -> Result<SourceStorageBindingV1> {
    let path = crate::control_fs::absolute_path(path)?;
    let parent_path = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("human binding parent absent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("human binding name absent"))?;
    let parent = Directory::open_existing(parent_path)?;
    let (parent_device, parent_inode) = parent.physical_identity()?;
    let (source_device, source_inode) = parent
        .private_entry(name)?
        .ok_or_else(|| anyhow::anyhow!("human binding source absent"))?
        .physical_identity();
    parent.revalidate()?;
    Ok(SourceStorageBindingV1 {
        parent_path: parent_path.to_owned(),
        file_name: name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("human binding filename invalid"))?
            .to_owned(),
        parent_device,
        parent_inode,
        source_device,
        source_inode,
    })
}

/// Resolved from the retained control configuration by the operator loader.
/// These values select limits, never request identity or permission.
pub enum HumanOwnedSourceOptions {
    TenantStore {
        redactor: Redactor,
        max_events: u64,
        capacity: AuditCapacityPolicyV1,
        workload: WorkloadAuditPolicyV1,
        retention: crate::relay::RelayRetentionPolicyV1,
    },
    AuthenticationLedger {
        redactor: Redactor,
        policy: AuthenticationAuditPolicyV1,
        capacity_plan: AuthenticationCapacityPlanV1,
    },
    /// An owned MySQL tenant source. The trusted loader builds the unopened
    /// Store from the private registry; startup checks it against the
    /// retained closure, opens it and records its Review incarnation.
    #[cfg(feature = "mysql-storage")]
    MysqlTenantStore {
        tenant: std::sync::Arc<crate::tenant_store::MysqlTenant>,
    },
}

pub struct HumanOwnedStartupRequest {
    pub manifest: PrivateFile,
    pub configuration: HumanSourcesConfigurationV1,
    pub sources: BTreeMap<Uuid, HumanOwnedSourceOptions>,
}

/// A native OIDC installation keeps its databases at their final paths while
/// setup works. Its retained registry locates the publication root even if the
/// caller supplies a manifest from elsewhere. This only checks the location;
/// the Owner and the source openers still verify the files and SQLite facts.
/// Retain the ordinary published directory for its durability check under the Owner.
fn check_setup_publication(
    request: &HumanOwnedStartupRequest,
    setup_stage: Option<&Directory>,
) -> Result<Option<Directory>> {
    let registry = request
        .configuration
        .files
        .get(&HumanConfigurationFileKindV1::ControlConfiguration)
        .ok_or(HumanAuthorityFailure::ConfigurationMismatch)?;
    let root = Directory::open_existing(
        registry
            .path()
            .parent()
            .ok_or(HumanAuthorityFailure::ConfigurationMismatch)?,
    )?;
    if root
        .private_entry(OsStr::new(crate::setup::NATIVE_OIDC_SETUP_MARKER))?
        .is_none()
    {
        ensure!(
            setup_stage.is_none(),
            HumanAuthorityFailure::ConfigurationMismatch
        );
        return Ok(None);
    }
    let control = &request
        .configuration
        .configuration
        .files
        .iter()
        .find(|file| file.kind == HumanConfigurationFileKindV1::ControlConfiguration)
        .ok_or(HumanAuthorityFailure::ConfigurationMismatch)?
        .storage_binding;
    let (parent_id, registry_entry) =
        root.private_entry_same_mount_with_parent(OsStr::new(&control.file_name))?;
    ensure!(
        registry.path().as_os_str() == control.path().as_os_str()
            && parent_id == control.parent_identity()
            && registry_entry.physical_identity() == control.source_identity(),
        HumanAuthorityFailure::StorageBindingMismatch
    );
    let closure = HumanAuthorityClosureV1::from_bytes(request.manifest.bytes())?;
    let stage_name = format!("closure-stage-{}", closure.closure_id);
    let leaf = if setup_stage.is_some() {
        stage_name.as_str()
    } else {
        "closure"
    };
    let path = root.path().join(leaf).join("manifest.json");
    ensure!(
        request.manifest.path().as_os_str() == path.as_os_str(),
        HumanAuthorityFailure::ConfigurationMismatch
    );
    let directory = root.open_existing_child(leaf)?;
    root.require_same_mount_child(&directory)?;
    directory.private_entry_same_mount(OsStr::new("manifest.json"))?;
    if let Some(stage) = setup_stage {
        ensure!(
            stage.path().as_os_str() == directory.path().as_os_str()
                && stage.physical_identity()? == directory.physical_identity()?,
            HumanAuthorityFailure::StorageBindingMismatch
        );
        root.require_absent_child("closure")?;
        Ok(None)
    } else {
        root.require_absent_child(&stage_name)?;
        Ok(Some(directory))
    }
}

/// Public, data-free reasons for stopping native SQLite16 before any writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeStore16StartupRefusal {
    AttributedReplayRequired,
    AuthenticationPreflightUnavailable,
    /// A `-journal`, `-wal` or `-shm` file sits next to a tenant Store16, for
    /// example the rollback journal of a write interrupted by a crash.
    SqliteCompanionPresent,
    /// The serving owned gateway does not serve a Store16 tenant yet: its
    /// credential registry still requires the retired technical envelope
    /// (R19/R20). It refuses before opening any source.
    OwnedGatewayUnavailable,
}

impl std::fmt::Display for NativeStore16StartupRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AttributedReplayRequired => {
                "Native SQLite16 startup requires attributed replay of E2 activity."
            }
            Self::AuthenticationPreflightUnavailable => {
                "Native SQLite16 startup with Auth5 requires a read-only authentication preflight."
            }
            Self::OwnedGatewayUnavailable => {
                "The owned gateway does not serve a native SQLite16 tenant Store in this build. It stopped before opening any source; nothing was written."
            }
            Self::SqliteCompanionPresent => {
                "Native SQLite16 startup found a SQLite journal, WAL or shared-memory file next to a tenant Store. Stop every consumer, preserve the files and follow the documented recovery before restarting."
            }
        })
    }
}

impl std::error::Error for NativeStore16StartupRefusal {}

/// No public owner/Store getter: only the adopted gateway constructor consumes
/// this result. An intermediate source is never published after partial CAS.
pub struct HumanOwnedStartupBundle {
    pub(crate) owner: OwnedHumanSources,
    pub(crate) stores: BTreeMap<Uuid, Store>,
    /// Opened owned MySQL tenant sources, each with its retained token.
    #[cfg(feature = "mysql-storage")]
    pub(crate) mysql_stores: BTreeMap<
        Uuid,
        (
            OwnedMysqlSourceToken,
            std::sync::Arc<crate::tenant_store::MysqlTenant>,
        ),
    >,
    pub(crate) authentication: Option<AuthenticationAudit>,
    pub(crate) gateway_oidc: Option<(ResolvedHumanOidcPublicV1, Option<PrivateFile>)>,
    pub(crate) transferred: bool,
}

// Startup source value contract; keep the by-value shape.
#[allow(clippy::large_enum_variant)]
enum Opening {
    Store(ReviewStoreStartup),
    Authentication(AuthenticationReviewStartup),
}

impl HumanOwnedStartupBundle {
    /// Attach the provider resolved from the same private files as this closure.
    /// Maintenance and offline consumers can retain Auth5 without serving OIDC.
    pub fn with_gateway_oidc(mut self, public: ResolvedHumanOidcPublicV1) -> Result<Self> {
        let configuration = &self.owner.closure().configuration;
        let selected = configuration
            .oidc
            .as_ref()
            .ok_or(HumanAuthorityFailure::ConfigurationMismatch)?;
        ensure!(
            self.authentication.is_some()
                && selected.mapping_revision == public.mapping_revision()
                && selected.public_config_digest == public_oidc_digest_v1(&public)?,
            HumanAuthorityFailure::ConfigurationMismatch
        );
        let trust_binding = configuration
            .files
            .iter()
            .find(|file| file.kind == HumanConfigurationFileKindV1::OidcTrustBundle);
        let trust = match (public.requires_trust_bundle(), trust_binding) {
            (true, Some(binding)) => {
                let held = self
                    .owner
                    .owner
                    .configuration_files
                    .iter()
                    .find(|held| held.binding == binding.storage_binding)
                    .ok_or(HumanAuthorityFailure::ConfigurationMismatch)?;
                Some(held.file.clone())
            }
            (false, None) => None,
            _ => return Err(HumanAuthorityFailure::ConfigurationMismatch.into()),
        };
        self.gateway_oidc = Some((public, trust));
        Ok(self)
    }

    pub fn open(request: HumanOwnedStartupRequest) -> Result<Self> {
        OwnedStartupPreparation::acquire(request, false)?.open(|| Ok(()))
    }

    /// Open an owned union whose tenant SQLite Stores were initialized natively.
    /// All Store origins are checked under the Owner before opening any database
    /// read-write. Existing authentication sources use their usual validation.
    pub fn open_native_sqlite(request: HumanOwnedStartupRequest) -> Result<Self> {
        OwnedStartupPreparation::acquire(request, true)?.open(|| Ok(()))
    }

    /// The exclusive preparer supplies the actual directory it created for this closure.
    pub(crate) fn open_native_oidc_setup(
        request: HumanOwnedStartupRequest,
        stage: &Directory,
    ) -> Result<Self> {
        OwnedStartupPreparation::acquire_for(request, true, Some(stage), &BTreeMap::new())?
            .open(|| Ok(()))
    }

    /// Use the private tenant limits resolved for this exact source union.
    /// Cold preflight runs over every Store16 source before opening any source
    /// read-write; active E2 flow histories still require attributed replay.
    pub fn open_native_sqlite_with_limits(
        request: HumanOwnedStartupRequest,
        limits: &BTreeMap<Uuid, Source16EgressLimitsV1>,
    ) -> Result<Self> {
        let expected: BTreeSet<_> = request
            .configuration
            .sources
            .iter()
            .filter(|source| {
                source.kind == HumanSourceKindV1::TenantStore && source.required_format == 16
            })
            .map(|source| source.source_id)
            .collect();
        ensure!(
            expected == limits.keys().copied().collect(),
            "SQLite16 limits differ from the tenant source union"
        );
        if limits.is_empty() {
            return Self::open_native_sqlite(request);
        }
        for source in &request.configuration.sources {
            let options = request.sources.get(&source.source_id);
            ensure!(
                matches!(
                    (source.kind, source.required_format, options),
                    (
                        HumanSourceKindV1::TenantStore,
                        15 | 16,
                        Some(HumanOwnedSourceOptions::TenantStore { .. })
                    ) | (
                        HumanSourceKindV1::AuthenticationLedger,
                        5,
                        Some(HumanOwnedSourceOptions::AuthenticationLedger { .. })
                    )
                ),
                "configured source options differ from the SQLite16 profile"
            );
        }
        let preflight = OwnedStartupPreparation::acquire_with_limits(request, true, limits)?;
        let has_auth = preflight
            .owner
            .closure()
            .sources
            .iter()
            .any(|source| source.kind == HumanSourceKindV1::AuthenticationLedger);
        if has_auth {
            preflight.owner.begin_close();
            return Err(NativeStore16StartupRefusal::AuthenticationPreflightUnavailable.into());
        }
        // Every Store16 of the union passed its cold preflight under this
        // Owner; the owned startup now opens them as it opens a Store15.
        preflight.open(|| Ok(()))
    }
}

/// The path-free message of a refused owned opening, shared by the gateway
/// and the offline maintenance commands.
pub const OWNED_STARTUP_REFUSED: &str = "Owned human startup refused. Preserve sources, manifests and credentials. Verify native SQLite Store origins, Auth5 when configured, exact configuration, private files, explicit revisions and durable clocks.";

/// An owned union opened for the offline maintenance of one tenant Store
/// (`audit-retention`, `audit-backup`). It holds every owner lock of the
/// union, but only the selected Store is opened, receives an incarnation and
/// is retained; the other sources stay untouched under the held locks. It
/// exposes no gateway handoff and never runs native activation: the inner
/// startup bundle is private and offers no path to it.
pub(crate) struct HumanOwnedMaintenanceBundle {
    bundle: HumanOwnedStartupBundle,
    source_id: Uuid,
}

impl HumanOwnedMaintenanceBundle {
    pub(crate) fn owner(&self) -> &OwnedHumanSources {
        &self.bundle.owner
    }

    pub(crate) fn source_id(&self) -> Uuid {
        self.source_id
    }

    pub(crate) fn store(&self) -> Result<&Store> {
        self.bundle
            .stores
            .get(&self.source_id)
            .ok_or_else(|| anyhow::anyhow!("maintenance tenant Store absent"))
    }
}

impl HumanOwnedStartupBundle {
    /// Offline maintenance of one native SQLite tenant Store: the same
    /// acquire as `open_native_sqlite` (every owner lock, union preflight),
    /// then only `source_id` is opened. A tenant at its capacity elsewhere in
    /// the union therefore no longer blocks this tenant's maintenance.
    #[cfg(test)]
    pub(crate) fn open_native_sqlite_for_maintenance(
        request: HumanOwnedStartupRequest,
        source_id: Uuid,
    ) -> Result<HumanOwnedMaintenanceBundle> {
        Self::open_native_sqlite_for_maintenance_with_limits(request, source_id, &BTreeMap::new())
    }

    pub(crate) fn open_native_sqlite_for_maintenance_with_limits(
        request: HumanOwnedStartupRequest,
        source_id: Uuid,
        source16_egress_limits: &BTreeMap<Uuid, Source16EgressLimitsV1>,
    ) -> Result<HumanOwnedMaintenanceBundle> {
        let preparation =
            OwnedStartupPreparation::acquire_with_limits(request, true, source16_egress_limits)?;
        ensure!(
            preparation.owner.source_token(source_id)?.descriptor().kind
                == HumanSourceKindV1::TenantStore,
            "maintenance requires a tenant Store of the union"
        );
        let bundle = preparation.open_selected(Some(source_id), || Ok(()))?;
        Ok(HumanOwnedMaintenanceBundle { bundle, source_id })
    }
}

/// Holds the same exclusive installation from read-only preflight through
/// startup. Local enrollment can verify a published receipt without starting it.
pub(crate) struct OwnedStartupPreparation {
    owner: OwnedHumanSources,
    sources: BTreeMap<Uuid, HumanOwnedSourceOptions>,
    require_native: bool,
    /// The union preflight's read-only full content checks, by native Store15 tenant source.
    preflights: BTreeMap<Uuid, NativeContentsPreflight>,
}

impl OwnedStartupPreparation {
    pub(crate) fn for_local_reader(
        request: HumanOwnedStartupRequest,
        source_id: Uuid,
    ) -> Result<(Self, OwnedSourceToken)> {
        let preparation = Self::acquire(request, true)?;
        let source = preparation.owner.source_token(source_id)?;
        ensure!(
            source.descriptor().kind == HumanSourceKindV1::TenantStore,
            "local reader requires a tenant Store"
        );
        Ok((preparation, source))
    }

    pub(crate) fn local_reader_read_epoch(
        &self,
        source: &OwnedSourceToken,
    ) -> Result<HumanSourcesReadEpoch> {
        let epoch = self.owner.try_read_epoch()?;
        epoch.validate_source(source)?;
        Ok(epoch)
    }

    fn acquire(request: HumanOwnedStartupRequest, require_native: bool) -> Result<Self> {
        Self::acquire_for(request, require_native, None, &BTreeMap::new())
    }

    fn acquire_with_limits(
        request: HumanOwnedStartupRequest,
        require_native: bool,
        limits: &BTreeMap<Uuid, Source16EgressLimitsV1>,
    ) -> Result<Self> {
        Self::acquire_for(request, require_native, None, limits)
    }

    fn acquire_for(
        request: HumanOwnedStartupRequest,
        require_native: bool,
        setup_stage: Option<&Directory>,
        limits: &BTreeMap<Uuid, Source16EgressLimitsV1>,
    ) -> Result<Self> {
        // Check exact source set and resolve all policy constraints before
        // SQLite. The owner retains manifest/configuration/physical locks.
        let expected: BTreeSet<_> = request
            .configuration
            .sources
            .iter()
            .map(|source| source.source_id)
            .chain(
                request
                    .configuration
                    .mysql_sources
                    .iter()
                    .map(|source| source.source_id),
            )
            .collect();
        ensure!(
            expected == request.sources.keys().copied().collect(),
            "human startup source union differs"
        );
        #[cfg(not(feature = "mysql-storage"))]
        ensure!(
            request.configuration.mysql_sources.is_empty(),
            "owned MySQL sources require the mysql-storage feature"
        );
        for options in request.sources.values() {
            if let HumanOwnedSourceOptions::TenantStore {
                max_events,
                capacity,
                workload,
                retention,
                ..
            } = options
            {
                capacity.validate(*max_events)?;
                workload.validate(*max_events, capacity)?;
                retention.validate()?;
            } else if let HumanOwnedSourceOptions::AuthenticationLedger { capacity_plan, .. } =
                options
            {
                capacity_plan.validate()?;
            }
        }
        for descriptor in request
            .configuration
            .sources
            .iter()
            .filter(|d| d.kind == HumanSourceKindV1::TenantStore)
        {
            let selected = limits.get(&descriptor.source_id).copied();
            Store::validate_review_startup_profile(
                descriptor.kind,
                descriptor.required_format,
                selected,
            )?;
            // Fresh Store16 genesis provisioned the SQLite lock. Check its name before
            // the Owner can initialize its own lock, then open it again under the Owner.
            if selected.is_some() {
                let parent = open_bound_parent(&descriptor.storage_binding)?;
                ensure!(
                    parent
                        .private_entry(OsStr::new(SQLITE_INITIALIZATION_LOCK_NAME))?
                        .is_some(),
                    "native SQLite16 preflight requires the existing SQLite initialization lock"
                );
            }
        }
        if !limits.is_empty()
            && request
                .configuration
                .sources
                .iter()
                .any(|source| source.kind == HumanSourceKindV1::AuthenticationLedger)
        {
            return Err(NativeStore16StartupRefusal::AuthenticationPreflightUnavailable.into());
        }
        let published = check_setup_publication(&request, setup_stage)?;
        let owner = OwnedHumanSources::acquire(request.manifest, request.configuration)?;
        if let Some(published) = published {
            // The final name can be visible after a rename whose parent sync failed.
            // Confirm that same directory under the physical source locks before SQLite.
            ensure!(
                published.physical_identity()?
                    == owner.owner.manifest_parent.physical_identity()?,
                HumanAuthorityFailure::StorageBindingMismatch
            );
            published.durable_bootstrap()?;
            owner.owner.revalidate()?;
        }
        let mut preflights = BTreeMap::new();
        if require_native {
            for descriptor in &owner.closure().sources {
                if descriptor.kind == HumanSourceKindV1::TenantStore {
                    let source = owner.source_token(descriptor.source_id)?;
                    let selected_limits = limits.get(&descriptor.source_id).copied();
                    if descriptor.required_format == 15 && selected_limits.is_none() {
                        let preflight = Store::preflight_native_review_contents(&source)?;
                        preflights.insert(descriptor.source_id, preflight);
                    } else {
                        let _ = Store::preflight_native_review_startup(&source, selected_limits)?;
                    }
                }
            }
        }
        // Every owned opening refuses V4 and converted Auth4→Auth5 ledgers
        // read-only before any source in the union opens read-write. The
        // Store16+Auth5 refusal keeps its dedicated preflight refusal above.
        if limits.is_empty() {
            for descriptor in &owner.closure().sources {
                if descriptor.kind == HumanSourceKindV1::AuthenticationLedger {
                    let source = owner.source_token(descriptor.source_id)?;
                    let Some(HumanOwnedSourceOptions::AuthenticationLedger {
                        redactor,
                        policy,
                        capacity_plan,
                    }) = request.sources.get(&descriptor.source_id)
                    else {
                        anyhow::bail!("source options kind differs");
                    };
                    AuthenticationAudit::preflight_native_review_startup(
                        &source,
                        policy,
                        capacity_plan,
                        redactor,
                    )?;
                }
            }
        }
        Ok(Self {
            owner,
            sources: request.sources,
            require_native,
            preflights,
        })
    }

    pub(crate) fn open_for_local_reader(
        self,
        check_preparation: impl Fn() -> Result<()>,
    ) -> Result<HumanOwnedStartupBundle> {
        self.open(check_preparation)
    }

    fn open(self, check_preparation: impl Fn() -> Result<()>) -> Result<HumanOwnedStartupBundle> {
        self.open_selected(None, check_preparation)
    }

    /// `selected` opens only that source; `None` opens the whole union.
    fn open_selected(
        self,
        selected: Option<Uuid>,
        check_preparation: impl Fn() -> Result<()>,
    ) -> Result<HumanOwnedStartupBundle> {
        let result = HumanOwnedStartupBundle::open_owned(
            self.owner.clone(),
            self.sources,
            self.require_native,
            selected,
            &self.preflights,
            check_preparation,
        );
        if result.is_err() {
            self.owner.begin_close();
        }
        result
    }
}

impl HumanOwnedStartupBundle {
    fn open_owned(
        owner: OwnedHumanSources,
        mut options: BTreeMap<Uuid, HumanOwnedSourceOptions>,
        require_native: bool,
        selected: Option<Uuid>,
        preflights: &BTreeMap<Uuid, NativeContentsPreflight>,
        check_preparation: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        let mut opened = Vec::new();
        for descriptor in
            owner.closure().sources.iter().filter(|descriptor| {
                selected.is_none_or(|source_id| descriptor.source_id == source_id)
            })
        {
            check_preparation()?;
            let source = owner.source_token(descriptor.source_id)?;
            let configuration = options
                .remove(&descriptor.source_id)
                .ok_or_else(|| anyhow::anyhow!("source options absent"))?;
            let mut opening = match (&configuration, descriptor.kind) {
                (
                    HumanOwnedSourceOptions::TenantStore {
                        redactor,
                        max_events,
                        ..
                    },
                    HumanSourceKindV1::TenantStore,
                ) => {
                    let path = descriptor.storage_binding.path();
                    let tenant = descriptor
                        .tenant_id
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("source tenant absent"))?;
                    Opening::Store(match preflights.get(&descriptor.source_id) {
                        // The union preflight has just checked these contents.
                        Some(preflight) => Store::open_review_startup_preflighted(
                            &path,
                            tenant,
                            redactor.clone(),
                            *max_events,
                            &source,
                            preflight,
                        )?,
                        None => Store::open_review_startup_with_origin(
                            &path,
                            tenant,
                            redactor.clone(),
                            *max_events,
                            &source,
                            require_native,
                        )?,
                    })
                }
                (
                    HumanOwnedSourceOptions::AuthenticationLedger {
                        redactor, policy, ..
                    },
                    HumanSourceKindV1::AuthenticationLedger,
                ) => Opening::Authentication(AuthenticationAudit::open_review_startup(
                    &descriptor.storage_binding.path(),
                    descriptor.installation_id,
                    policy.clone(),
                    redactor.clone(),
                    &source,
                )?),
                _ => anyhow::bail!("source options kind differs"),
            };
            if let (
                Opening::Authentication(audit),
                HumanOwnedSourceOptions::AuthenticationLedger { capacity_plan, .. },
            ) = (&opening, &configuration)
            {
                audit.require_capacity_plan(capacity_plan)?;
            }
            if let (
                Opening::Store(store),
                HumanOwnedSourceOptions::TenantStore {
                    capacity,
                    workload,
                    retention,
                    ..
                },
            ) = (&mut opening, &configuration)
            {
                store.configure_owned_read_policies(
                    capacity.clone(),
                    workload.clone(),
                    retention.clone(),
                )?;
            }
            let floor = match &opening {
                Opening::Store(store) => store.durable_wall_floor()?,
                Opening::Authentication(audit) => audit.durable_wall_floor()?,
            };
            opened.push((source, opening, configuration, floor));
        }
        // A selected opening opens exactly its one file source; an id outside
        // the file sources (a MySQL source, for example) selects nothing.
        ensure!(
            selected.is_none() || opened.len() == 1,
            "selected human source is not a file source of this union"
        );
        // A MySQL source checks its own durable control time floor in the
        // replay of its chain; file sources keep their shared floor here.
        match opened.iter().map(|(_, _, _, floor)| *floor).max() {
            Some(maximum) => ensure!(
                chrono::Utc::now() >= maximum,
                "human startup clock below durable floor"
            ),
            None => ensure!(
                !owner.closure().mysql_sources.is_empty(),
                "empty human source union"
            ),
        }
        let mut stores = BTreeMap::new();
        let mut authentication = None;
        for (source, opening, configuration, _) in opened {
            let epoch = owner.try_write_epoch()?;
            check_preparation()?;
            match (opening, configuration) {
                (Opening::Store(store), HumanOwnedSourceOptions::TenantStore { .. }) => {
                    let revision = store.current_incarnation_revision(&epoch)?;
                    store.append_incarnation(&epoch, &source, Uuid::new_v4(), revision)?;
                    let store = store.retain(&epoch, &source)?;
                    stores.insert(source.source_id(), store);
                }
                (
                    Opening::Authentication(audit),
                    HumanOwnedSourceOptions::AuthenticationLedger { .. },
                ) => {
                    let revision = audit.current_incarnation_revision(&epoch, &source)?;
                    audit.append_incarnation(&epoch, &source, Uuid::new_v4(), revision)?;
                    ensure!(authentication.is_none(), "duplicate authentication source");
                    authentication = Some(audit.retain(&epoch, &source)?);
                }
                _ => anyhow::bail!("source options kind differs"),
            }
            epoch.validate_source(&source)?;
        }
        // A selected opening serves offline maintenance of one file source:
        // MySQL maintenance is refused before this point, so no MySQL source
        // is opened and the unselected sources keep their options unopened.
        #[cfg(feature = "mysql-storage")]
        let mysql_stores = if selected.is_some() {
            BTreeMap::new()
        } else {
            open_owned_mysql_sources(&owner, &mut options, &check_preparation)?
        };
        for source in &owner.closure().sources {
            owner.source_token(source.source_id)?;
        }
        Ok(Self {
            owner,
            stores,
            #[cfg(feature = "mysql-storage")]
            mysql_stores,
            authentication,
            gateway_oidc: None,
            transferred: false,
        })
    }
}

impl HumanOwnedStartupBundle {
    /// G11 F: activate the execution authority of each retained native tenant
    /// Store after proven quiescence, each in its own scoped transaction under
    /// a write epoch of this owner. One tenant's refusal or failure never
    /// stops the others: that tenant stays inactive (its supervision state
    /// reports `active: false`) and one diagnostic line names it with its
    /// recovery action. Only an owner-level failure is an error.
    pub fn activate_native_execution(&self) -> Result<Vec<String>> {
        use crate::audit::fresh_tenant::NativeActivationOutcomeV1 as Outcome;
        let mut diagnostics = Vec::new();
        for (source, outcome) in self.activate_native_execution_outcomes()? {
            let tenant = self
                .owner
                .closure()
                .sources
                .iter()
                .find(|descriptor| descriptor.source_id == source)
                .and_then(|descriptor| descriptor.tenant_id.clone())
                .unwrap_or_default();
            let line = match outcome {
                Ok(Outcome::Activated { .. } | Outcome::AlreadyActive) => continue,
                Ok(Outcome::NotQuiescent) => {
                    "not activated: an earlier execution may be \
                    outstanding; reconcile it (observation, cleanup, terminal, settlement), \
                    then restart the gateway"
                }
                Ok(Outcome::NotNative) => {
                    "not activated: the source has no native origin; recreate it natively"
                }
                Err(ActivationFailed) => {
                    "not activated: the activation audit write was \
                    refused; check the tenant Store, then restart the gateway"
                }
            };
            diagnostics.push(format!(
                "native execution authority of tenant {tenant}: {line}"
            ));
        }
        Ok(diagnostics)
    }

    /// Per-source outcome of one activation attempt; a source failure is kept
    /// as `Err(ActivationFailed)` and the next source is still attempted.
    pub(crate) fn activate_native_execution_outcomes(
        &self,
    ) -> Result<
        BTreeMap<
            Uuid,
            std::result::Result<
                crate::audit::fresh_tenant::NativeActivationOutcomeV1,
                ActivationFailed,
            >,
        >,
    > {
        let mut outcomes = BTreeMap::new();
        for (source_id, store) in &self.stores {
            let source = self.owner.source_token(*source_id)?;
            let epoch = self.owner.try_write_epoch()?;
            // G05/E3 (d) catch-up: settle the never-started reserved workers
            // of revoked brokers first. A failure leaves them held; the
            // quiescence check below then reports the tenant.
            let _ = store.owned_settle_revoked_reservations(&epoch, &source);
            let outcome = store
                .activate_native_execution(&epoch, &source)
                .map_err(|_| ActivationFailed);
            epoch.validate_source(&source)?;
            outcomes.insert(*source_id, outcome);
        }
        Ok(outcomes)
    }
}

/// A tenant Store refused its activation transaction (for example its audit
/// write); the tenant stays inactive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActivationFailed;

/// Open each owned MySQL tenant source of the closure: the Store must target
/// exactly the retained binding, its startup verification acquires the
/// source's named lock and proves the catalogue and chain, its creation anchor
/// must equal the closure's receipt, and the owner then records its Review
/// incarnation under the write epoch.
#[cfg(feature = "mysql-storage")]
fn open_owned_mysql_sources(
    owner: &OwnedHumanSources,
    options: &mut BTreeMap<Uuid, HumanOwnedSourceOptions>,
    check_preparation: &impl Fn() -> Result<()>,
) -> Result<
    BTreeMap<
        Uuid,
        (
            OwnedMysqlSourceToken,
            std::sync::Arc<crate::tenant_store::MysqlTenant>,
        ),
    >,
> {
    let mut opened = BTreeMap::new();
    for descriptor in &owner.closure().mysql_sources {
        check_preparation()?;
        let token = owner.mysql_source_token(descriptor.source_id)?;
        let Some(HumanOwnedSourceOptions::MysqlTenantStore { tenant }) =
            options.remove(&descriptor.source_id)
        else {
            anyhow::bail!("source options kind differs");
        };
        let store = tenant.store();
        store.require_owned_binding(descriptor)?;
        tenant.block(store.verify_control_projections())?;
        let state = tenant.block(store.owned_authority_state())?;
        ensure!(
            state.anchor_seq == descriptor.authority_marker_receipt.seq
                && state.anchor_hash == descriptor.authority_marker_receipt.hash,
            HumanAuthorityFailure::StorageBindingMismatch
        );
        let epoch = owner.try_write_epoch()?;
        tenant.block(store.append_owned_incarnation(
            &epoch,
            &token,
            Uuid::new_v4(),
            state.revision,
        ))?;
        opened.insert(descriptor.source_id, (token, tenant));
    }
    ensure!(options.is_empty(), "human startup source union differs");
    Ok(opened)
}

impl Drop for HumanOwnedStartupBundle {
    fn drop(&mut self) {
        if !self.transferred {
            self.owner.begin_close();
        }
    }
}

#[cfg(all(test, feature = "mysql-storage"))]
mod mysql_selection_tests;
#[cfg(test)]
mod tests;
