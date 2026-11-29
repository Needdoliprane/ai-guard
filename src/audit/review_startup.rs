//! Private reopening capabilities for maintenance and owner startup. Neither
//! wrapper publishes a business Store before its actual incarnation is retained.
use super::review_authority::{self as authority, AuthorityReceiptV1, ReviewAuthorityFailure};
use super::*;
use crate::control::Source16EgressLimitsV1;
use crate::control_fs::Directory;
use crate::human_authority::{
    HumanSourceKindV1, HumanSourcesWriteEpoch, OwnedSourceToken, SourceStorageBindingV1,
    maintenance::HumanMaintenanceSourceToken,
    startup::{HumanOwnedSourceOptions, NativeStore16StartupRefusal, OwnedStartupPreparation},
};
use rusqlite::limits::Limit;
use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    os::unix::fs::{FileExt, MetadataExt},
};

fn require(value: bool) -> anyhow::Result<()> {
    if value {
        Ok(())
    } else {
        Err(ReviewAuthorityFailure::Mismatch.into())
    }
}

pub(super) fn verify_store_contents(
    db: &Connection,
    tenant: &str,
    in_place: bool,
) -> anyhow::Result<()> {
    if in_place {
        validate_in_place_identity_schema(db)?;
    } else {
        validate_schema(db, false)?;
    }
    Store::validate_metadata(db, tenant)?;
    // A canonical Source16 kind also reaches the older control record parser.
    // Preserve its historical diagnostics for all other control records.
    let integrity = match Store::check_integrity(db) {
        Err(error) if error.is::<ReservedSource16Event>() => return Err(error),
        result => result,
    };
    control::validate(db)?;
    require(integrity?.valid)
}

enum OpeningAuthority<'a> {
    Maintenance(&'a HumanMaintenanceSourceToken),
    Startup {
        source: &'a OwnedSourceToken,
        require_native: bool,
    },
}
impl OpeningAuthority<'_> {
    fn check(&self) -> anyhow::Result<()> {
        match self {
            Self::Maintenance(token) => token.check().map_err(Into::into),
            Self::Startup { source, .. } => source.revalidate_authority().map_err(Into::into),
        }
    }

    fn descriptor_fields(
        &self,
    ) -> (
        HumanSourceKindV1,
        u32,
        Option<&str>,
        &SourceStorageBindingV1,
    ) {
        match self {
            Self::Maintenance(token) => {
                let d = token.descriptor();
                (
                    d.kind,
                    d.required_format,
                    d.tenant_id.as_deref(),
                    &d.storage_binding,
                )
            }
            Self::Startup { source, .. } => {
                let d = source.descriptor();
                (
                    d.kind,
                    d.required_format,
                    d.tenant_id.as_deref(),
                    &d.storage_binding,
                )
            }
        }
    }

    /// Return the descriptor's format after verifying the retained physical binding.
    fn bound_descriptor_format(
        &self,
        backing: &StoreStorage,
        db: &Connection,
        tenant: &str,
    ) -> anyhow::Result<u32> {
        self.check()?;
        storage::verify_connection_main(backing, db)?;
        let (path, identity) = backing.identity_key();
        let (kind, format, expected_tenant, binding) = self.descriptor_fields();
        // A foreign argument is an admission refusal, never proof that the
        // correctly retained owner's durable source has become corrupt.
        if kind != HumanSourceKindV1::TenantStore
            || expected_tenant != Some(tenant)
            || path != binding.path()
            || identity.physical_identity() != (binding.source_device, binding.source_inode)
        {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        self.check()?;
        Ok(format)
    }

    fn physical(
        &self,
        backing: &StoreStorage,
        db: &Connection,
        tenant: &str,
    ) -> anyhow::Result<()> {
        let required_format = self.bound_descriptor_format(backing, db, tenant)?;
        if !matches!(required_format, 14 | 15) {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        Ok(())
    }

    fn verify(&self, backing: &StoreStorage, db: &Connection, tenant: &str) -> anyhow::Result<()> {
        self.physical(backing, db, tenant)?;
        let format: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        require(match self {
            Self::Maintenance(token) => match token.descriptor().required_format {
                14 => matches!(format, 13 | 14),
                15 => matches!(format, 14 | 15),
                _ => false,
            },
            Self::Startup { source, .. } => {
                matches!(format, 14 | 15)
                    && u32::try_from(format).ok() == Some(source.descriptor().required_format)
            }
        })?;
        let in_place_anchor = match self {
            Self::Maintenance(token) => token.in_place_anchor()?,
            Self::Startup { .. } => None,
        };
        verify_store_contents(db, tenant, in_place_anchor.is_some())?;
        match self {
            Self::Maintenance(_) => {
                return Err(offline_migration_removed_error());
            }
            Self::Startup {
                source,
                require_native,
            } => {
                verified_startup_snapshot(db, backing, tenant, source, *require_native)?;
                // An existing incarnation may belong to a previous process.
                // Only retain(), under WRITE, requires this owner's incarnation.
            }
        }
        self.physical(backing, db, tenant)
    }
}

fn verified_startup_snapshot(
    db: &Connection,
    backing: &StoreStorage,
    tenant: &str,
    source: &OwnedSourceToken,
    require_native: bool,
) -> anyhow::Result<authority::AuthoritySnapshot> {
    let d = source.descriptor();
    if require_native && d.required_format == 14 {
        return Err(format14_removed_error());
    }
    let snapshot = authority::replay(db)?;
    let native = fresh_tenant::native_backing_is_proven(db, backing)?;
    anyhow::ensure!(
        native || !require_native,
        "native SQLite tenant genesis required"
    );
    require(
        authority::namespace(db)? == d.durable_namespace_id
            && snapshot.anchor.installation_id == d.installation_id
            && snapshot.anchor.source_id == source.source_id()
            && snapshot.anchor.kind == d.kind
            && snapshot.anchor.tenant_id == tenant
            && snapshot.anchor.durable_namespace_id == d.durable_namespace_id
            && snapshot.anchor_receipt.seq == d.authority_marker_receipt.seq
            && snapshot.anchor_receipt.hash == d.authority_marker_receipt.hash,
    )?;
    Ok(snapshot)
}

// Leave room for the 128 KiB event plus its SQLite envelope. This limit belongs
// only to the experimental cold reader; no opened writer inherits it.
const NATIVE16_COLD_SQLITE_VALUE_BYTES: i32 = 256 * 1024;

#[derive(Debug)]
enum NativeStore16ColdBudgetRefusal {
    MainFile,
    SqliteValue,
}

impl std::fmt::Display for NativeStore16ColdBudgetRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MainFile => "native SQLite16 cold preflight exceeded the main file byte budget",
            Self::SqliteValue => {
                "native SQLite16 cold preflight exceeded the SQLite value byte budget"
            }
        })
    }
}

impl std::error::Error for NativeStore16ColdBudgetRefusal {}

/// The caller holds the exclusive installation Owner and the directory's
/// SQLite initialization guard. Keep this raw FD until SQLite has closed.
struct ColdNative16Main<'a> {
    source: &'a OwnedSourceToken,
    parent: Directory,
    main: File,
    initial: Metadata,
    header: [u8; 100],
}

impl<'a> ColdNative16Main<'a> {
    fn require_cold_names(parent: &Directory, source: &OwnedSourceToken) -> anyhow::Result<()> {
        let binding = &source.descriptor().storage_binding;
        require(
            parent.physical_identity()? == (binding.parent_device, binding.parent_inode)
                && parent
                    .private_entry(OsStr::new(&binding.file_name))?
                    .is_some_and(|entry| {
                        entry.physical_identity() == (binding.source_device, binding.source_inode)
                    }),
        )?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let name = format!("{}{suffix}", binding.file_name);
            anyhow::ensure!(
                parent.private_entry(OsStr::new(&name))?.is_none(),
                "native SQLite16 preflight requires absent SQLite companions"
            );
        }
        Ok(())
    }

    fn observe(
        backing: &StoreStorage,
        source: &'a OwnedSourceToken,
        tenant: &str,
    ) -> anyhow::Result<Self> {
        source.revalidate_authority()?;
        let d = source.descriptor();
        require(
            d.kind == HumanSourceKindV1::TenantStore
                && d.required_format == 16
                && d.tenant_id.as_deref() == Some(tenant)
                && d.storage_binding == backing.retained_binding()?,
        )?;
        let parent = Directory::open_existing(&d.storage_binding.parent_path)?;
        Self::require_cold_names(&parent, source)?;
        let (main, initial) =
            parent.open_private_stream(OsStr::new(&d.storage_binding.file_name))?;
        require(
            (initial.dev(), initial.ino())
                == (
                    d.storage_binding.source_device,
                    d.storage_binding.source_inode,
                ),
        )?;
        // Give the full scan of this inactive profile the existing maximum
        // SQLite tenant byte envelope. Pages and projections count here too;
        // the writer's policy counts audit payload alone.
        anyhow::ensure!(
            initial.len() <= MAX_SQLITE_PHYSICAL_BYTES,
            NativeStore16ColdBudgetRefusal::MainFile
        );
        let mut header = [0u8; 100];
        main.read_exact_at(&mut header, 0)?;
        // SQLite header offsets 18/19 select the write/read journal formats;
        // user_version is a four-byte big-endian integer at offset 60.
        anyhow::ensure!(
            &header[..16] == b"SQLite format 3\0"
                && header[18..20] == [1, 1]
                && header[60..64] == 16u32.to_be_bytes(),
            "native SQLite16 preflight requires a cold rollback SQLite16 header"
        );
        let cold = Self {
            source,
            parent,
            main,
            initial,
            header,
        };
        cold.revalidate(backing)?;
        Ok(cold)
    }

    fn revalidate(&self, backing: &StoreStorage) -> anyhow::Result<()> {
        self.source.revalidate_authority()?;
        require(self.source.descriptor().storage_binding == backing.retained_binding()?)?;
        Self::require_cold_names(&self.parent, self.source)?;
        let mut header = [0u8; 100];
        self.main.read_exact_at(&mut header, 0)?;
        let now = self.main.metadata()?;
        anyhow::ensure!(
            header == self.header
                && now.dev() == self.initial.dev()
                && now.ino() == self.initial.ino()
                && now.len() == self.initial.len()
                && now.mtime() == self.initial.mtime()
                && now.mtime_nsec() == self.initial.mtime_nsec()
                && now.ctime() == self.initial.ctime()
                && now.ctime_nsec() == self.initial.ctime_nsec(),
            "native SQLite16 main changed during read-only preflight"
        );
        Self::require_cold_names(&self.parent, self.source)?;
        self.source.revalidate_authority().map_err(Into::into)
    }
}

fn probe_review<T>(
    backing: &StoreStorage,
    tenant: &str,
    authority: &OpeningAuthority<'_>,
    native16_limits: Option<Source16EgressLimitsV1>,
    observe: impl FnOnce(&Transaction<'_>, Option<&authority::AuthoritySnapshot>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if let Some(limits) = native16_limits {
        let OpeningAuthority::Startup {
            source,
            require_native: true,
        } = authority
        else {
            return Err(ReviewAuthorityFailure::Required.into());
        };
        let cold = ColdNative16Main::observe(backing, source, tenant)?;
        let result = (|| {
            let probe = Connection::open_with_flags(
                workload::owned_broker_identity::immutable_uri(backing.path())?,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            probe.set_limit(Limit::SQLITE_LIMIT_LENGTH, NATIVE16_COLD_SQLITE_VALUE_BYTES)?;
            probe_review_connection(
                probe,
                backing,
                tenant,
                authority,
                Some((source, limits)),
                observe,
            )
        })();
        // Even a refused replay must release SQLite before rechecking the main.
        cold.revalidate(backing)?;
        return result.map_err(|error| {
            if error
                .downcast_ref::<rusqlite::Error>()
                .and_then(rusqlite::Error::sqlite_error_code)
                == Some(rusqlite::ErrorCode::TooBig)
            {
                error.context(NativeStore16ColdBudgetRefusal::SqliteValue)
            } else {
                error
            }
        });
    }
    let probe = Connection::open_with_flags(
        backing.path(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    probe_review_connection(probe, backing, tenant, authority, None, observe)
}

fn probe_review_connection<T>(
    probe: Connection,
    backing: &StoreStorage,
    tenant: &str,
    authority: &OpeningAuthority<'_>,
    native16: Option<(&OwnedSourceToken, Source16EgressLimitsV1)>,
    observe: impl FnOnce(&Transaction<'_>, Option<&authority::AuthoritySnapshot>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    probe.busy_timeout(std::time::Duration::ZERO)?;
    probe.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let result = {
        let tx = Transaction::new_unchecked(&probe, rusqlite::TransactionBehavior::Deferred)?;
        let snapshot = if let Some((source, limits)) = native16 {
            Some(verify_native16_snapshot(
                &tx, backing, tenant, source, limits, false,
            )?)
        } else {
            authority.verify(backing, &tx, tenant)?;
            None
        };
        let result = observe(&tx, snapshot.as_ref())?;
        tx.commit()?;
        result
    };
    if native16.is_some() {
        require(authority.bound_descriptor_format(backing, &probe, tenant)? == 16)?;
    } else {
        authority.physical(backing, &probe, tenant)?;
    }
    probe.close().map_err(|(_, error)| error)?;
    authority.check()?;
    Ok(result)
}

fn verify_native16_snapshot(
    tx: &Transaction<'_>,
    backing: &StoreStorage,
    tenant: &str,
    source: &OwnedSourceToken,
    limits: Source16EgressLimitsV1,
    for_incarnation_write: bool,
) -> anyhow::Result<authority::AuthoritySnapshot> {
    let authority = OpeningAuthority::Startup {
        source,
        require_native: true,
    };
    require(authority.bound_descriptor_format(backing, tx, tenant)? == 16)?;
    let mut snapshot = None;
    let source_first = |bounded: &Transaction<'_>| -> anyhow::Result<AuthorityReceiptV1> {
        Store::validate_metadata(bounded, tenant)?;
        let verified = verified_startup_snapshot(bounded, backing, tenant, source, true)?;
        let first = verified
            .anchor
            .first_receipt
            .clone()
            .ok_or(ReviewAuthorityFailure::Mismatch)?;
        snapshot = Some(verified);
        Ok(first)
    };
    let result = if for_incarnation_write {
        control16_catalog::suffix::verify_owned_incarnation_suffix(tx, limits, source_first)
    } else {
        control16_catalog::suffix::verify_owned_inactive_suffix(tx, limits, source_first)
    };
    result.map_err(|error| {
        if error.downcast_ref()
            == Some(&control16_catalog::suffix::SuffixFailure::AttributedReplayRequired)
        {
            NativeStore16StartupRefusal::AttributedReplayRequired.into()
        } else {
            error
        }
    })?;
    snapshot.ok_or_else(|| ReviewAuthorityFailure::Mismatch.into())
}

fn prepared_review_state(tx: &Transaction<'_>) -> anyhow::Result<PreparedStoreState> {
    let mut capacity = capacity::Cache::default();
    let prefix = capacity.prepare(tx)?;
    capacity.publish(prefix);
    Ok(PreparedStoreState {
        initial_valid: true,
        fresh_origin: false,
        validated_data_version: tx.pragma_query_value(None, "data_version", |row| row.get(0))?,
        initial_head: audit_head(tx)?,
        namespace: Some(authority::namespace(tx)?.to_string()),
        capacity,
        positive_bindings: metadata::PositiveBindings::load(tx)?,
    })
}

fn open_review(
    path: &Path,
    tenant: &str,
    redactor: Redactor,
    max_events: u64,
    authority: OpeningAuthority<'_>,
) -> anyhow::Result<Store> {
    validate_tenant_id(tenant)?;
    anyhow::ensure!(max_events <= i64::MAX as u64, "invalid audit capacity");
    authority.check()?;
    let (kind, format, ..) = authority.descriptor_fields();
    Store::validate_review_startup_profile(kind, format, None)?;
    let (backing, _initialization) = StoreStorage::open_existing(path)?;
    probe_review(&backing, tenant, &authority, None, |_, _| Ok(()))?;
    let mut db = Connection::open_with_flags(
        backing.path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    authority.verify(&backing, &db, tenant)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;
        PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=16777216;")?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    authority.verify(&backing, &tx, tenant)?;
    let state = prepared_review_state(&tx)?;
    authority.check()?;
    tx.commit()?;
    authority.verify(&backing, &db, tenant)?;
    Ok(Store::from_prepared_connection(
        backing, db, tenant, redactor, max_events, state,
    ))
}

fn offline_migration_removed_error() -> anyhow::Error {
    anyhow::Error::new(ReviewAuthorityFailure::Required)
        .context("offline SQLite schema migration and format 14 conversion were removed in V1; create fresh owned Store15 or Store16 instead")
}

fn format14_removed_error() -> anyhow::Error {
    anyhow::Error::new(ReviewAuthorityFailure::Required).context(
        "SQLite format 14 was removed in V1; create fresh owned Store15 or Store16 instead",
    )
}

#[derive(Debug)]
pub(crate) struct LegacySessionPrepareAdoptionRefused;

impl std::fmt::Display for LegacySessionPrepareAdoptionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Legacy session preparation adoption was removed in V1")
    }
}

impl std::error::Error for LegacySessionPrepareAdoptionRefused {}

/// Unconstructible fail-closed witness retained solely until
/// `human_authority::migration` is removed in the sibling `legacy-removal` lane.
pub(crate) struct VerifiedReviewSourceBackup<'a> {
    unreachable: std::convert::Infallible,
    _marker: std::marker::PhantomData<&'a HumanMaintenanceSourceToken>,
}

impl VerifiedReviewSourceBackup<'_> {
    pub(crate) fn migration_id(&self) -> uuid::Uuid {
        match self.unreachable {}
    }

    pub(crate) fn backup_binding(
        &self,
    ) -> (std::path::PathBuf, crate::control_fs::PrivateEntryIdentity) {
        match self.unreachable {}
    }

    pub(crate) fn prefix(&self) -> &(i64, String) {
        match self.unreachable {}
    }

    pub(crate) fn event_count(&self) -> u64 {
        match self.unreachable {}
    }
}

impl std::fmt::Debug for VerifiedReviewSourceBackup<'_> {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.unreachable {}
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) enum ReviewSourceMigrationState {
    Ordinary13 {
        prefix_seq: i64,
        prefix_hash: String,
    },
    Converted14 {
        anchor: AuthorityReceiptV1,
    },
}

/// Unconstructible fail-closed wrapper; offline SQLite migrations are removed in V1.
pub(crate) struct ReviewStoreMaintenance {
    unreachable: std::convert::Infallible,
}

/// Unconstructible fail-closed writer; offline SQLite migrations are removed in V1.
pub(crate) struct ReviewStoreMaintenanceWriter<'a, 'db> {
    unreachable: std::convert::Infallible,
    _marker: std::marker::PhantomData<(&'a Store, &'db Connection)>,
}

impl ReviewStoreMaintenance {
    pub(crate) fn with_capacity_policy(
        self,
        _capacity: AuditCapacityPolicyV1,
    ) -> anyhow::Result<Self> {
        match self.unreachable {}
    }

    pub(crate) fn with_review_maintenance_writer<T>(
        &self,
        _token: &HumanMaintenanceSourceToken,
        _work: impl FnOnce(&mut ReviewStoreMaintenanceWriter<'_, '_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        match self.unreachable {}
    }
}

impl ReviewStoreMaintenanceWriter<'_, '_> {
    pub(crate) fn egress_format15_installed(
        &self,
        _token: &HumanMaintenanceSourceToken,
    ) -> anyhow::Result<bool> {
        match self.unreachable {}
    }

    pub(crate) fn egress_maintenance_prefix(
        &self,
        _token: &HumanMaintenanceSourceToken,
        _before_install: bool,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        match self.unreachable {}
    }

    pub(crate) fn prepare_egress_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<egress::VerifiedEgressSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn resume_egress_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<egress::VerifiedEgressSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn install_egress_format15(
        &mut self,
        _token: &HumanMaintenanceSourceToken,
        _backup: &egress::VerifiedEgressSourceBackup<'_>,
        _limits: &egress::EgressStoreLimitsV1,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        match self.unreachable {}
    }

    pub(crate) fn identity_markers_maintenance_prefix(
        &self,
        _token: &HumanMaintenanceSourceToken,
        _before_install: bool,
    ) -> anyhow::Result<(
        AuthorityReceiptV1,
        Vec<identity_markers::InPlaceIdentityMarkerV1>,
    )> {
        match self.unreachable {}
    }

    pub(crate) fn identity_markers_committed(
        &self,
        _token: &HumanMaintenanceSourceToken,
    ) -> anyhow::Result<bool> {
        match self.unreachable {}
    }

    pub(crate) fn prepare_identity_markers_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<egress::VerifiedSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn resume_identity_markers_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<egress::VerifiedSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn install_identity_markers(
        &mut self,
        _token: &HumanMaintenanceSourceToken,
        _backup: &egress::VerifiedSourceBackup<'_>,
        _markers: &[identity_markers::InPlaceIdentityMarkerV1],
    ) -> anyhow::Result<Vec<identity_markers::IdentityMarkerReceiptV1>> {
        match self.unreachable {}
    }

    pub(crate) fn inspect(&self) -> anyhow::Result<ReviewSourceMigrationState> {
        match self.unreachable {}
    }

    pub(crate) fn prepare_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<VerifiedReviewSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn resume_backup<'t>(
        &self,
        _token: &'t HumanMaintenanceSourceToken,
        _path: &Path,
    ) -> anyhow::Result<VerifiedReviewSourceBackup<'t>> {
        match self.unreachable {}
    }

    pub(crate) fn install_format14(
        &mut self,
        _token: &HumanMaintenanceSourceToken,
        _backup: &VerifiedReviewSourceBackup<'_>,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        match self.unreachable {}
    }

    pub(crate) fn commit(&mut self) -> anyhow::Result<()> {
        match self.unreachable {}
    }
}

pub(crate) struct ReviewStoreStartup {
    store: Store,
    source: OwnedSourceToken,
    require_native: bool,
    first_native16: Option<(Source16EgressLimitsV1, InitializationGuard)>,
}

/// Minted by the owned incarnation CAS, after verifying this transaction.
pub(super) struct IncarnationAppend<'a> {
    connection: &'a Connection,
    epoch: &'a HumanSourcesWriteEpoch,
    source: &'a OwnedSourceToken,
    operation_id: uuid::Uuid,
}

impl IncarnationAppend<'_> {
    pub(super) fn checked_source(
        &self,
        tx: &Transaction<'_>,
    ) -> anyhow::Result<(&OwnedSourceToken, uuid::Uuid)> {
        require(
            std::ptr::eq(self.connection, &**tx)
                && tx.transaction_state(Some("main"))? == rusqlite::TransactionState::Write,
        )?;
        self.epoch.validate_source(self.source)?;
        Ok((self.source, self.operation_id))
    }

    pub(super) fn check_event(&self, tx: &Transaction<'_>, event: &Event) -> anyhow::Result<()> {
        let (_, id) = self.checked_source(tx)?;
        require(event.kind == authority::INCARNATION_KIND && event.id == id.to_string())
    }
}

fn durable_wall_floor(db: &Connection) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    let floor: String = db.query_row(
        "SELECT max_received_at FROM audit_time_floors ORDER BY event_seq DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    Ok(chrono::DateTime::parse_from_rfc3339(&floor)?.with_timezone(&chrono::Utc))
}

fn require_current_incarnation(db: &Connection, source: &OwnedSourceToken) -> anyhow::Result<()> {
    authority::replay(db)?.require_current_incarnation_for_startup(source)
}

impl ReviewStoreStartup {
    fn authority(&self) -> OpeningAuthority<'_> {
        OpeningAuthority::Startup {
            source: &self.source,
            require_native: self.require_native,
        }
    }

    pub(crate) fn configure_owned_read_policies(
        &mut self,
        capacity: AuditCapacityPolicyV1,
        workload: WorkloadAuditPolicyV1,
        retention: crate::relay::RelayRetentionPolicyV1,
    ) -> anyhow::Result<()> {
        capacity.validate(self.store.max_events)?;
        workload.validate(self.store.max_events, &capacity)?;
        retention.validate()?;
        self.store.capacity_policy = capacity;
        self.store.workload_audit_policy = workload;
        self.store.workload_audit_policy_explicit = true;
        self.store.relay_retention_policy = retention;
        Ok(())
    }
    fn same_source(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
    ) -> anyhow::Result<()> {
        epoch.validate_source(source)?;
        if !self.source.same_owner_and_source(source) {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        Ok(())
    }

    pub(crate) fn durable_wall_floor(&self) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
        let db = self
            .store
            .db
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let mut lease = self
            .store
            .supervision_lease
            .state
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        self.authority()
            .verify(&self.store.backing, &tx, self.store.tenant_id())?;
        lease.verify(&self.store.backing, &tx)?;
        let floor = durable_wall_floor(&tx)?;
        let head = audit_head(&tx)?;
        self.source.revalidate_authority()?;
        tx.commit()?;
        // The read COMMIT is known. Retain its verified snapshot before any
        // postcommit refusal, without replacing a newer existing witness.
        if head.0 > lease.floor.0 {
            lease.floor = head;
        }
        self.source.revalidate_authority()?;
        Ok(floor)
    }

    /// Descriptive CAS input from the actual anchor-checked source. This does
    /// not install its old incarnation or confer any mutation authority.
    pub(crate) fn current_incarnation_revision(
        &self,
        epoch: &HumanSourcesWriteEpoch,
    ) -> anyhow::Result<u64> {
        epoch.validate_source(&self.source)?;
        let db = self
            .store
            .db
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let mut lease = self
            .store
            .supervision_lease
            .state
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        epoch.validate_source(&self.source)?;
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        epoch.validate_source(&self.source)?;
        self.authority()
            .verify(&self.store.backing, &tx, self.store.tenant_id())?;
        lease.verify(&self.store.backing, &tx)?;
        let revision = authority::replay(&tx)?.incarnation_revision();
        let head = audit_head(&tx)?;
        epoch.validate_source(&self.source)?;
        tx.commit()?;
        // Preserve the head of that same verified read snapshot even when the
        // epoch's next check refuses to publish the descriptive result.
        if head.0 > lease.floor.0 {
            lease.floor = head;
        }
        epoch.validate_source(&self.source)?;
        Ok(revision)
    }

    pub(crate) fn append_incarnation(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
        operation_id: uuid::Uuid,
        expected_revision: u64,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        #[cfg(test)]
        {
            self.append_incarnation_inner(epoch, source, operation_id, expected_revision, || {})
        }
        #[cfg(not(test))]
        {
            self.append_incarnation_inner(epoch, source, operation_id, expected_revision)
        }
    }

    // The private callback is used only by the child regression after the real
    // COMMIT/floor publication. It cannot intercept or replace any SQLite work.
    fn append_incarnation_inner(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
        operation_id: uuid::Uuid,
        expected_revision: u64,
        #[cfg(test)] after_commit: impl FnOnce(),
    ) -> anyhow::Result<AuthorityReceiptV1> {
        self.same_source(epoch, source)?;
        let db = self
            .store
            .db
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let mut lease = self
            .store
            .supervision_lease
            .state
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        db.busy_timeout(std::time::Duration::ZERO)?;
        self.same_source(epoch, source)?;
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Immediate)?;
        if let Some((limits, _)) = &self.first_native16 {
            require(expected_revision == 0)?;
            let snapshot = verify_native16_snapshot(
                &tx,
                &self.store.backing,
                self.store.tenant_id(),
                source,
                *limits,
                true,
            )?;
            if snapshot.incarnation_revision() == 0 {
                let at_genesis: bool = tx.query_row(
                    "SELECT kind='control.egress_flow.genesis' FROM events ORDER BY seq DESC LIMIT 1",
                    [], |row| row.get(0))?;
                require(at_genesis)?;
            }
        } else {
            self.authority()
                .verify(&self.store.backing, &tx, self.store.tenant_id())?;
        }
        lease.verify(&self.store.backing, &tx)?;
        let admission = IncarnationAppend {
            connection: &tx,
            epoch,
            source,
            operation_id,
        };
        let receipt = authority::append_incarnation_in_transaction(
            &self.store,
            &tx,
            &admission,
            expected_revision,
        )?;
        if self.first_native16.is_some() {
            let snapshot = verified_startup_snapshot(
                &tx,
                &self.store.backing,
                self.store.tenant_id(),
                source,
                true,
            )?;
            snapshot.require_current_incarnation_for_startup(source)?;
            require(
                snapshot.incarnation_revision() == 1
                    && snapshot.incarnation_receipt() == Some(&receipt),
            )?;
        } else {
            self.authority()
                .verify(&self.store.backing, &tx, self.store.tenant_id())?;
        }
        let head = audit_head(&tx)?;
        // append_incarnation uses the actual Store append/capacity APIs, so
        // acquire their cache only after that append has released it.
        let mut capacity = self
            .store
            .supervision_lease
            .capacity
            .try_lock()
            .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
        let prefix = capacity.prepare(&tx)?;
        self.same_source(epoch, source)?;
        tx.commit()?;
        lease.floor = head;
        capacity.publish(prefix);
        #[cfg(test)]
        after_commit();
        self.same_source(epoch, source)?;
        // A fresh, real read transaction checks this owner's incarnation after
        // the known commit. No synthetic Transaction/DTO installs authority.
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        lease.verify(&self.store.backing, &tx)?;
        if let Some((limits, _)) = &self.first_native16 {
            let snapshot = verify_native16_snapshot(
                &tx,
                &self.store.backing,
                self.store.tenant_id(),
                source,
                *limits,
                false,
            )?;
            snapshot.require_current_incarnation_for_startup(source)?;
            require(
                snapshot.incarnation_revision() == 1
                    && snapshot.incarnation_receipt() == Some(&receipt),
            )?;
        } else {
            self.authority()
                .verify(&self.store.backing, &tx, self.store.tenant_id())?;
            require_current_incarnation(&tx, source)?;
            authority::RetainedReviewAuthority::retain_in_transaction(
                &self.store,
                &tx,
                epoch,
                source,
            )?;
        }
        workload::capture_control_time(&tx)?;
        self.same_source(epoch, source)?;
        tx.commit()?;
        self.same_source(epoch, source)?;
        Ok(receipt)
    }

    /// Root keeps this result private until every source in the same actual
    /// closure has been retained. This is not Ready, a route or a launch grant.
    pub(crate) fn retain(
        mut self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
    ) -> anyhow::Result<Store> {
        if self.first_native16.is_some() {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        self.same_source(epoch, source)?;
        let retained = {
            let db = self
                .store
                .db
                .try_lock()
                .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
            let mut lease = self
                .store
                .supervision_lease
                .state
                .try_lock()
                .map_err(|_| review_access::ReviewAccessFailure::Busy)?;
            let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
            self.authority()
                .verify(&self.store.backing, &tx, self.store.tenant_id())?;
            lease.verify(&self.store.backing, &tx)?;
            require_current_incarnation(&tx, source)?;
            let retained = authority::RetainedReviewAuthority::retain_in_transaction(
                &self.store,
                &tx,
                epoch,
                source,
            )?;
            workload::capture_control_time(&tx)?;
            let head = audit_head(&tx)?;
            self.same_source(epoch, source)?;
            tx.commit()?;
            lease.floor = head;
            self.same_source(epoch, source)?;
            self.authority()
                .physical(&self.store.backing, &db, self.store.tenant_id())?;
            retained
        };
        self.store.review_authority = Some(retained);
        self.same_source(epoch, source)?;
        Ok(self.store)
    }
}

impl Store {
    /// Confirm the committed E1 genesis on the exact maintenance source.
    /// Reuse the read-write maintenance opener and its Immediate transaction.
    /// Opening may change SQLite journal state or recover or create sidecars.
    /// Confirmation does not install the schema or append an audit event.
    // Closed Review startup egress confirmation target; production wiring pending.
    #[allow(dead_code)]
    pub(crate) fn confirm_egress_format15(
        token: &HumanMaintenanceSourceToken,
        redactor: Redactor,
        max_events: u64,
        backup_path: &Path,
        limits: &egress::EgressStoreLimitsV1,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        Self::confirm_egress_format15_with(
            token,
            redactor,
            max_events,
            backup_path,
            limits,
            |_, receipt| Ok(receipt),
        )
    }

    /// Observe the proven backup and replayed genesis while the new writer is held.
    pub(crate) fn confirm_egress_format15_with<T>(
        _token: &HumanMaintenanceSourceToken,
        _redactor: Redactor,
        _max_events: u64,
        _backup_path: &Path,
        _limits: &egress::EgressStoreLimitsV1,
        _observe: impl FnOnce(
            &egress::VerifiedEgressSourceBackup<'_>,
            AuthorityReceiptV1,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        Err(offline_migration_removed_error())
    }

    pub(crate) fn confirm_identity_markers_with<T>(
        _token: &HumanMaintenanceSourceToken,
        _redactor: Redactor,
        _max_events: u64,
        _backup_path: &Path,
        _markers: &[identity_markers::InPlaceIdentityMarkerV1],
        _observe: impl FnOnce(
            &egress::VerifiedSourceBackup<'_>,
            Vec<identity_markers::IdentityMarkerReceiptV1>,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        Err(offline_migration_removed_error())
    }

    pub(crate) fn open_review_maintenance_for_tenant(
        _path: &Path,
        _tenant_id: &str,
        _redactor: Redactor,
        _max_events: u64,
        _token: &HumanMaintenanceSourceToken,
    ) -> anyhow::Result<ReviewStoreMaintenance> {
        Err(offline_migration_removed_error())
    }

    pub(crate) fn validate_review_startup_profile(
        kind: HumanSourceKindV1,
        required_format: u32,
        limits: Option<Source16EgressLimitsV1>,
    ) -> anyhow::Result<()> {
        match (kind, required_format, limits) {
            (HumanSourceKindV1::TenantStore, 14 | 15, None) => Ok(()),
            (HumanSourceKindV1::TenantStore, 16, Some(limits)) => limits.validate(),
            (HumanSourceKindV1::TenantStore, 16, None) => {
                Err(anyhow::Error::new(ReviewAuthorityFailure::Required)
                    .context("native SQLite16 preflight requires explicit tenant limits"))
            }
            _ => Err(ReviewAuthorityFailure::Required.into()),
        }
    }

    pub(crate) fn preflight_native_review_startup(
        source: &OwnedSourceToken,
        limits: Option<Source16EgressLimitsV1>,
    ) -> anyhow::Result<Option<AuthorityReceiptV1>> {
        Self::probe_native_review_with_limits(source, limits, |_, snapshot| {
            Ok(snapshot
                .and_then(authority::AuthoritySnapshot::incarnation_receipt)
                .cloned())
        })
    }

    /// Confirm exactly the three already published receipts in the same
    /// read-only native snapshot as the source authority and audit checks.
    pub(crate) fn confirm_native_local_reader_receipts(
        epoch: &crate::human_authority::HumanSourcesReadEpoch,
        source: &OwnedSourceToken,
        provision: &crate::identity::LocalHumanProvisionV1,
        receipts: &[crate::identity::IdentityReceiptV1],
    ) -> anyhow::Result<()> {
        epoch.validate_source(source)?;
        provision.validate()?;
        anyhow::ensure!(
            receipts.len() == provision.mutations.len(),
            "incomplete reader receipts"
        );
        Self::probe_native_review(source, |tx| {
            for (mutation, receipt) in provision.mutations.iter().zip(receipts) {
                identity::require_recorded_mutation(tx, mutation, receipt)?;
            }
            epoch.validate_source(source)?;
            Ok(())
        })?;
        epoch.validate_source(source)?;
        Ok(())
    }

    pub(super) fn probe_native_review<T>(
        source: &OwnedSourceToken,
        observe: impl FnOnce(&Transaction<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        Self::probe_native_review_with_limits(source, None, |tx, _| observe(tx))
    }

    fn probe_native_review_with_limits<T>(
        source: &OwnedSourceToken,
        limits: Option<Source16EgressLimitsV1>,
        observe: impl FnOnce(
            &Transaction<'_>,
            Option<&authority::AuthoritySnapshot>,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let authority = OpeningAuthority::Startup {
            source,
            require_native: true,
        };
        authority.check()?;
        let descriptor = source.descriptor();
        if descriptor.required_format == 14 {
            return Err(format14_removed_error());
        }
        Self::validate_review_startup_profile(descriptor.kind, descriptor.required_format, limits)?;
        let tenant = descriptor
            .tenant_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("source tenant absent"))?;
        validate_tenant_id(tenant)?;
        let path = descriptor.storage_binding.path();
        let (backing, _initialization) = if limits.is_some() {
            StoreStorage::open_for_native16_preflight(&path)?
        } else {
            StoreStorage::open_existing(&path)?
        };
        probe_review(&backing, tenant, &authority, limits, observe)
    }

    pub(crate) fn open_review_startup_for_tenant(
        path: &Path,
        tenant_id: &str,
        redactor: Redactor,
        max_events: u64,
        source: &OwnedSourceToken,
    ) -> anyhow::Result<ReviewStoreStartup> {
        Self::open_review_startup_with_origin(path, tenant_id, redactor, max_events, source, false)
    }

    pub(crate) fn open_review_startup_with_origin(
        path: &Path,
        tenant_id: &str,
        redactor: Redactor,
        max_events: u64,
        source: &OwnedSourceToken,
        require_native: bool,
    ) -> anyhow::Result<ReviewStoreStartup> {
        if require_native && source.descriptor().required_format == 14 {
            return Err(format14_removed_error());
        }
        Self::open_review_startup_with_preparation(
            path,
            tenant_id,
            redactor,
            max_events,
            source,
            require_native,
            None,
        )
    }

    pub(crate) fn open_review_startup_with_preparation(
        path: &Path,
        tenant_id: &str,
        redactor: Redactor,
        max_events: u64,
        source: &OwnedSourceToken,
        require_native: bool,
        preparation: Option<&OwnedStartupPreparation>,
    ) -> anyhow::Result<ReviewStoreStartup> {
        let authority = OpeningAuthority::Startup {
            source,
            require_native,
        };
        let Some(preparation) = preparation else {
            let store = open_review(path, tenant_id, redactor, max_events, authority)?;
            source.revalidate_authority()?;
            return Ok(ReviewStoreStartup {
                store,
                source: source.clone(),
                require_native,
                first_native16: None,
            });
        };
        let (limits, options) = preparation.first_incarnation_options(source)?;
        let HumanOwnedSourceOptions::TenantStore {
            redactor,
            max_events: configured_max,
            capacity,
            workload,
            retention,
        } = options
        else {
            return Err(ReviewAuthorityFailure::Required.into());
        };
        let descriptor = source.descriptor();
        source.revalidate_authority()?;
        Self::validate_review_startup_profile(
            descriptor.kind,
            descriptor.required_format,
            Some(limits),
        )?;
        require(
            require_native
                && max_events == *configured_max
                && path == descriptor.storage_binding.path()
                && descriptor.tenant_id.as_deref() == Some(tenant_id),
        )?;
        validate_tenant_id(tenant_id)?;
        anyhow::ensure!(max_events <= i64::MAX as u64, "invalid audit capacity");
        let (backing, guard) = StoreStorage::open_for_native16_preflight(path)?;
        let mut state = probe_review(&backing, tenant_id, &authority, Some(limits), |tx, _| {
            prepared_review_state(tx)
        })?;
        // The immutable connection and raw main descriptor have both closed.
        let db = Connection::open_with_flags(
            backing.path(),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::ZERO)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )?;
        require(authority.bound_descriptor_format(&backing, &db, tenant_id)? == 16)?;
        let journal: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        require(journal == "delete")?;
        state.validated_data_version = db.pragma_query_value(None, "data_version", |r| r.get(0))?;
        let store = Store::from_prepared_connection(
            backing,
            db,
            tenant_id,
            redactor.clone(),
            max_events,
            state,
        );
        source.revalidate_authority()?;
        let mut startup = ReviewStoreStartup {
            store,
            source: source.clone(),
            require_native,
            first_native16: Some((limits, guard)),
        };
        startup.configure_owned_read_policies(
            capacity.clone(),
            workload.clone(),
            retention.clone(),
        )?;
        Ok(startup)
    }

    pub(crate) fn observe_unchanged_review_store(
        _token: &HumanMaintenanceSourceToken,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        Err(offline_migration_removed_error())
    }
}

#[cfg(test)]
mod tests;
