//! Private reopening capability for owner startup. No wrapper publishes a
//! business Store before its actual incarnation is retained; offline SQLite
//! migrations and SQLite format 14 were removed in V1.
use super::review_authority::{self as authority, AuthorityReceiptV1, ReviewAuthorityFailure};
use super::*;
use crate::control::Source16EgressLimitsV1;
use crate::control_fs::Directory;
use crate::human_authority::{
    HumanSourceKindV1, HumanSourcesWriteEpoch, OwnedSourceToken, SourceStorageBindingV1,
    maintenance::HumanMaintenanceSourceToken, startup::NativeStore16StartupRefusal,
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

pub(super) fn verify_store_contents(db: &Connection, tenant: &str) -> anyhow::Result<()> {
    validate_schema(db, false)?;
    Store::validate_metadata(db, tenant)?;
    // Check the chain before control replay so a canonical Source16 kind on an
    // older schema reports ReservedSource16Event, and never skip Store16's
    // chain check unless check_integrity verified the chain as valid.
    let integrity = Store::check_integrity(db)?;
    require(integrity.valid)?;
    // On an open transaction the valid chain was just hashed on this snapshot.
    control::validate_after_chain(db)
}

struct OpeningAuthority<'a> {
    source: &'a OwnedSourceToken,
    require_native: bool,
}

/// The Store contents that an authority check verifies besides the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contents {
    /// Catalog, quota, every chain link and every control projection. Its
    /// cost grows with the whole Store.
    Full,
    /// The catalog only. Each caller states why these contents need no check
    /// at that point: a validated snapshot that still matches, its own appends
    /// to a checked snapshot, or a full check that the same opening runs
    /// before any effect.
    CatalogOnly,
}
/// Minted only by the union preflight, after its read-only full content check
/// of one owned Store15 source. The opener that follows under the same owner
/// then checks source, catalog and authority on its own read-only probe, and
/// its writer checks the whole contents again before the Store exists: every
/// opening still checks every byte before any effect, twice instead of three
/// times.
pub(crate) struct NativeContentsPreflight {
    source: OwnedSourceToken,
}

impl OpeningAuthority<'_> {
    fn check(&self) -> anyhow::Result<()> {
        self.source.revalidate_authority().map_err(Into::into)
    }

    fn descriptor_fields(
        &self,
    ) -> (
        HumanSourceKindV1,
        u32,
        Option<&str>,
        &SourceStorageBindingV1,
    ) {
        let d = self.source.descriptor();
        (
            d.kind,
            d.required_format,
            d.tenant_id.as_deref(),
            &d.storage_binding,
        )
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
        if self.require_native && required_format == 14 {
            return Err(format14_removed_error());
        }
        if !(matches!(required_format, 14 | 15)
            || (required_format == 16 && self.admits_native16()))
        {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        Ok(())
    }

    /// Only the native owned startup opens a Store16 (G05 store16-open).
    fn admits_native16(&self) -> bool {
        self.require_native
    }

    fn verify(&self, backing: &StoreStorage, db: &Connection, tenant: &str) -> anyhow::Result<()> {
        self.verify_with(backing, db, tenant, Contents::Full)
    }

    fn verify_with(
        &self,
        backing: &StoreStorage,
        db: &Connection,
        tenant: &str,
        contents: Contents,
    ) -> anyhow::Result<()> {
        self.physical(backing, db, tenant)?;
        let format: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if self.require_native && format == 14 {
            return Err(format14_removed_error());
        }
        require(
            matches!(format, 14..=16)
                && u32::try_from(format).ok() == Some(self.source.descriptor().required_format),
        )?;
        match contents {
            Contents::Full => verify_store_contents(db, tenant)?,
            Contents::CatalogOnly => {
                validate_schema(db, false)?;
            }
        }
        verified_startup_snapshot(db, backing, tenant, self.source, self.require_native)?;
        // An existing incarnation may belong to a previous process.
        // Only retain(), under WRITE, requires this owner's incarnation.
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
            if parent.private_entry(OsStr::new(&name))?.is_some() {
                // A typed refusal: the gateway prints it with its recovery.
                return Err(NativeStore16StartupRefusal::SqliteCompanionPresent.into());
            }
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
    contents: Contents,
    observe: impl FnOnce(&Transaction<'_>, Option<&authority::AuthoritySnapshot>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if let Some(limits) = native16_limits {
        if !authority.require_native {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        let source = authority.source;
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
                contents,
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
    probe_review_connection(probe, backing, tenant, authority, None, contents, observe)
}

fn probe_review_connection<T>(
    probe: Connection,
    backing: &StoreStorage,
    tenant: &str,
    authority: &OpeningAuthority<'_>,
    native16: Option<(&OwnedSourceToken, Source16EgressLimitsV1)>,
    contents: Contents,
    observe: impl FnOnce(&Transaction<'_>, Option<&authority::AuthoritySnapshot>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    probe.busy_timeout(std::time::Duration::ZERO)?;
    probe.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let result = {
        let tx = Transaction::new_unchecked(&probe, rusqlite::TransactionBehavior::Deferred)?;
        let snapshot = if let Some((source, limits)) = native16 {
            Some(verify_native16_snapshot(
                &tx, backing, tenant, source, limits,
            )?)
        } else {
            authority.verify_with(backing, &tx, tenant, contents)?;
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
) -> anyhow::Result<authority::AuthoritySnapshot> {
    let authority = OpeningAuthority {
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
    control16_catalog::suffix::verify_owned_inactive_suffix(tx, limits, source_first).map_err(
        |error| {
            if error.downcast_ref()
                == Some(&control16_catalog::suffix::SuffixFailure::AttributedReplayRequired)
            {
                NativeStore16StartupRefusal::AttributedReplayRequired.into()
            } else {
                error
            }
        },
    )?;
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

/// `PRAGMA synchronous` reads back 3 for EXTRA.
const NATIVE16_SYNCHRONOUS_EXTRA: i64 = 3;

/// `probe` is `Full` unless the union preflight has just checked these
/// contents read-only under the same owner (`NativeContentsPreflight`).
fn open_review(
    path: &Path,
    tenant: &str,
    redactor: Redactor,
    max_events: u64,
    authority: OpeningAuthority<'_>,
    probe: Contents,
) -> anyhow::Result<Store> {
    validate_tenant_id(tenant)?;
    anyhow::ensure!(max_events <= i64::MAX as u64, "invalid audit capacity");
    authority.check()?;
    let (kind, format, ..) = authority.descriptor_fields();
    if authority.require_native && format == 14 {
        return Err(format14_removed_error());
    }
    // A native Store16 reaches this writer only from the owned startup, whose
    // cold preflight has checked the configured tenant limits against this
    // source under the same Owner. The writer replays the limits recorded by
    // the native genesis (G05 store16-open).
    let native16 =
        kind == HumanSourceKindV1::TenantStore && format == 16 && authority.admits_native16();
    if !native16 {
        Store::validate_review_startup_profile(kind, format, None)?;
    }
    let (backing, _initialization) = StoreStorage::open_existing(path)?;
    probe_review(&backing, tenant, &authority, None, probe, |_, _| Ok(()))?;
    let mut db = Connection::open_with_flags(
        backing.path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::ZERO)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    if native16 {
        // The next startup's cold preflight reads a rollback-journal main
        // without companions, so a Store16 keeps its persisted DELETE mode.
        // EXTRA also syncs the directory after the journal unlink: a power
        // loss cannot bring back the hot journal of a committed transaction.
        db.execute_batch(
            "PRAGMA synchronous=EXTRA; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;",
        )?;
        let journal: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        let synchronous: i64 = db.pragma_query_value(None, "synchronous", |r| r.get(0))?;
        require(journal == "delete" && synchronous == NATIVE16_SYNCHRONOUS_EXTRA)?;
        authority.verify(&backing, &db, tenant)?;
    } else {
        // This check only binds the writer to the same source before it selects
        // its journal mode. The writer's first transaction below verifies the
        // whole contents before the Store exists, so before any effect.
        authority.verify_with(&backing, &db, tenant, Contents::CatalogOnly)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;
        PRAGMA wal_autocheckpoint=256; PRAGMA journal_size_limit=16777216;")?;
    }
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    authority.verify(&backing, &tx, tenant)?;
    let state = prepared_review_state(&tx)?;
    let changes = tx.total_changes();
    authority.check()?;
    tx.commit()?;
    // A commit by another connection since that full check changes
    // data_version; only then are the contents verified again.
    let contents =
        if validated::ValidatedSnapshot::new(state.validated_data_version, changes).matches(&db)? {
            Contents::CatalogOnly
        } else {
            Contents::Full
        };
    authority.verify_with(&backing, &db, tenant, contents)?;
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
        OpeningAuthority {
            source: &self.source,
            require_native: self.require_native,
        }
    }

    /// The opener fully checked this connection's snapshot. While its
    /// validation marker still matches, a startup transaction checks the
    /// source, catalog and authority only, so the incarnation epoch does not
    /// grow with the Store. Any other change verifies the contents again.
    fn contents(&self, db: &Connection) -> anyhow::Result<Contents> {
        Ok(if self.store.validated.matches(db)? {
            Contents::CatalogOnly
        } else {
            Contents::Full
        })
    }

    /// The Store that this startup will retain, for trust-window regressions.
    #[cfg(test)]
    pub(super) fn store_for_tests(&self) -> &Store {
        &self.store
    }

    fn verify_startup(&self, db: &Connection) -> anyhow::Result<()> {
        let contents = self.contents(db)?;
        self.authority()
            .verify_with(&self.store.backing, db, self.store.tenant_id(), contents)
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
        self.verify_startup(&tx)?;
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
        self.verify_startup(&tx)?;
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
        self.verify_startup(&tx)?;
        // The contents of this snapshot are verified now, by the check above
        // or by its marker; only this append changes them before COMMIT.
        let version: i64 = tx.pragma_query_value(None, "data_version", |row| row.get(0))?;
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
        // This transaction began on a checked snapshot, and its appender
        // has checked its own row, quota and time floor. The source,
        // catalog and authority replay now cover the incarnation.
        self.authority().verify_with(
            &self.store.backing,
            &tx,
            self.store.tenant_id(),
            Contents::CatalogOnly,
        )?;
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
        let changes = tx.total_changes();
        self.same_source(epoch, source)?;
        tx.commit()?;
        lease.floor = head;
        capacity.publish(prefix);
        // As a checked commit: the verified snapshot plus this append.
        self.store.validated.publish(version, changes);
        #[cfg(test)]
        after_commit();
        self.same_source(epoch, source)?;
        // A fresh, real read transaction checks this owner's incarnation after
        // the known commit. No synthetic Transaction/DTO installs authority.
        let tx = Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Deferred)?;
        lease.verify(&self.store.backing, &tx)?;
        self.verify_startup(&tx)?;
        require_current_incarnation(&tx, source)?;
        authority::RetainedReviewAuthority::retain_in_transaction(&self.store, &tx, epoch, source)?;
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
            self.verify_startup(&tx)?;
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
    /// Unconstructible fail-closed shim; offline egress migration was removed in V1.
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

    /// The union preflight of one native Store15 tenant source, with the proof
    /// that its whole contents were checked read-only under this owner.
    pub(crate) fn preflight_native_review_contents(
        source: &OwnedSourceToken,
    ) -> anyhow::Result<NativeContentsPreflight> {
        if source.descriptor().required_format != 15 {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        Self::preflight_native_review_startup(source, None)?;
        Ok(NativeContentsPreflight {
            source: source.clone(),
        })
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
        let authority = OpeningAuthority {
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
        probe_review(
            &backing,
            tenant,
            &authority,
            limits,
            Contents::Full,
            observe,
        )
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
        let authority = OpeningAuthority {
            source,
            require_native,
        };
        authority.check()?;
        if require_native && source.descriptor().required_format == 14 {
            return Err(format14_removed_error());
        }
        let store = open_review(
            path,
            tenant_id,
            redactor,
            max_events,
            authority,
            Contents::Full,
        )?;
        source.revalidate_authority()?;
        Ok(ReviewStoreStartup {
            store,
            source: source.clone(),
            require_native,
        })
    }

    /// The native Store15 opener after the union preflight of this exact
    /// source: its read-only probe checks source, catalog and authority, and
    /// its writer checks the whole contents before the Store exists.
    pub(crate) fn open_review_startup_preflighted(
        path: &Path,
        tenant_id: &str,
        redactor: Redactor,
        max_events: u64,
        source: &OwnedSourceToken,
        preflight: &NativeContentsPreflight,
    ) -> anyhow::Result<ReviewStoreStartup> {
        // A proof for another source or owner is an argument refusal.
        if !preflight.source.same_owner_and_source(source)
            || source.descriptor().required_format != 15
        {
            return Err(ReviewAuthorityFailure::Required.into());
        }
        let authority = OpeningAuthority {
            source,
            require_native: true,
        };
        let store = open_review(
            path,
            tenant_id,
            redactor,
            max_events,
            authority,
            Contents::CatalogOnly,
        )?;
        source.revalidate_authority()?;
        Ok(ReviewStoreStartup {
            store,
            source: source.clone(),
            require_native: true,
        })
    }

    pub(crate) fn observe_unchanged_review_store(
        _token: &HumanMaintenanceSourceToken,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        Err(offline_migration_removed_error())
    }
}

#[cfg(test)]
mod tests;
