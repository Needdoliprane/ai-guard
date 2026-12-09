//! Native origin for a newly created tenant Store. Its public result describes
//! the source for the manifest; only the owned startup protocol retains it.
use super::*;
use crate::control::egress_flow::Source16EgressLimitsV1;
use crate::human_authority::{
    HumanAuthorityMarkerReceiptV1, HumanSourceDescriptorV1, HumanSourceKindV1,
    SourceStorageBindingV1,
};
use uuid::Uuid;

pub(in crate::audit) mod catalog_origin;
pub(in crate::audit) mod flow_genesis;
pub(in crate::audit) mod native_activation;
pub(crate) use native_activation::NativeActivationOutcomeV1;
#[cfg(test)]
pub(in crate::audit) mod tests;

const BINDING_DOMAIN: &str = "ai-guard:fresh-tenant-storage:v1";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshTenantProfile {
    #[default]
    Store15,
    Store16(Source16EgressLimitsV1),
}

impl FreshTenantProfile {
    pub(crate) fn format(self) -> u32 {
        match self {
            Self::Store15 => 15,
            Self::Store16(_) => 16,
        }
    }

    fn is_store15(&self) -> bool {
        *self == Self::Store15
    }

    fn validate(self) -> anyhow::Result<()> {
        if let Self::Store16(limits) = self {
            limits.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TenantCreationV1 {
    installation_id: Uuid,
    source_id: Uuid,
    tenant_id: String,
    storage_binding_digest: String,
    #[serde(default, skip_serializing_if = "FreshTenantProfile::is_store15")]
    pub(in crate::audit) profile: FreshTenantProfile,
}

impl TenantCreationV1 {
    pub(super) fn validate_prefix(
        &self,
        db: &Connection,
        first: &StoredEvent,
    ) -> anyhow::Result<()> {
        let (namespace, seq, hash, tenant): (String, i64, String, String) = db.query_row(
            "SELECT namespace_uuid,genesis_seq,genesis_hash,tenant_id FROM control_meta,tenant_binding
             WHERE control_meta.singleton=1 AND tenant_binding.singleton=1",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let event = &first.event;
        let zero = "0".repeat(64);
        self.profile.validate()?;
        anyhow::ensure!(
            db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?
                == self.profile.format()
                && seq == 1
                && first.seq == 1
                && first.hash == hash
                && first.prev_hash == zero
                && event.kind == "control.schema.genesis"
                && event.source == "gateway"
                && event.provenance == "observed"
                && event.data["version"] == 3
                && event.data["previous_seq"] == 0
                && event.data["previous_hash"] == zero
                && event.data["namespace_uuid"] == namespace
                && !Uuid::parse_str(&namespace)?.is_nil()
                && !self.installation_id.is_nil()
                && !self.source_id.is_nil()
                && self.tenant_id == tenant
                && event.data["fresh_tenant"] == serde_json::to_value(self)?,
            "native tenant genesis differs from the initial control prefix"
        );
        verify_native_event_bytes(db, first)?;
        validate_tenant_id(&tenant)?;
        crate::control::hash(&self.storage_binding_digest)
    }
}

/// The stored JSON must be the exact bytes of the typed event; checking a
/// parsed Value alone loses duplicate keys from its nested data.
pub(super) fn verify_native_event_bytes(
    db: &Connection,
    stored: &StoredEvent,
) -> anyhow::Result<()> {
    let canonical = serde_json::to_string(&stored.event)?;
    let same: bool = db.query_row(
        "SELECT payload=?2 FROM events WHERE seq=?1",
        params![stored.seq, canonical],
        |row| row.get(0),
    )?;
    anyhow::ensure!(
        same && stored.hash
            == digest(
                stored.seq,
                &stored.received_at,
                &stored.prev_hash,
                &canonical
            ),
        "native genesis event differs from its canonical bytes"
    );
    Ok(())
}

/// This non-serializable witness is constructed only under the exclusive
/// initialization guard in the transaction that wrote the first event.
pub(super) struct FreshTenantOrigin {
    first: AuthorityReceiptV1,
}

impl FreshTenantOrigin {
    pub(super) fn first_receipt(&self) -> &AuthorityReceiptV1 {
        &self.first
    }
}

pub(in crate::audit) fn read_creation(
    db: &Connection,
) -> anyhow::Result<Option<(TenantCreationV1, AuthorityReceiptV1)>> {
    let (_, first) = super::control::verified_genesis(db)?;
    let Some(data) = first.event.data.get("fresh_tenant") else {
        return Ok(None);
    };
    let creation: TenantCreationV1 = serde_json::from_value(data.clone())?;
    creation.validate_prefix(db, &first)?;
    Ok(Some((
        creation,
        AuthorityReceiptV1 {
            seq: first.seq,
            hash: first.hash,
        },
    )))
}

/// True only for a Store whose first durable event is a native tenant
/// creation; a migrated source never qualifies.
pub(in crate::audit) fn native_origin(db: &Connection) -> anyhow::Result<bool> {
    Ok(read_creation(db)?.is_some())
}

/// The tenant's control origin, as read from this database. Non-serializable,
/// with a private field: only `TenantOrigin::read` builds it, so no caller can
/// hand an identity gate a missing native origin.
pub(in crate::audit) struct TenantOrigin {
    #[cfg_attr(test, allow(dead_code))]
    version: i64,
    native_installation: Option<Uuid>,
}

impl TenantOrigin {
    /// The installation that created this tenant natively, read only from the
    /// chained control genesis (`control::verified_genesis`): neither adding nor
    /// removing the fresh-tenant creation is possible without breaking the
    /// chain. Formats before Store15 and Stores converted from a legacy history
    /// have none. The owned startup also binds this origin to the closure anchor
    /// (`verify_anchor`).
    pub(in crate::audit) fn read(db: &Connection) -> anyhow::Result<Self> {
        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        Ok(Self {
            version,
            native_installation: if version >= 15 {
                read_creation(db)?.map(|(creation, _)| creation.installation_id)
            } else {
                None
            },
        })
    }

    pub(in crate::audit) fn native_installation(&self) -> Option<Uuid> {
        self.native_installation
    }

    #[cfg(not(test))]
    pub(in crate::audit) fn is_owned_v1_format(&self) -> bool {
        self.version >= 15
    }
}

/// Review, E1 and the earlier catalogs keep their own record contracts on a
/// native16 Store. Its first durable event identifies the inherited profile.
/// This alone never admits a writer: the scoped owned entries (G11 C1) and
/// the checked registry and workload schemas also require the retained
/// source's scoped access.
pub(in crate::audit) fn inherited_format(db: &Connection) -> anyhow::Result<i64> {
    let physical: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if physical == 16 {
        native16_origin(db)?;
        return Ok(15);
    }
    Ok(physical)
}

/// Why a physical Store16 has no admissible native origin. Any other error
/// of the genesis read (a broken chained digest, a divergent prefix) keeps
/// its own diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::audit) enum Native16OriginFailure {
    /// The chained genesis records no native tenant creation.
    Missing,
    /// The native creation selected the Store15 profile.
    Store15Profile,
}

impl std::fmt::Display for Native16OriginFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing native format16 origin",
            Self::Store15Profile => "format16 differs from the initial tenant profile",
        })
    }
}

impl std::error::Error for Native16OriginFailure {}

/// The first receipt and the E2 limits committed by the genesis of a native
/// Store16. A Store15 profile or a source without native origin is refused
/// with a typed `Native16OriginFailure`.
pub(in crate::audit) fn native16_origin(
    db: &Connection,
) -> anyhow::Result<(AuthorityReceiptV1, Source16EgressLimitsV1)> {
    let (creation, first) = read_creation(db)?.ok_or(Native16OriginFailure::Missing)?;
    match creation.profile {
        FreshTenantProfile::Store16(limits) => Ok((first, limits)),
        FreshTenantProfile::Store15 => Err(Native16OriginFailure::Store15Profile.into()),
    }
}

/// Both directions matter: migrated markers cannot describe a native origin.
pub(super) fn verify_genesis_origin(
    db: &Connection,
    receipt: Option<&AuthorityReceiptV1>,
) -> anyhow::Result<()> {
    let observed = read_creation(db)?;
    anyhow::ensure!(
        observed.as_ref().map(|(_, first)| first) == receipt,
        "tenant genesis origins differ"
    );
    Ok(())
}

pub(super) fn verify_first_receipt(
    db: &Connection,
    receipt: &AuthorityReceiptV1,
) -> anyhow::Result<()> {
    verify_genesis_origin(db, Some(receipt))
}

pub(super) fn verify_anchor(
    db: &Connection,
    anchor: &review_authority::SourceAnchorV1,
) -> anyhow::Result<()> {
    let observed = read_creation(db)?;
    anyhow::ensure!(
        observed.as_ref().map(|(_, first)| first) == anchor.first_receipt.as_ref(),
        "tenant authority origin differs"
    );
    if let Some((creation, _)) = observed {
        anyhow::ensure!(
            creation.installation_id == anchor.installation_id
                && creation.source_id == anchor.source_id
                && creation.profile.format() == anchor.format
                && creation.tenant_id == anchor.tenant_id,
            "tenant authority differs from its initial source"
        );
    }
    Ok(())
}

pub(super) fn verify_backing(db: &Connection, backing: &StoreStorage) -> anyhow::Result<()> {
    native_backing_is_proven(db, backing).map(|_| ())
}

/// True when the canonical native genesis commits to this retained backing.
pub(super) fn native_backing_is_proven(
    db: &Connection,
    backing: &StoreStorage,
) -> anyhow::Result<bool> {
    let Some((creation, _)) = read_creation(db)? else {
        return Ok(false);
    };
    anyhow::ensure!(
        creation.storage_binding_digest
            == crate::control::content_hash(BINDING_DOMAIN, &backing.retained_binding()?)?,
        "native tenant storage differs from its initial binding"
    );
    Ok(true)
}

/// Old events identify the migration. Native event IDs are separated by kind
/// and commit to the receipt of the actual first event in this database.
pub(super) fn genesis_event_id(
    kind: &str,
    version: u32,
    expected_from: u32,
    from: Option<u32>,
    migration: Option<Uuid>,
    first: Option<&AuthorityReceiptV1>,
) -> anyhow::Result<Uuid> {
    match (version, from, migration, first) {
        (1, Some(from), Some(id), None) if from == expected_from && !id.is_nil() => Ok(id),
        (2, None, None, Some(receipt)) if receipt.seq == 1 => {
            crate::control::hash(&receipt.hash)?;
            let mut hash = Sha256::new();
            hash.update(b"ai-guard:fresh-tenant-event:v1\0");
            hash.update(kind.as_bytes());
            hash.update([0]);
            hash.update(receipt.hash.as_bytes());
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&hash.finalize()[..16]);
            Ok(uuid::Builder::from_custom_bytes(bytes).into_uuid())
        }
        _ => anyhow::bail!("invalid tenant genesis origin"),
    }
}

impl Store {
    /// Create one tenant at its final, private path. An existing file or SQLite
    /// companion is refused. A failed or interrupted creation is left in place.
    /// Only a complete, synchronized source descriptor is returned to the caller.
    pub fn create_fresh_owned_tenant(
        path: &Path,
        tenant_id: &str,
        installation_id: Uuid,
        redactor: Redactor,
        max_events: u64,
        capacity: AuditCapacityPolicyV1,
    ) -> anyhow::Result<HumanSourceDescriptorV1> {
        Self::create_fresh_owned_tenant_with_profile(
            path,
            tenant_id,
            installation_id,
            redactor,
            max_events,
            capacity,
            FreshTenantProfile::Store15,
        )
    }

    pub(crate) fn create_fresh_owned_tenant_with_profile(
        path: &Path,
        tenant_id: &str,
        installation_id: Uuid,
        redactor: Redactor,
        max_events: u64,
        capacity: AuditCapacityPolicyV1,
        profile: FreshTenantProfile,
    ) -> anyhow::Result<HumanSourceDescriptorV1> {
        profile.validate()?;
        validate_tenant_id(tenant_id)?;
        capacity.validate(max_events)?;
        anyhow::ensure!(
            !installation_id.is_nil(),
            "invalid native tenant installation"
        );
        anyhow::ensure!(
            crate::control_fs::absolute_path(path)? == path
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| crate::human_authority::valid_source_filename(
                        &name.to_ascii_lowercase()
                    )),
            "native tenant requires an absolute private source filename"
        );

        anyhow::ensure!(
            path.as_os_str().as_encoded_bytes().len()
                <= crate::operations::fresh_owned_sqlite::MAX_SQLITE_DATABASE_PATH_BYTES,
            "sqlite_path_too_long: SQLite database path exceeds {} bytes (including -journal/-wal sidecars); choose a shorter parent directory",
            crate::operations::fresh_owned_sqlite::MAX_SQLITE_DATABASE_PATH_BYTES
        );
        let (backing, guard) = StoreStorage::create_new(path)?;
        let binding = backing.retained_binding()?;
        let parent = crate::control_fs::Directory::open_existing(&binding.parent_path)?;
        parent.durable_bootstrap()?;
        let db = Connection::open_with_flags(
            backing.path(),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(std::time::Duration::ZERO)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;",
        )?;
        storage::verify_connection_main(&backing, &db)?;
        anyhow::ensure!(
            validate_schema(&db, true)?
                && db.pragma_query_value(None, "page_count", |r| r.get::<_, i64>(0))? == 0,
            "native tenant requires a new empty SQLite file"
        );
        let validated_data_version = db.pragma_query_value(None, "data_version", |r| r.get(0))?;
        // This handle exists only for the typed appenders. Its empty origin
        // has been verified. It never acquires a supervision or Owner lease.
        let store = Self::from_prepared_connection(
            backing,
            db,
            tenant_id,
            redactor,
            max_events,
            PreparedStoreState {
                initial_valid: true,
                fresh_origin: false,
                validated_data_version,
                initial_head: (0, "0".repeat(64)),
                namespace: None,
                capacity: capacity::Cache::default(),
                positive_bindings: metadata::PositiveBindings::default(),
            },
        )
        .with_capacity_policy(capacity)?;
        let descriptor = store.initialize_fresh_tenant(installation_id, binding, profile)?;
        store
            .db
            .into_inner()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?
            .close()
            .map_err(|(_, error)| error)?;
        store.backing.sync_closed(&guard)?;
        anyhow::ensure!(
            store.backing.retained_binding()? == descriptor.storage_binding,
            "native tenant storage changed"
        );
        parent.revalidate()?;
        Ok(descriptor)
    }

    fn initialize_fresh_tenant(
        &self,
        installation_id: Uuid,
        binding: SourceStorageBindingV1,
        profile: FreshTenantProfile,
    ) -> anyhow::Result<HumanSourceDescriptorV1> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        storage::verify_connection_main(&self.backing, &tx)?;
        anyhow::ensure!(
            self.backing.created_here() && validate_schema(&tx, true)?,
            "native tenant source is occupied"
        );
        let source_id = Uuid::new_v4();
        let creation = TenantCreationV1 {
            installation_id,
            source_id,
            tenant_id: self.tenant_id.clone(),
            storage_binding_digest: crate::control::content_hash(BINDING_DOMAIN, &binding)?,
            profile,
        };
        for (_, _, sql) in SCHEMA
            .iter()
            .chain(egress::SCHEMA.iter())
            .chain(review_authority::SCHEMA.iter())
            .chain(review_binding::SCHEMA.iter())
        {
            tx.execute_batch(sql)?;
        }
        if let FreshTenantProfile::Store16(_) = profile {
            for (_, _, sql) in control16_catalog::SCHEMA {
                tx.execute_batch(sql)?;
            }
        }
        tx.execute("INSERT INTO quota(id,bytes) VALUES(1,0)", [])?;
        tx.execute(
            "INSERT INTO tenant_binding(singleton,tenant_id,schema_version) VALUES(1,?1,1)",
            [&self.tenant_id],
        )?;
        tx.pragma_update(None, "user_version", profile.format())?;
        control::initialize_genesis(&tx, self.max_events, &self.redactor, Some(creation))?;
        let (seq, hash) = audit_head(&tx)?;
        let origin = FreshTenantOrigin {
            first: AuthorityReceiptV1 { seq, hash },
        };
        verify_first_receipt(&tx, origin.first_receipt())?;
        // The workload catalog seeds the clock floor from the real first row.
        // Each later genesis uses the floor and budgets of the inherited ledger.
        workload::initialize(self, &tx)?;
        self.initialize_supervision(&tx)?;
        self.initialize_identity(&tx)?;
        self.initialize_human_access(&tx)?;
        broker_registry::initialize(self, &tx)?;
        relay::initialize(&tx)?;
        for (_, _, sql) in WORKLOAD_INDEX_SCHEMA {
            tx.execute_batch(sql)?;
        }
        self.initialize_human_brokers(&tx)?;
        kubernetes_admission::initialize(self, &tx)?;
        kubernetes_admission::initialize_policy(self, &tx)?;
        self.initialize_human_workers(&tx)?;
        kubernetes_session::initialize_fresh(self, &tx, &origin)?;
        // G11 D1: the effect ledger family belongs to the native catalog.
        kubernetes_session::effects::initialize_fresh(self, &tx, &origin)?;
        broker_registry::checkpoint_genesis::initialize_fresh(self, &tx, &origin)?;
        kubernetes_admission::initialize_fresh_recovery(self, &tx, &origin)?;
        self.initialize_fresh_human_rights(&tx, &origin)?;
        let prepare = session_prepare::fresh_marker_event(&tx, &origin)?;
        session_prepare::install_schema(&tx)?;
        let input = serde_json::to_value(&prepare)?;
        let (prepare, payload) = self.prepare_event(prepare)?;
        anyhow::ensure!(
            serde_json::to_value(&prepare)? == input,
            "native session preparation marker changed"
        );
        self.append_identity_in_transaction(&tx, prepare, payload)?;
        // R11: audit retention is part of the native catalog from creation.
        self.initialize_fresh_retention(&tx)?;

        let namespace = review_authority::namespace(&tx)?;
        let (previous_seq, previous_hash) = audit_head(&tx)?;
        let anchor = review_authority::SourceAnchorV1 {
            version: 2,
            protocol: review_authority::SOURCE_PROTOCOL.into(),
            from_format: None,
            format: profile.format(),
            migration_id: None,
            first_receipt: Some(origin.first_receipt().clone()),
            installation_id,
            source_id,
            kind: HumanSourceKindV1::TenantStore,
            tenant_id: self.tenant_id.clone(),
            durable_namespace_id: namespace,
            previous_seq,
            previous_hash,
        };
        let clock = workload::capture_control_time(&tx)?;
        let receipt = review_authority::append_record(
            self,
            &tx,
            anchor.event_id()?,
            review_authority::AuthorityRecordV1::SourceAnchor(anchor),
            Some(&clock),
        )?;
        let mut clock = workload::capture_control_time(&tx)?;
        egress::initialize_fresh(self, &tx, &origin, &clock)?;
        match profile {
            FreshTenantProfile::Store15 => {
                review_startup::verify_store_contents(&tx, &self.tenant_id)?;
            }
            FreshTenantProfile::Store16(limits) => {
                validate_native16_catalog(&tx)?;
                // Only inherited records exist at this point. Their complete
                // projection replay runs before appending the final E2 event.
                control::validate_fresh_inherited_prefix(&tx, &origin)?;
                clock = workload::capture_control_time(&tx)?;
                flow_genesis::initialize(self, &tx, &origin, limits, &clock)?;
                Self::validate_metadata(&tx, &self.tenant_id)?;
                anyhow::ensure!(
                    Self::check_integrity(&tx)?.valid,
                    "invalid native format16 chain"
                );
            }
        }
        verify_backing(&tx, &self.backing)?;
        let descriptor = HumanSourceDescriptorV1 {
            source_id,
            kind: HumanSourceKindV1::TenantStore,
            installation_id,
            durable_namespace_id: namespace,
            tenant_id: Some(self.tenant_id.clone()),
            storage_binding: binding,
            required_format: profile.format(),
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: receipt.seq,
                hash: receipt.hash,
            },
        };
        crate::human_authority::validate_sources(
            std::slice::from_ref(&descriptor),
            installation_id,
        )?;
        storage::verify_connection_main(&self.backing, &tx)?;
        workload::validate_fresh_control_time(&tx, &clock)?;
        tx.commit()?;
        storage::verify_connection_main(&self.backing, &db)?;
        Ok(descriptor)
    }
}
