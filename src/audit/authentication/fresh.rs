//! Exclusive construction of the operator-private AuthenticationLedger at logical format 5.
use super::{budget::CapacityOwner, source_authority as authority, *};
use crate::{
    audit::storage::{StoreStorage, verify_connection_main},
    control_fs::{Directory, absolute_path},
    human_authority::{
        HumanAuthorityMarkerReceiptV1, HumanSourceDescriptorV1, HumanSourceKindV1,
        valid_source_filename,
    },
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, TransactionBehavior};
use std::os::unix::fs::MetadataExt;

/// The creation inode, namespace and marker verified by the Auth5 startup
/// opener. Acquiring and checking a human-source owner is a separate step.
pub struct FreshAuthenticationSource {
    descriptor: HumanSourceDescriptorV1,
}

impl FreshAuthenticationSource {
    pub fn descriptor(&self) -> &HumanSourceDescriptorV1 {
        &self.descriptor
    }
}

/// Payloads funded before any user-scoped facts or terminal promises exist.
fn funded_prefix(
    installation: Uuid,
    namespace: Uuid,
    policy: &AuthenticationAuditPolicyV1,
    capacity: &AuthenticationCapacityPlanV1,
    redactor: &Redactor,
) -> Result<(String, String, budget::BudgetReplay)> {
    let genesis = format::genesis_payload(installation, namespace, policy, redactor)?;
    let plan = format::checked_json(
        &format::Entry::CapacityPlan {
            plan: capacity.clone(),
        },
        redactor,
    )?;
    let budget = format::fund_new_plan(policy, capacity, &genesis, &plan)?;
    Ok((genesis, plan, budget))
}

fn native_anchor(
    installation: Uuid,
    namespace: Uuid,
    source: Uuid,
    previous_hash: &str,
) -> format::Entry {
    format::Entry::SourceAnchor {
        anchor: authority::SourceAnchor {
            version: 2,
            protocol: authority::PROTOCOL.to_owned(),
            from_format: None,
            format: 5,
            migration_id: None,
            installation_id: installation,
            source_id: source,
            durable_namespace_id: namespace,
            kind: HumanSourceKindV1::AuthenticationLedger,
            previous_sequence: 2,
            previous_hash: previous_hash.to_owned(),
        },
    }
}

fn charged_payload(entry: format::Entry, redactor: &Redactor) -> Result<String> {
    format::checked_json(
        &format::Entry::Charged {
            charge: CapacityOwner::Unscoped,
            entry: Box::new(entry),
        },
        redactor,
    )
}

struct NativeGenesis {
    received: String,
    genesis: String,
    plan: String,
    anchor: String,
    snapshot: authority::Snapshot,
}

impl NativeGenesis {
    fn prepare(
        installation: Uuid,
        policy: &AuthenticationAuditPolicyV1,
        capacity: &AuthenticationCapacityPlanV1,
        redactor: &Redactor,
    ) -> Result<(Self, budget::BudgetReplay)> {
        format::validate_policy(installation, policy, redactor)?;
        capacity.validate()?;
        let namespace = Uuid::new_v4();
        let received = format::timestamp();
        let (genesis, plan, mut budget) =
            funded_prefix(installation, namespace, policy, capacity, redactor)?;
        let genesis_hash = format::digest(1, &received, format::ZERO_HASH, &genesis);
        let plan_hash = format::digest(2, &received, &genesis_hash, &plan);
        let logical = native_anchor(installation, namespace, Uuid::new_v4(), &plan_hash);
        let anchor = charged_payload(logical.clone(), redactor)?;
        budget.accept_authority(Some(&CapacityOwner::Unscoped), u64::try_from(anchor.len())?)?;
        let receipt = AuthenticationReceiptV1 {
            namespace_id: namespace,
            sequence: 3,
            hash: format::digest(3, &received, &plan_hash, &anchor),
        };
        let mut snapshot = None;
        authority::Snapshot::apply(&mut snapshot, &logical, &receipt, &plan_hash, installation)?;
        Ok((
            Self {
                received,
                genesis,
                plan,
                anchor,
                snapshot: snapshot.ok_or(AuthenticationAuditFailureV1::Integrity)?,
            },
            budget,
        ))
    }

    fn write(&self, db: &Connection, redactor: &Redactor) -> Result<()> {
        let source = &self.snapshot.anchor;
        let first = format::write_genesis(
            db,
            source.installation_id,
            source.durable_namespace_id,
            &self.received,
            &self.genesis,
        )?;
        let plan = format::append_fact(db, &first, &self.received, &self.plan)?;
        let marker = format::append_fact(db, &plan, &self.received, &self.anchor)?;
        authority::exact(marker.head == self.snapshot.anchor_receipt)?;
        db.execute_batch(authority::SCHEMA.1)?;
        self.snapshot.write(db, &self.received, redactor)?;
        db.pragma_update(None, "user_version", format::HELD_CLOSE_VERSION)?;
        Ok(())
    }
}

impl AuthenticationAudit {
    /// Fund the native marker, setup Owner, first gateway Owner and one
    /// subsequent gateway Owner before setup reserves its final directory.
    pub(crate) fn validate_fresh_owned_source(
        installation_id: Uuid,
        policy: &AuthenticationAuditPolicyV1,
        plan: &AuthenticationCapacityPlanV1,
        redactor: &Redactor,
    ) -> Result<()> {
        let (genesis, mut budget) =
            NativeGenesis::prepare(installation_id, policy, plan, redactor)?;
        let anchor = genesis.snapshot.anchor_receipt;
        let id = Uuid::nil();
        let hash = format::ZERO_HASH;
        let incarnation = format::Entry::SourceIncarnation {
            incarnation: authority::SourceIncarnation {
                version: 1,
                protocol: authority::PROTOCOL.into(),
                operation_id: id,
                anchor: anchor.clone(),
                closure_id: id,
                closure_revision: 1,
                closure_digest: hash.into(),
                control_config_public_digest: hash.into(),
                owner_incarnation: id,
                revision: 1,
                previous_incarnation: None,
                previous_sequence: anchor.sequence,
                previous_hash: hash.into(),
            },
        };
        let first_bytes = charged_payload(incarnation, redactor)?.len();
        // In the startup prefix, sequences 3 through 5 and revisions 1
        // through 3 have one digit. All UUIDs and hashes have fixed widths.
        // Each later incarnation replaces the serialized null with a receipt
        // of the same encoded length as the anchor.
        let linked_bytes = first_bytes + serde_json::to_vec(&anchor)?.len() - "null".len();
        for bytes in [first_bytes, linked_bytes, linked_bytes] {
            budget.accept_authority(Some(&CapacityOwner::Unscoped), u64::try_from(bytes)?)?;
        }
        Ok(())
    }

    /// Create a fresh Auth5 source in an existing private directory. The
    /// logical marker is 5 and the SQLite AIGA user_version is 1_000_006
    /// (held-close accounting).
    /// Any existing main or companion is refused before SQLite opens it.
    /// An interrupted creation preserves the destination for inspection.
    pub fn create_fresh_owned_source(
        path: &Path,
        installation_id: Uuid,
        policy: AuthenticationAuditPolicyV1,
        plan: AuthenticationCapacityPlanV1,
        redactor: Redactor,
    ) -> Result<FreshAuthenticationSource> {
        ensure!(
            path.is_absolute(),
            AuthenticationAuditFailureV1::InvalidInput
        );
        let path = absolute_path(path)?;
        let leaf = path
            .file_name()
            .and_then(|v| v.to_str())
            .context("authentication filename required")?;
        ensure!(
            valid_source_filename(&leaf.to_ascii_lowercase()),
            AuthenticationAuditFailureV1::InvalidInput
        );
        let parent =
            Directory::open_existing(path.parent().context("authentication parent required")?)?;
        let (genesis, _) = NativeGenesis::prepare(installation_id, &policy, &plan, &redactor)?;
        let (backing, guard) = StoreStorage::create_new(&path)?;
        let binding = backing.retained_binding()?;
        authority::exact(
            backing.created_here()
                && binding.path() == path
                && binding.parent_identity() == parent.physical_identity()?,
        )?;
        let marker = &genesis.snapshot.anchor_receipt;
        let descriptor = HumanSourceDescriptorV1 {
            source_id: genesis.snapshot.anchor.source_id,
            kind: HumanSourceKindV1::AuthenticationLedger,
            installation_id,
            durable_namespace_id: marker.namespace_id,
            tenant_id: None,
            storage_binding: binding,
            required_format: 5,
            authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                seq: i64::try_from(marker.sequence)?,
                hash: marker.hash.clone(),
            },
        };
        crate::human_authority::validate_sources(
            std::slice::from_ref(&descriptor),
            installation_id,
        )?;
        parent.durable_bootstrap()?;
        // Check the length on the same creation inode before SQLite can
        // change its journal mode. No raw database descriptor is opened.
        let facts = std::fs::symlink_metadata(backing.path())?;
        authority::exact(
            facts.is_file()
                && facts.len() == 0
                && (facts.dev(), facts.ino()) == descriptor.storage_binding.source_identity(),
        )?;
        backing.verify_names()?;
        let mut db = durable::connection(&backing, false)?;
        verify_connection_main(&backing, &db)?;
        durable::durability(&db)?;
        let mode: String = db.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
        ensure!(mode == "wal", AuthenticationAuditFailureV1::Format);
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_connection_main(&backing, &tx)?;
        genesis.write(&tx, &redactor)?;
        let verified =
            format::replay_review(&tx, installation_id, &policy, &redactor, Some(marker))?;
        authority::exact(verified.verified.head == *marker)?;
        verify_connection_main(&backing, &tx)?;
        tx.commit()?;
        verify_connection_main(&backing, &db)?;
        let checkpoint: (i64, i64, i64) =
            db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        ensure!(
            checkpoint == (0, 0, 0),
            AuthenticationAuditFailureV1::Integrity
        );
        verify_connection_main(&backing, &db)?;
        db.close().map_err(|(_, error)| error)?;
        backing.sync_closed(&guard)?;
        source_authority_migration::confirm_fresh(
            backing,
            &guard,
            &descriptor,
            policy,
            &plan,
            redactor,
        )?;
        Ok(FreshAuthenticationSource { descriptor })
    }
}
