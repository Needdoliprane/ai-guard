//! Guarded native Auth5 startup. Offline Auth4->Auth5 conversion and backup
//! migration were removed in V1.
use super::durable::{DurableAuthenticationAudit, LiveState};
use super::source_authority::{self as authority, AuthenticationSourceFailure, SourceIncarnation};
use super::*;
use crate::{
    audit::storage::{InitializationGuard, StoreStorage, verify_connection_main},
    human_authority::{
        HumanSourceDescriptorV1, HumanSourceKindV1, HumanSourcesWriteEpoch, OwnedSourceToken,
    },
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::time::Duration;

fn writer(db: &Connection) -> Result<()> {
    authority::exact(db.transaction_state(Some("main"))? == rusqlite::TransactionState::Write)
}

fn modern_connection(backing: &StoreStorage, readonly: bool, busy: Duration) -> Result<Connection> {
    let db = Connection::open_with_flags(
        backing.path(),
        (if readonly {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        }) | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(busy)?;
    verify_connection_main(backing, &db)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    Ok(db)
}

fn quick(db: &Connection) -> Result<()> {
    let checked: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    ensure!(checked == "ok", AuthenticationAuditFailureV1::Integrity);
    Ok(())
}

/// Token validation precedes the very first mutable SQLite opener. No incarnation
/// is required by this probe: startup must first write it under a WriteEpoch.
fn open_review(
    path: &Path,
    installation: Uuid,
    policy: AuthenticationAuditPolicyV1,
    redactor: Redactor,
    check: impl Fn(&StoreStorage, &Connection) -> Result<()>,
) -> Result<DurableAuthenticationAudit> {
    format::validate_policy(installation, &policy, &redactor)?;
    let (backing, initialization) = StoreStorage::open_existing(path)?;
    open_review_prepared(
        backing,
        &initialization,
        installation,
        policy,
        redactor,
        check,
    )
}

fn open_review_prepared(
    backing: StoreStorage,
    _initialization: &InitializationGuard,
    installation: Uuid,
    policy: AuthenticationAuditPolicyV1,
    redactor: Redactor,
    check: impl Fn(&StoreStorage, &Connection) -> Result<()>,
) -> Result<DurableAuthenticationAudit> {
    let mut probe = modern_connection(&backing, true, Duration::ZERO)?;
    check(&backing, &probe)?;
    let probe_tx = probe.transaction_with_behavior(TransactionBehavior::Deferred)?;
    check(&backing, &probe_tx)?;
    let preflight = {
        let checked = format::replay_review(&probe_tx, installation, &policy, &redactor, None)?;
        let snapshot = checked
            .authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?;
        ensure!(
            snapshot.is_native(),
            AuthenticationSourceFailure::NativeOriginRequired
        );
        checked
    };
    quick(&probe_tx)?;
    check(&backing, &probe_tx)?;
    probe_tx.commit()?;
    check(&backing, &probe)?;
    probe.close().map_err(|(_, e)| e)?;
    let db = modern_connection(&backing, false, Duration::from_millis(100))?;
    check(&backing, &db)?;
    let recheck_tx = Transaction::new_unchecked(&db, TransactionBehavior::Deferred)?;
    check(&backing, &recheck_tx)?;
    let checked = format::replay_review(
        &recheck_tx,
        installation,
        &policy,
        &redactor,
        Some(&preflight.verified.head),
    )?;
    check(&backing, &recheck_tx)?;
    recheck_tx.commit()?;
    check(&backing, &db)?;
    // Existing supported files are WAL already. This is verified only after the
    // read-only preflight and another exact physical check, without adopting a file.
    let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
    ensure!(mode == "wal", AuthenticationAuditFailureV1::Format);
    durable::durability(&db)?;
    check(&backing, &db)?;
    Ok(DurableAuthenticationAudit::from_review_connection(
        backing,
        db,
        installation,
        policy,
        redactor,
        checked.verified,
    ))
}

fn replay_descriptor(
    audit: &DurableAuthenticationAudit,
    descriptor: &HumanSourceDescriptorV1,
) -> Result<format::Replay> {
    let state = audit
        .state
        .try_lock()
        .map_err(|_| AuthenticationSourceFailure::Busy)?;
    let tx = Transaction::new_unchecked(&state.db, TransactionBehavior::Deferred)?;
    verify_connection_main(&audit.backing, &tx)?;
    let checked = format::replay_review(
        &tx,
        audit.installation_id,
        &audit.policy,
        &audit.redactor,
        Some(&state.floor),
    )?;
    authority::exact(checked.verified.namespace_id == descriptor.durable_namespace_id)?;
    let snapshot = checked
        .authority
        .as_ref()
        .ok_or(AuthenticationSourceFailure::Required)?;
    ensure!(
        snapshot.is_native(),
        AuthenticationSourceFailure::NativeOriginRequired
    );
    snapshot.match_descriptor(descriptor)?;
    verify_connection_main(&audit.backing, &tx)?;
    tx.commit()?;
    Ok(checked)
}

pub(super) fn confirm_fresh(
    backing: StoreStorage,
    initialization: &InitializationGuard,
    descriptor: &HumanSourceDescriptorV1,
    policy: AuthenticationAuditPolicyV1,
    capacity: &AuthenticationCapacityPlanV1,
    redactor: Redactor,
) -> Result<()> {
    // Reopen the closed creation inode through the modern startup VFS path
    // while the same initialization lock still excludes cooperating opens.
    let audit = open_review_prepared(
        backing,
        initialization,
        descriptor.installation_id,
        policy,
        redactor,
        |backing, db| {
            authority::exact(backing.retained_binding()? == descriptor.storage_binding)?;
            verify_connection_main(backing, db)
        },
    )?;
    let checked = replay_descriptor(&audit, descriptor)?;
    let snapshot = checked
        .authority
        .ok_or(AuthenticationSourceFailure::Required)?;
    authority::exact(
        snapshot.anchor.version == 2
            && snapshot.incarnation.is_none()
            && checked.verified.records == 3
            && checked.verified.head == snapshot.anchor_receipt
            && checked.budget.plan.as_ref() == Some(capacity),
    )?;
    let state = audit
        .state
        .into_inner()
        .map_err(|_| AuthenticationSourceFailure::Busy)?;
    state.db.close().map_err(|(_, error)| error)?;
    authority::exact(audit.backing.retained_binding()? == descriptor.storage_binding)
}

fn append_authority(
    audit: &DurableAuthenticationAudit,
    db: &Connection,
    got: format::Replay,
    logical: format::Entry,
) -> Result<AuthenticationReceiptV1> {
    writer(db)?;
    if let format::Entry::SourceIncarnation { incarnation } = &logical {
        ensure!(
            !got.incarnation_operations
                .contains(&incarnation.operation_id),
            AuthenticationAuditFailureV1::Conflict
        );
    }
    let entry = format::Entry::Charged {
        charge: budget::CapacityOwner::Unscoped,
        entry: Box::new(logical.clone()),
    };
    let payload = format::checked_json(&entry, &audit.redactor)?;
    got.budget
        .validate_authority(Some(&budget::CapacityOwner::Unscoped), payload.len() as u64)?;
    let records = got
        .verified
        .records
        .checked_add(1)
        .ok_or(AuthenticationAuditFailureV1::Capacity)?;
    let bytes = got
        .verified
        .serialized_bytes
        .checked_add(payload.len() as u64)
        .ok_or(AuthenticationAuditFailureV1::Capacity)?;
    got.check_terminal_capacity(&entry, records, bytes, &audit.policy)?;
    let received = authority::clock(&got.wall_floor)?;
    let hash = format::digest(records, &received, &got.verified.head.hash, &payload);
    let receipt = AuthenticationReceiptV1 {
        namespace_id: got.verified.namespace_id,
        sequence: records,
        hash: hash.clone(),
    };
    let mut projection = got.authority;
    authority::Snapshot::apply(
        &mut projection,
        &logical,
        &receipt,
        &got.verified.head.hash,
        audit.installation_id,
    )?;
    authority::exact(
        db.execute(
            "INSERT INTO authentication_entries(seq,received_at,prev_hash,hash,payload) VALUES(?1,?2,?3,?4,?5)",
            params![records as i64, received, got.verified.head.hash, hash, payload],
        )? == 1,
    )?;
    authority::exact(
        db.execute(
            "UPDATE authentication_quota SET records=?1,bytes=?2 WHERE singleton=1 AND records=?3 AND bytes=?4",
            params![
                records as i64,
                bytes as i64,
                got.verified.records as i64,
                got.verified.serialized_bytes as i64,
            ],
        )? == 1,
    )?;
    projection
        .ok_or(AuthenticationSourceFailure::Mismatch)?
        .write(db, &received, &audit.redactor)?;
    let verified = format::replay_review(
        db,
        audit.installation_id,
        &audit.policy,
        &audit.redactor,
        Some(&got.verified.head),
    )?;
    authority::exact(verified.verified.head == receipt)?;
    Ok(receipt)
}

pub(crate) struct AuthenticationReviewStartup {
    audit: DurableAuthenticationAudit,
    source: OwnedSourceToken,
}

impl AuthenticationReviewStartup {
    pub(crate) fn durable_wall_floor(&self) -> Result<chrono::DateTime<chrono::Utc>> {
        Ok(self.floor_and_capacity_plan()?.0)
    }

    pub(crate) fn require_capacity_plan(
        &self,
        expected: &AuthenticationCapacityPlanV1,
    ) -> Result<()> {
        expected.validate()?;
        authority::exact(self.floor_and_capacity_plan()?.1.as_ref() == Some(expected))
    }

    fn floor_and_capacity_plan(
        &self,
    ) -> Result<(
        chrono::DateTime<chrono::Utc>,
        Option<AuthenticationCapacityPlanV1>,
    )> {
        let state = self
            .audit
            .state
            .try_lock()
            .map_err(|_| AuthenticationSourceFailure::Busy)?;
        authority::physical(&self.audit.backing, &state.db, &self.source)?;
        let got = format::replay_review(
            &state.db,
            self.audit.installation_id,
            &self.audit.policy,
            &self.audit.redactor,
            Some(&state.floor),
        )?;
        got.authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?
            .match_anchor(&self.source)?;
        Ok((
            chrono::DateTime::parse_from_rfc3339(&got.wall_floor)?.with_timezone(&chrono::Utc),
            got.budget.plan,
        ))
    }

    /// Verified predecessor revision for startup CAS; never an execution capability.
    /// This deliberately accepts a prior owner incarnation only as history.
    pub(crate) fn current_incarnation_revision(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
    ) -> Result<u64> {
        epoch.validate_source(source)?;
        ensure!(
            self.source.same_owner_and_source(source),
            AuthenticationSourceFailure::Required
        );
        let mut state = self
            .audit
            .state
            .try_lock()
            .map_err(|_| AuthenticationSourceFailure::Busy)?;
        let LiveState { db, floor } = &mut *state;
        authority::physical(&self.audit.backing, db, source)?;
        epoch.validate_source(source)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
        authority::physical(&self.audit.backing, &tx, source)?;
        epoch.validate_source(source)?;
        let got = format::replay_review(
            &tx,
            self.audit.installation_id,
            &self.audit.policy,
            &self.audit.redactor,
            Some(floor),
        )?;
        let snapshot = got
            .authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?;
        snapshot.match_anchor(source)?;
        let revision = snapshot
            .incarnation
            .as_ref()
            .map_or(0, |(incarnation, _)| incarnation.revision);
        epoch.validate_source(source)?;
        authority::physical(&self.audit.backing, &tx, source)?;
        tx.commit()?;
        // Retain a known verified head even if a later check refuses publication.
        if got.verified.head.sequence > floor.sequence {
            *floor = got.verified.head;
        }
        epoch.validate_source(source)?;
        authority::physical(&self.audit.backing, db, source)?;
        epoch.validate_source(source)?;
        Ok(revision)
    }

    pub(crate) fn append_incarnation(
        &self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
        operation_id: Uuid,
        expected_revision: u64,
    ) -> Result<AuthenticationReceiptV1> {
        epoch.validate_source(source)?;
        ensure!(
            self.source.same_owner_and_source(source),
            AuthenticationSourceFailure::Required
        );
        let mut state = self
            .audit
            .state
            .try_lock()
            .map_err(|_| AuthenticationSourceFailure::Busy)?;
        let LiveState { db, floor } = &mut *state;
        authority::physical(&self.audit.backing, db, source)?;
        epoch.validate_source(source)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        epoch.validate_source(source)?;
        authority::physical(&self.audit.backing, &tx, source)?;
        let got = format::replay_review(
            &tx,
            self.audit.installation_id,
            &self.audit.policy,
            &self.audit.redactor,
            Some(floor),
        )?;
        *floor = got.verified.head.clone();
        let snapshot = got
            .authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?;
        snapshot.match_anchor(source)?;
        authority::clock(&got.wall_floor)?;
        let c = source.closure();
        let receipt = if let Some((old, receipt)) = snapshot
            .incarnation
            .as_ref()
            .filter(|(old, _)| old.operation_id == operation_id)
        {
            snapshot.match_current(source)?;
            authority::exact(expected_revision.checked_add(1) == Some(old.revision))?;
            receipt.clone()
        } else {
            let revision = snapshot
                .incarnation
                .as_ref()
                .map_or(0, |(old, _)| old.revision);
            authority::exact(revision == expected_revision)?;
            let logical = format::Entry::SourceIncarnation {
                incarnation: SourceIncarnation {
                    version: 1,
                    protocol: authority::PROTOCOL.into(),
                    operation_id,
                    anchor: snapshot.anchor_receipt.clone(),
                    closure_id: c.closure_id,
                    closure_revision: c.closure_revision,
                    closure_digest: c.closure_digest.clone(),
                    control_config_public_digest: c.configuration.public_config_digest.clone(),
                    owner_incarnation: source.incarnation(),
                    revision: revision
                        .checked_add(1)
                        .ok_or(AuthenticationSourceFailure::Mismatch)?,
                    previous_incarnation: snapshot.incarnation.as_ref().map(|(_, r)| r.clone()),
                    previous_sequence: got.verified.head.sequence,
                    previous_hash: got.verified.head.hash.clone(),
                },
            };
            epoch.validate_source(source)?;
            append_authority(&self.audit, &tx, got, logical)?
        };
        epoch.validate_source(source)?;
        authority::physical(&self.audit.backing, &tx, source)?;
        tx.commit()?;
        // Even an expired epoch after commit cannot erase this known receipt.
        if receipt.sequence > floor.sequence {
            *floor = receipt.clone();
        }
        epoch.validate_source(source)?;
        authority::physical(&self.audit.backing, db, source)?;
        let checked = format::replay_review(
            db,
            self.audit.installation_id,
            &self.audit.policy,
            &self.audit.redactor,
            Some(floor),
        )?;
        checked
            .authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?
            .match_current(source)?;
        authority::clock(&checked.wall_floor)?;
        epoch.validate_source(source)?;
        Ok(receipt)
    }

    pub(crate) fn retain(
        mut self,
        epoch: &HumanSourcesWriteEpoch,
        source: &OwnedSourceToken,
    ) -> Result<AuthenticationAudit> {
        epoch.validate_source(source)?;
        ensure!(
            self.source.same_owner_and_source(source),
            AuthenticationSourceFailure::Required
        );
        {
            let mut state = self
                .audit
                .state
                .try_lock()
                .map_err(|_| AuthenticationSourceFailure::Busy)?;
            let LiveState { db, floor } = &mut *state;
            let tx = db.transaction_with_behavior(TransactionBehavior::Deferred)?;
            authority::physical(&self.audit.backing, &tx, source)?;
            let got = format::replay_review(
                &tx,
                self.audit.installation_id,
                &self.audit.policy,
                &self.audit.redactor,
                Some(floor),
            )?;
            got.authority
                .as_ref()
                .ok_or(AuthenticationSourceFailure::Required)?
                .match_current(source)?;
            authority::clock(&got.wall_floor)?;
            epoch.validate_source(source)?;
            tx.commit()?;
            *floor = got.verified.head;
            authority::physical(&self.audit.backing, db, source)?;
            epoch.validate_source(source)?;
        }
        self.audit.review_source = Some(source.clone());
        Ok(AuthenticationAudit { inner: self.audit })
    }
}

impl AuthenticationAudit {
    /// Read-only preflight of an owned AuthenticationLedger before any source
    /// in the union opens read-write. Refuses V4 ledgers (`Format`) and
    /// converted Auth4→Auth5 ledgers (`NativeOriginRequired`), and checks the
    /// configured capacity plan and descriptor anchor.
    pub(crate) fn preflight_native_review_startup(
        source: &OwnedSourceToken,
        policy: &AuthenticationAuditPolicyV1,
        capacity: &AuthenticationCapacityPlanV1,
        redactor: &Redactor,
    ) -> Result<()> {
        source.revalidate_authority()?;
        let descriptor = source.descriptor();
        let installation = descriptor.installation_id;
        authority::exact(
            descriptor.kind == HumanSourceKindV1::AuthenticationLedger
                && descriptor.tenant_id.is_none()
                && descriptor.required_format == 5,
        )?;
        capacity.validate()?;
        format::validate_policy(installation, policy, redactor)?;
        let (backing, _initialization) =
            StoreStorage::open_existing(&descriptor.storage_binding.path())?;
        let db = modern_connection(&backing, true, Duration::ZERO)?;
        let tx = Transaction::new_unchecked(&db, TransactionBehavior::Deferred)?;
        authority::physical(&backing, &tx, source)?;
        let checked = format::replay_review(&tx, installation, policy, redactor, None)?;
        quick(&tx)?;
        let snapshot = checked
            .authority
            .as_ref()
            .ok_or(AuthenticationSourceFailure::Required)?;
        ensure!(
            snapshot.is_native(),
            AuthenticationSourceFailure::NativeOriginRequired
        );
        authority::exact(
            checked.verified.namespace_id == descriptor.durable_namespace_id
                && checked.budget.plan.as_ref() == Some(capacity),
        )?;
        snapshot.match_anchor(source)?;
        authority::physical(&backing, &tx, source)?;
        tx.commit()?;
        authority::physical(&backing, &db, source)?;
        db.close().map_err(|(_, error)| error)?;
        source.revalidate_authority().map_err(Into::into)
    }

    pub(crate) fn open_review_startup(
        path: &Path,
        installation_id: Uuid,
        policy: AuthenticationAuditPolicyV1,
        redactor: Redactor,
        source: &OwnedSourceToken,
    ) -> Result<AuthenticationReviewStartup> {
        source.revalidate_authority()?;
        let audit = open_review(path, installation_id, policy, redactor, |backing, db| {
            authority::physical(backing, db, source)
        })?;
        replay_descriptor(&audit, source.descriptor())?;
        source.revalidate_authority()?;
        Ok(AuthenticationReviewStartup {
            audit,
            source: source.clone(),
        })
    }

    /// Test-only SQLite seed creating a converted Auth4→Auth5 ledger on disk so
    /// negative V1 startup tests prove `NativeOriginRequired` refusal without
    /// retaining production offline migration machinery.
    #[cfg(test)]
    pub(crate) fn seed_converted_auth4_to_auth5_for_test(
        path: &Path,
        installation_id: Uuid,
        source_id: Uuid,
        policy: AuthenticationAuditPolicyV1,
        redactor: Redactor,
    ) -> Result<AuthenticationReceiptV1> {
        use super::source_authority::SourceAnchor;
        let (backing, _guard) = StoreStorage::open_existing(path)?;
        let mut db = modern_connection(&backing, false, Duration::from_millis(100))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let got = format::replay(&tx, installation_id, &policy, &redactor, None)?;
        let logical = format::Entry::SourceAnchor {
            anchor: SourceAnchor {
                version: 1,
                protocol: authority::PROTOCOL.into(),
                from_format: Some(4),
                format: 5,
                migration_id: Some(Uuid::new_v4()),
                installation_id,
                source_id,
                durable_namespace_id: got.verified.namespace_id,
                kind: HumanSourceKindV1::AuthenticationLedger,
                previous_sequence: got.verified.head.sequence,
                previous_hash: got.verified.head.hash.clone(),
            },
        };
        let entry = format::Entry::Charged {
            charge: budget::CapacityOwner::Unscoped,
            entry: Box::new(logical.clone()),
        };
        let payload = format::checked_json(&entry, &redactor)?;
        let records = got.verified.records + 1;
        let bytes = got.verified.serialized_bytes + payload.len() as u64;
        let received = authority::clock(&got.wall_floor)?;
        let hash = format::digest(records, &received, &got.verified.head.hash, &payload);
        let receipt = AuthenticationReceiptV1 {
            namespace_id: got.verified.namespace_id,
            sequence: records,
            hash: hash.clone(),
        };
        let mut projection = got.authority;
        authority::Snapshot::apply(
            &mut projection,
            &logical,
            &receipt,
            &got.verified.head.hash,
            installation_id,
        )?;
        tx.execute_batch(authority::SCHEMA.1)?;
        authority::exact(
            tx.execute(
                "INSERT INTO authentication_entries(seq,received_at,prev_hash,hash,payload) VALUES(?1,?2,?3,?4,?5)",
                params![records as i64, received, got.verified.head.hash, hash, payload],
            )? == 1,
        )?;
        authority::exact(
            tx.execute(
                "UPDATE authentication_quota SET records=?1,bytes=?2 WHERE singleton=1",
                params![records as i64, bytes as i64],
            )? == 1,
        )?;
        projection
            .ok_or(AuthenticationSourceFailure::Mismatch)?
            .write(&tx, &received, &redactor)?;
        tx.pragma_update(None, "user_version", format::HUMAN_AUTHORITY_VERSION)?;
        tx.commit()?;
        db.close().map_err(|(_, error)| error)?;
        Ok(receipt)
    }
}

#[cfg(all(test, unix))]
mod tests;
