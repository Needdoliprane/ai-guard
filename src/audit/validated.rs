//! The contents snapshot that one Store connection has validated, and the
//! witness that keeps it across a checked transaction that its checked commit
//! does not end.
//!
//! A full content check (quota, every chain link, every control projection)
//! costs time proportional to the whole Store. Under an owned epoch it may run
//! only when the connection could observe something it has not validated.
//! Two SQLite counters of the same connection prove when it cannot:
//! data_version changes when any other connection commits, and total_changes
//! counts every row that this connection changes, rolled-back rows included.
//!
//! Every read and write of the pair happens while the caller holds the
//! Store's connection mutex; the atomics only keep the Store type shareable.
use super::{Store, audit_head};
use rusqlite::Connection;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

pub(super) struct ValidatedSnapshot {
    valid: AtomicBool,
    data_version: AtomicI64,
    total_changes: AtomicU64,
}

impl ValidatedSnapshot {
    pub(super) fn new(data_version: i64, total_changes: u64) -> Self {
        Self {
            valid: AtomicBool::new(true),
            data_version: AtomicI64::new(data_version),
            total_changes: AtomicU64::new(total_changes),
        }
    }

    /// Discard the cached snapshot so the next checked access or recovery MUST
    /// execute a full schema, metadata, hash-chain and control revalidation.
    pub(super) fn invalidate(&self) {
        self.valid.store(false, Ordering::Release);
    }

    /// The single predicate: this connection still observes the validated
    /// snapshot, extended only by this Store's checked commits.
    pub(super) fn matches(&self, db: &Connection) -> anyhow::Result<bool> {
        let data_version: i64 = db.pragma_query_value(None, "data_version", |row| row.get(0))?;
        Ok(self.matches_values(data_version, db.total_changes()))
    }

    /// The same predicate on counters that the caller has just read in its
    /// own snapshot.
    pub(super) fn matches_values(&self, data_version: i64, total_changes: u64) -> bool {
        self.valid.load(Ordering::Acquire)
            && data_version == self.data_version.load(Ordering::Acquire)
            && total_changes == self.total_changes.load(Ordering::Acquire)
    }

    /// After a full content check of this snapshot, or after the known COMMIT
    /// of a transaction that began on a validated snapshot and changed it only
    /// through this Store's own appenders.
    pub(super) fn publish(&self, data_version: i64, total_changes: u64) {
        self.data_version.store(data_version, Ordering::Release);
        self.total_changes.store(total_changes, Ordering::Release);
        self.valid.store(true, Ordering::Release);
    }

    /// After a known checked COMMIT, or a check whose snapshot raced a commit
    /// of another connection: this connection's changes only, so that a newer
    /// data_version stays unvalidated for the next transaction.
    pub(super) fn publish_changes(&self, total_changes: u64) {
        self.total_changes.store(total_changes, Ordering::Release);
    }

    fn carry_over_rollback(&self, begun: u64, rolled_back: u64) {
        let _ = self.total_changes.compare_exchange(
            begun,
            rolled_back,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    #[cfg(test)]
    pub(super) fn values(&self) -> (i64, u64) {
        (
            self.data_version.load(Ordering::Acquire),
            self.total_changes.load(Ordering::Acquire),
        )
    }
}

/// Ends a checked transaction that its checked commit did not end. It is
/// declared before the SQLite transaction in a checked transaction, so it runs
/// first and executes the ROLLBACK itself: only a ROLLBACK that it ran proves
/// that the rows changed since begin are gone. SQLite still counts those rows
/// in total_changes, which would otherwise make the next transaction check the
/// whole Store again, under its epoch.
pub(super) struct RollbackWitness<'a> {
    origin: &'a Store,
    connection: &'a Connection,
    begun: u64,
    begin_head: Option<(i64, String)>,
}

impl<'a> RollbackWitness<'a> {
    /// `begun` is the total_changes of the begin snapshot, already validated.
    pub(super) fn new(
        origin: &'a Store,
        connection: &'a Connection,
        begun: u64,
        begin_head: (i64, String),
    ) -> Self {
        Self {
            origin,
            connection,
            begun,
            begin_head: Some(begin_head),
        }
    }

    /// The checked COMMIT is known: its own publication applies instead.
    pub(super) fn committed(&mut self) {
        self.begin_head = None;
    }

    /// Roll back now. The validated snapshot carries over the rolled-back rows
    /// only when this ROLLBACK ended the transaction, the Store is not
    /// permanently invalid (a suspension is transient), and the head is the
    /// one recorded at begin.
    pub(super) fn roll_back(&mut self) -> anyhow::Result<()> {
        let Some(begin_head) = self.begin_head.take() else {
            return Ok(());
        };
        // Something else ended this transaction; that proves nothing about
        // its rows, which the next transaction therefore checks again.
        if self.connection.is_autocommit() {
            return Ok(());
        }
        self.connection.execute_batch("ROLLBACK")?;
        if self.connection.is_autocommit()
            && self.origin.permanently_healthy()
            && audit_head(self.connection).ok() == Some(begin_head)
        {
            self.origin
                .validated
                .carry_over_rollback(self.begun, self.connection.total_changes());
        }
        Ok(())
    }
    /// Roll back a failed transaction and discard the cached validation marker
    /// so recovery MUST run full schema, metadata, hash-chain and control
    /// checks. Returns `true` only when the connection is verified back in
    /// autocommit mode at the exact `begin_head` observed before DML.
    pub(super) fn roll_back_discarding_validation(&mut self) -> bool {
        self.origin.validated.invalidate();
        let Some(begin_head) = self.begin_head.take() else {
            return false;
        };
        if !self.connection.is_autocommit() && self.connection.execute_batch("ROLLBACK").is_err() {
            return false;
        }
        self.connection.is_autocommit() && audit_head(self.connection).ok() == Some(begin_head)
    }
}

impl Drop for RollbackWitness<'_> {
    fn drop(&mut self) {
        if self.roll_back().is_err() || !self.connection.is_autocommit() {
            self.origin.invalidate_on_rollback_failure();
        }
    }
}
