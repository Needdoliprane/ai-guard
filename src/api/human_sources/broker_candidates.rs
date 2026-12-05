//! Source-indexed owned broker candidates and the owned broker read protocol
//! of the retained human-source bundle, for the proposed
//! `broker_supervision_owned_v2` profile. Proposal submitted to Root: nothing
//! here opens a route, admits a credential or replaces a Store revalidation.
//!
//! The startup candidate index covers every retained source completely. One
//! `Workload(i)` entry names the only source whose Store may authenticate the
//! presented digest; no SQL ever runs on a neighboring tenant's Store. An
//! absence from a complete index is an unknown bearer. A collision, another
//! credential class or an incomplete coverage is never reported as an absence.
//! Every owned broker job runs its single target transaction inside the
//! discovery-generation window of the retained source: the Store compares the
//! startup generation in that transaction, before its work and before its
//! commit, so a discordant generation refuses without mutation and requires a
//! rebuild; no generation is compared outside that transaction. Epoch and
//! coverage are then checked in memory: a coverage closure latched by another
//! context can still withhold a committed outcome, which the publisher
//! reconciles by the same operation. Refusals
//! use only the closed owned vocabulary; after a possibly durable mutation,
//! any later refusal withholds the response instead of reporting a failure.
use super::*;
use crate::{
    api::owned_brokers::withheld,
    audit::{HumanBrokerFrameV1, OwnedBrokerWindow, OwnedHumanBrokerStorePageV1},
    broker_registry::owned_supervision::{OwnedChecked, OwnedSupervisionErrorCodeV2 as Code},
    human_authority::HumanAuthorityFailure,
};

/// Closed owned code of a human-authority refusal. A permanent mismatch of
/// the retained bundle requires a rebuild; a busy, closing or expired epoch is
/// a temporary unavailability retried with the same operation.
fn authority(failure: HumanAuthorityFailure) -> Code {
    match failure {
        HumanAuthorityFailure::InvalidManifest
        | HumanAuthorityFailure::ConfigurationMismatch
        | HumanAuthorityFailure::StorageBindingMismatch
        | HumanAuthorityFailure::OwnerInvalid
        | HumanAuthorityFailure::SourceMismatch => Code::SourceRebuildRequired,
        HumanAuthorityFailure::StorageUnavailable
        | HumanAuthorityFailure::OwnerContended
        | HumanAuthorityFailure::Closing
        | HumanAuthorityFailure::GateBusy
        | HumanAuthorityFailure::EpochExpired
        | HumanAuthorityFailure::TaskFailed
        | HumanAuthorityFailure::OpeningTimedOut => Code::SupervisionUnavailable,
    }
}

impl OwnedHumanGateway {
    /// Coverage of the retained bundle as a closed owned code: closing is
    /// temporary, a required rebuild or an invalid bundle waits for the
    /// operator. Never an absence.
    fn owned_coverage(&self) -> OwnedChecked<()> {
        match self.coverage.load(Ordering::Acquire) {
            COMPLETE => Ok(()),
            CLOSING => Err(Code::SupervisionUnavailable),
            _ => Err(Code::SourceRebuildRequired),
        }
    }

    /// Memory-only health of the retained bundle, checked again after each
    /// owned broker job; no filesystem or SQLite access on the async runtime.
    pub(in crate::api) fn owned_health(&self) -> OwnedChecked<()> {
        self.owned_coverage()?;
        if self.owner.admission_available() {
            Ok(())
        } else {
            Err(Code::SupervisionUnavailable)
        }
    }

    /// Source-indexed resolution of a presented broker bearer digest in the
    /// complete startup index: exactly one workload candidate yields its
    /// source. Absence from a complete index requires authentication; a
    /// single human or technical credential is another class and is
    /// forbidden here; any collision (or an out-of-range source index) makes
    /// the ownership ambiguous until the operator resolves it and restarts.
    pub(in crate::api) fn broker_source(&self, digest: &[u8; 32]) -> OwnedChecked<usize> {
        self.owned_coverage()?;
        let source = {
            let candidates = self
                .candidates
                .read()
                .map_err(|_| Code::SupervisionUnavailable)?;
            match candidates.entries.get(digest).map(Vec::as_slice) {
                None => return Err(Code::AuthenticationRequired),
                Some([Candidate::Workload(source)]) if *source < self.sources.len() => *source,
                Some([Candidate::Local(_)]) => return Err(Code::Forbidden),
                Some(_) => return Err(Code::CredentialAmbiguous),
            }
        };
        let active = self
            .active_broker_candidates
            .read()
            .map_err(|_| Code::SupervisionUnavailable)?;
        if active.populated && source < active.sqlite_source_count {
            match active.entries.get(digest).map(Vec::as_slice) {
                Some([active_source]) if *active_source == source => Ok(source),
                None => Err(Code::Forbidden),
                Some(_) => Err(Code::CredentialAmbiguous),
            }
        } else {
            Ok(source)
        }
    }

    /// One owned broker job of the retained source `index`: coverage, a real
    /// read epoch and scoped access, then `work` with the discovery window
    /// (startup generation and the presented bearer) that its single target
    /// transaction checks itself. A stale window latches the rebuild
    /// requirement, which closes the human contexts exactly as `read` does.
    /// Epoch and coverage are then checked in memory; for a mutating entry a
    /// refusal at that point is `ResponseWithheld`, since the transaction may
    /// have committed and is reconciled by the same operation.
    pub(in crate::api) fn owned_broker_job<T>(
        &self,
        index: usize,
        store: &Store,
        token: &str,
        mutating: bool,
        mut work: impl FnMut(&HumanSourceAccess<'_>, &OwnedBrokerWindow<'_>) -> OwnedChecked<T>,
    ) -> OwnedChecked<T> {
        self.owned_coverage()?;
        let source = self.sources.get(index).ok_or(Code::SourceRebuildRequired)?;
        // Never hold a HumanSourcesReadEpoch while waiting for a turn, while
        // Store.db is busy, or while a writer is waiting on the owner gate.
        // Serialize concurrent owned broker jobs on this Store in strict FIFO
        // order outside the epoch so federated brokers never starve each other
        // or hammer filesystem revalidations in a thundering herd. Writer gate
        // waits stay bounded by WRITER_GATE_WAIT, while transient in-process
        // Store.db contention uses READ_CONTENTION_WAIT (matching read_scoped),
        // without ever re-running a started transaction.
        let now = std::time::Instant::now();
        let gate_deadline = now + WRITER_GATE_WAIT;
        let contention_deadline = now + READ_CONTENTION_WAIT;
        let _turn = match store
            .acquire_owned_broker_turn(contention_deadline, || self.owned_coverage().is_err())
        {
            Some(turn) => turn,
            None => {
                self.owned_coverage()?;
                return Err(Code::SupervisionUnavailable);
            }
        };
        let (epoch, value) = loop {
            let epoch = loop {
                self.owned_coverage()?;
                if self.owner.has_writer_waiting() {
                    if std::time::Instant::now() < gate_deadline {
                        std::thread::sleep(WRITER_GATE_POLL.min(
                            gate_deadline.saturating_duration_since(std::time::Instant::now()),
                        ));
                        continue;
                    }
                    return Err(Code::SupervisionUnavailable);
                }
                if store.is_db_busy() && std::time::Instant::now() < contention_deadline {
                    std::thread::sleep(WRITER_GATE_POLL.min(
                        contention_deadline.saturating_duration_since(std::time::Instant::now()),
                    ));
                    continue;
                }
                match self.owner.try_read_epoch() {
                    Ok(epoch) => {
                        if store.is_db_busy() && std::time::Instant::now() < contention_deadline {
                            drop(epoch);
                            std::thread::sleep(
                                WRITER_GATE_POLL.min(
                                    contention_deadline
                                        .saturating_duration_since(std::time::Instant::now()),
                                ),
                            );
                            continue;
                        }
                        break epoch;
                    }
                    Err(HumanAuthorityFailure::GateBusy)
                        if std::time::Instant::now() < gate_deadline =>
                    {
                        std::thread::sleep(WRITER_GATE_POLL.min(
                            gate_deadline.saturating_duration_since(std::time::Instant::now()),
                        ));
                    }
                    Err(failure) => {
                        if matches!(
                            failure,
                            HumanAuthorityFailure::OwnerInvalid
                                | HumanAuthorityFailure::StorageBindingMismatch
                                | HumanAuthorityFailure::ConfigurationMismatch
                        ) {
                            self.coverage.store(INVALID, Ordering::Release);
                        }
                        return Err(authority(failure));
                    }
                }
            };
            let access = HumanSourceAccess::read(&epoch, source)
                .map_err(|error| store.owned_failure_code(&error))?;
            let expected = self
                .discovery_generation(index)
                .ok_or(Code::SourceRebuildRequired)?;
            let window = OwnedBrokerWindow::new(expected, token);
            let outcome = work(&access, &window);
            if window.stale() {
                self.require_rebuild();
            }
            match outcome {
                Ok(value) => break (epoch, value),
                Err(_) if window.db_contended() && !window.stale() => {
                    let retry_deadline = if self.owner.has_writer_waiting() {
                        gate_deadline
                    } else {
                        contention_deadline
                    };
                    if std::time::Instant::now() < retry_deadline {
                        drop(epoch);
                        std::thread::sleep(WRITER_GATE_POLL.min(
                            retry_deadline.saturating_duration_since(std::time::Instant::now()),
                        ));
                        continue;
                    }
                    return Err(Code::SupervisionUnavailable);
                }
                Err(code) => return Err(code),
            }
        };
        epoch
            .check()
            .map_err(authority)
            .and_then(|()| self.owned_coverage())
            .map_err(|code| withheld(mutating, code))?;
        Ok(value)
    }

    /// Source-indexed resolution of a worker bearer digest in the complete
    /// startup index for native R5 worker relay routes. Absence is `Ok(None)`;
    /// a local human credential is forbidden; ambiguity or stale coverage fails
    /// closed with `identity_unavailable`.
    pub(in crate::api) fn worker_source(&self, digest: &[u8; 32]) -> ApiResult<Option<usize>> {
        self.check()?;
        let candidates = self.candidates.read().map_err(|_| unavailable())?;
        match candidates.entries.get(digest).map(Vec::as_slice) {
            None => Ok(None),
            Some([Candidate::Workload(source)]) if *source < self.sources.len() => {
                Ok(Some(*source))
            }
            Some([Candidate::Local(_)]) => Err(super::workload::forbidden()),
            Some(_) => Err(unavailable()),
        }
    }

    /// Authenticate a workload bearer on its single retained SQLite source
    /// inside a verified read epoch and discovery-generation window.
    pub(in crate::api) fn authenticate_worker(
        &self,
        index: usize,
        store: &Store,
        token: &str,
    ) -> ApiResult<Option<crate::workload::AuthenticatedWorkload>> {
        self.read(index, store, |access| {
            store.authenticate_workload_token_scoped(access, token)
        })
    }

    /// Run one scoped worker relay Store operation on the worker's single
    /// retained SQLite source under a verified read epoch and discovery window.
    pub(in crate::api) fn worker_relay<T>(
        &self,
        index: usize,
        store: &Store,
        work: impl FnOnce(&HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let epoch = self.owner.try_read_epoch().map_err(|error| {
            if matches!(
                error,
                HumanAuthorityFailure::OwnerInvalid
                    | HumanAuthorityFailure::StorageBindingMismatch
                    | HumanAuthorityFailure::ConfigurationMismatch
            ) {
                self.coverage.store(INVALID, Ordering::Release);
            }
            epoch_failure(error)
        })?;
        let access = HumanSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
        let expected = self.discovery_generation(index).ok_or_else(unavailable)?;
        if store
            .modern_discovery_generation(&access)
            .map_err(|error| super::relay::store_failure_for_owned(store, error))?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        let result =
            work(&access).map_err(|error| super::relay::store_failure_for_owned(store, error))?;
        if store
            .modern_discovery_generation(&access)
            .map_err(|error| super::relay::store_failure_for_owned(store, error))?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        epoch.check().map_err(|_| unavailable())?;
        self.check()?;
        Ok(result)
    }

    /// Owned human broker registry page through the exact `read` protocol and
    /// its human read vocabulary; the Store projection appends the read audit
    /// before any page, including an empty one.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::api) fn human_brokers(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &HumanBrokerFrameV1,
        after: Option<&str>,
        window: crate::identity::RegistryWindow<'_>,
        redactor: &Redactor,
    ) -> ApiResult<OwnedHumanBrokerStorePageV1> {
        self.read(index, store, |access| {
            store.owned_human_brokers(access, scope, frame, after, window, redactor)
        })
    }
}
