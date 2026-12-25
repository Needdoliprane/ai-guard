//! Adopted local human source bundle. Discovery proposes; Store proves.
use super::*;
use crate::{
    audit::{
        HumanDiscoveryGeneration, HumanDiscoveryStale, HumanSourceAccess, HumanUsageFrameV1,
        HumanUsageStorePageV1, HumanWorkerFrameV1, HumanWorkerStorePageV1,
        authentication::{AuthenticationAudit, AuthenticationSourceAccess},
        egress::EgressStoreFailure,
        retention::OwnedAuditIntegrity,
    },
    control::{
        QuotaPolicyV1,
        egress_policy::{
            EgressPolicyAdminErrorV1, EgressPolicyInspectionRequestV1, EgressPolicyInspectionV1,
            EgressPolicyReceiptV1, EgressReplacePolicyRequestV1, EgressRevokePolicyRequestV1,
        },
    },
    human_authority::{
        HumanAuthorityFailure, HumanSourceKindV1, HumanSourcesWriteEpoch, OwnedHumanSources,
        OwnedSourceToken, startup::HumanOwnedStartupBundle,
    },
    identity::*,
    tenant_store::TenantStore,
};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Notify;

/// Owned broker-supervision candidates and owned broker reads.
mod broker_candidates;
mod recent;

const MAX_CANDIDATES: usize = 65_536;
const MAX_CANDIDATE_BYTES: usize = 16 * 1024 * 1024;
const CLOSED: usize = 1usize << (usize::BITS - 1);
const COMPLETE: usize = 0;
const REBUILD_REQUIRED: usize = 1;
const CLOSING: usize = 2;
const INVALID: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Candidate {
    Local(usize),
    /// Historical workload digest of its only retained source by index.
    Workload(usize),
}
#[derive(Default)]
struct CandidateIndex {
    entries: HashMap<[u8; 32], Vec<Candidate>>,
    count: usize,
    bytes: usize,
}
impl CandidateIndex {
    fn insert(&mut self, digest: [u8; 32], candidate: Candidate) -> anyhow::Result<()> {
        // Fixed-size accounting is a bound on retained representation, not a
        // measurement of allocator/process memory. Charge before allocation.
        let charge =
            std::mem::size_of::<([u8; 32], Candidate)>() + std::mem::size_of::<Vec<Candidate>>();
        let bytes = self
            .bytes
            .checked_add(charge)
            .ok_or_else(|| anyhow::anyhow!("human candidate capacity exceeded"))?;
        anyhow::ensure!(
            self.count < MAX_CANDIDATES && bytes <= MAX_CANDIDATE_BYTES,
            "human candidate capacity exceeded"
        );
        self.entries.entry(digest).or_default().push(candidate);
        self.count += 1;
        self.bytes = bytes;
        Ok(())
    }
    fn local_source(&self, digest: &[u8; 32]) -> anyhow::Result<Option<usize>> {
        match self.entries.get(digest).map(Vec::as_slice) {
            None => Ok(None),
            Some([Candidate::Local(source)]) => Ok(Some(*source)),
            Some([_]) => Ok(None),
            Some(_) => anyhow::bail!("human credential candidate is ambiguous"),
        }
    }
}

#[derive(Default)]
struct ActiveBrokerCandidates {
    entries: HashMap<[u8; 32], Vec<usize>>,
    sqlite_source_count: usize,
    populated: bool,
}

pub(super) struct OwnedHumanGateway {
    #[cfg(test)]
    pub(super) admission_observation:
        std::sync::Mutex<crate::audit::read_test_observer::OwnedAdmissionObservation>,
    pub(super) owner: OwnedHumanSources,
    pub(super) sources: Vec<OwnedSourceToken>,
    #[cfg(feature = "mysql-storage")]
    mysql_sources: HashMap<usize, crate::human_authority::OwnedMysqlSourceToken>,
    #[cfg(feature = "mysql-storage")]
    mysql_revisions: HashMap<usize, u64>,
    discovery_generations: Vec<arc_swap::ArcSwap<HumanDiscoveryGeneration>>,
    candidates: std::sync::RwLock<CandidateIndex>,
    active_broker_candidates: std::sync::RwLock<ActiveBrokerCandidates>,
    authentication: Option<(Arc<AuthenticationAudit>, OwnedSourceToken)>,
    coverage: AtomicUsize,
    usages: AtomicUsize,
    drained: Notify,
    human: Arc<human::HumanAccessState>,
    /// Test-only: signalled when a logout starts its bounded epoch wait.
    #[cfg(test)]
    pub(super) write_epoch_waiting: Notify,
}

/// Retains the actual bundle from construction until accepted work drains.
pub struct GatewayHumanRetirement {
    stores: Box<[TenantStore]>,
    inner: Arc<OwnedHumanGateway>,
}
impl GatewayHumanRetirement {
    pub(crate) fn take_stores_for_drain(&mut self) -> Box<[TenantStore]> {
        std::mem::take(&mut self.stores)
    }
    pub fn retire(&self) {
        self.inner.begin_close();
    }
    pub async fn drain(&self) -> anyhow::Result<()> {
        self.inner.drain().await
    }
}
impl Drop for GatewayHumanRetirement {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Memory-only obligation acquired before queueing, retained by the actual
/// blocking closure/proof. It carries no business authorization.
pub(super) struct HumanOwnedUsage {
    bundle: Arc<OwnedHumanGateway>,
}
impl Drop for HumanOwnedUsage {
    fn drop(&mut self) {
        self.bundle.usages.fetch_sub(1, Ordering::AcqRel);
        self.bundle.drained.notify_waiters();
    }
}

/// How long one gateway writer waits for the owner write epoch while the gate
/// is busy. While a writer waits, `OwnedHumanSources::write_epoch_blocking`
/// signals writer priority so new `try_read_epoch` callers (such as SSE stream
/// polls) back off immediately with `GateBusy` instead of starving admin
/// mutations or STOP requests. Admission, owner validity and the epoch's own
/// checks are unchanged, and no Store work starts before the epoch is held.
pub(super) const WRITER_GATE_WAIT: std::time::Duration = std::time::Duration::from_millis(5_000);
pub(super) const READ_CONTENTION_WAIT: std::time::Duration =
    std::time::Duration::from_millis(10_000);
pub(super) const WRITER_GATE_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// Whether a Store error is the zero-wait contention refusal (`Store.db`,
/// SQLite busy/locked, or lease/capacity mutex). Any other error (invalid
/// owner, schema, integrity, quota or IO fault) returns at once.
pub(super) fn is_store_busy(error: &anyhow::Error) -> bool {
    error.downcast_ref::<crate::audit::ReviewAccessFailure>()
        == Some(&crate::audit::ReviewAccessFailure::Busy)
}

/// Whether a Store error is specifically in-process mutex contention (such as
/// a concurrent SSE stream poll holding `Store.db` on the same gateway),
/// excluding external SQLite `SQLITE_BUSY`/`SQLITE_LOCKED` file locks.
fn is_in_process_store_busy(error: &anyhow::Error) -> bool {
    crate::audit::is_in_process_busy(error)
}

/// Test builds count the busy polls of every writer, so a regression can wait
/// until a writer is seen waiting.
#[cfg(test)]
pub(super) static WRITER_GATE_BUSY_POLLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The owner write epoch of one gateway writer, on its blocking thread. Uses
/// writer-priority blocking acquisition so overlapping read epochs cannot starve
/// the writer; every non-busy failure returns at once, unchanged.
pub(super) fn writer_epoch(
    owner: &OwnedHumanSources,
) -> Result<HumanSourcesWriteEpoch, crate::human_authority::HumanAuthorityFailure> {
    owner.write_epoch_blocking(WRITER_GATE_WAIT, WRITER_GATE_POLL, || {
        #[cfg(test)]
        WRITER_GATE_BUSY_POLLS.fetch_add(1, Ordering::Relaxed);
    })
}

pub(super) enum AuthReadError {
    InProcessBusy,
    Api((StatusCode, Json<Value>)),
}

/// The owner lock stayed busy: a transient refusal. A writer retries the same
/// operation identifier; a reader reads again. Never a fault to escalate.
pub(super) fn busy() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "The retained source is busy. Retry the same request.",
        "retry",
    )
}

/// A busy gate or closing gateway is transient; any other owner failure keeps
/// the fail-closed coverage refusal.
fn epoch_failure(
    error: crate::human_authority::HumanAuthorityFailure,
) -> (StatusCode, Json<Value>) {
    if matches!(
        error,
        crate::human_authority::HumanAuthorityFailure::GateBusy
            | crate::human_authority::HumanAuthorityFailure::Closing
    ) {
        busy()
    } else {
        unavailable()
    }
}

pub(super) fn unavailable() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "The selected human source coverage is unavailable.",
        "contact_operator",
    )
}

/// Why no exclusive authentication epoch could be issued.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum WriteEpochUnavailable {
    /// The gate stayed held by other epochs (past the bounded wait, if any).
    Busy,
    /// No epoch can be issued: the owner check failed or no Auth5 source.
    Unavailable,
}
impl From<crate::human_authority::HumanAuthorityFailure> for WriteEpochUnavailable {
    fn from(failure: crate::human_authority::HumanAuthorityFailure) -> Self {
        match failure {
            crate::human_authority::HumanAuthorityFailure::GateBusy => Self::Busy,
            _ => Self::Unavailable,
        }
    }
}

/// One synchronous authentication mutation on a retained owner. Store reads
/// and Auth5 transitions use the same write epoch.
pub(super) struct OwnedAuthenticationWrite<'a> {
    gateway: &'a OwnedHumanGateway,
    pub(super) epoch: HumanSourcesWriteEpoch,
    pub(super) source: &'a OwnedSourceToken,
}

impl OwnedAuthenticationWrite<'_> {
    #[cfg(test)]
    pub(super) fn observe_for_test(
        &self,
        stamp: impl FnOnce(&mut crate::audit::read_test_observer::OwnedAdmissionObservation),
    ) {
        stamp(&mut self.gateway.admission_observation.lock().unwrap());
    }

    pub(super) fn check(&self) -> ApiResult<()> {
        self.epoch.check().map_err(|_error| {
            #[cfg(test)]
            self.observe_for_test(|stamp| {
                stamp.owner_epoch_failure = Some(format!("owner/{_error:?}"))
            });
            unavailable()
        })?;
        self.gateway.check()
    }

    pub(super) fn credential_collision(&self, digest: &[u8; 32]) -> bool {
        self.gateway.credential_collision(digest)
    }

    pub(super) fn membership_snapshot(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
    ) -> ApiResult<crate::audit::identity::AuthenticationMembershipSnapshotV1> {
        self.read_store(index, |source, expected| {
            store.authentication_membership_snapshot_scoped(source, expected, principal)
        })
    }

    /// Read an authentication membership snapshot on either SQLite or MySQL
    /// owned sources (`CDX-GUARD-013`), fenced by the active write epoch.
    pub(super) fn membership_snapshot_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        principal: &PrincipalRefV1,
    ) -> ApiResult<crate::audit::identity::AuthenticationMembershipSnapshotV1> {
        match store {
            TenantStore::Sqlite(store) => self.membership_snapshot(index, store, principal),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.read_mysql(index, |expected| {
                mysql.owned_authentication_membership_snapshot(expected, principal)
            }),
        }
    }

    pub(super) fn audited_profile(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanProfileSnapshotV1> {
        self.read_store(index, |source, expected| {
            let result =
                store.modern_human_profile_at_generation(source, expected, principal, redactor);
            #[cfg(test)]
            self.observe_for_test(|stamp| {
                stamp.audited_profile = Some(crate::audit::read_test_observer::outcome(&result))
            });
            result
        })
    }

    /// Read and audit a human profile snapshot on either SQLite or MySQL owned
    /// sources (`CDX-GUARD-013`), fenced by the active write epoch.
    pub(super) fn audited_profile_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        principal: &PrincipalRefV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanProfileSnapshotV1> {
        match store {
            TenantStore::Sqlite(store) => self.audited_profile(index, store, principal, redactor),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.read_mysql(index, |expected| {
                let result = mysql.owned_human_profile(expected, principal, redactor);
                #[cfg(test)]
                self.observe_for_test(|stamp| {
                    stamp.audited_profile = Some(crate::audit::read_test_observer::outcome(&result))
                });
                result
            }),
        }
    }

    #[cfg(feature = "mysql-storage")]
    fn read_mysql<T>(
        &self,
        index: usize,
        work: impl FnOnce(u64) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.gateway.check()?;
        let token = self
            .gateway
            .mysql_sources
            .get(&index)
            .ok_or_else(unavailable)?;
        let expected = *self
            .gateway
            .mysql_revisions
            .get(&index)
            .ok_or_else(unavailable)?;
        self.epoch
            .validate_mysql_source(token)
            .map_err(|_| unavailable())?;
        let value = work(expected).map_err(|error| {
            if error.is::<HumanDiscoveryStale>() {
                self.gateway.require_rebuild();
                unavailable()
            } else {
                human::store_failure(error)
            }
        })?;
        self.check()?;
        Ok(value)
    }

    fn read_store<T>(
        &self,
        index: usize,
        work: impl FnOnce(&HumanSourceAccess<'_>, HumanDiscoveryGeneration) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.gateway.check()?;
        let source = self.gateway.sources.get(index).ok_or_else(unavailable)?;
        let access = HumanSourceAccess::write(&self.epoch, source).map_err(|_| unavailable())?;
        let expected = self
            .gateway
            .discovery_generation(index)
            .ok_or_else(unavailable)?;
        let value = work(&access, expected).map_err(|error| {
            if error.is::<HumanDiscoveryStale>() {
                self.gateway.require_rebuild();
                unavailable()
            } else {
                human::store_failure(error)
            }
        })?;
        self.check()?;
        Ok(value)
    }
}

impl OwnedHumanGateway {
    pub(super) fn admit(self: &Arc<Self>) -> ApiResult<Arc<HumanOwnedUsage>> {
        self.check()?;
        self.usages
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < CLOSED - 1).then(|| current + 1)
            })
            .map_err(|_| {
                if self.coverage.load(Ordering::Acquire) == CLOSING {
                    busy()
                } else {
                    unavailable()
                }
            })?;
        Ok(Arc::new(HumanOwnedUsage {
            bundle: self.clone(),
        }))
    }
    pub(super) fn check(&self) -> ApiResult<()> {
        match self.coverage.load(Ordering::Acquire) {
            COMPLETE => Ok(()),
            CLOSING => Err(busy()),
            _ => Err(unavailable()),
        }
    }
    pub(super) fn require_rebuild(&self) {
        self.coverage.store(REBUILD_REQUIRED, Ordering::Release);
        self.human.close_contexts();
    }
    pub(super) fn healthy(&self) -> bool {
        self.coverage.load(Ordering::Acquire) == COMPLETE && self.owner.admission_available()
    }
    pub(super) fn oidc_selected(&self) -> bool {
        self.authentication.is_some()
    }

    /// An anonymous native ticket carries no durable session. Keep the verified
    /// Auth5 incarnation live through the registry operation and its publication check.
    pub(super) fn with_verified_authentication<T>(
        &self,
        operation: impl FnOnce() -> ApiResult<T>,
    ) -> ApiResult<T> {
        let mut operation = Some(operation);
        self.with_authentication_read_inner(true, |_| {
            operation
                .take()
                .ok_or_else(|| AuthReadError::Api(unavailable()))?()
            .map_err(AuthReadError::Api)
        })
    }

    pub(super) fn with_authentication_read_retryable<T>(
        &self,
        operation: impl FnMut(&AuthenticationSourceAccess<'_>) -> Result<T, AuthReadError>,
    ) -> ApiResult<T> {
        self.with_authentication_read_inner(false, operation)
    }

    fn with_authentication_read_inner<T>(
        &self,
        preverify: bool,
        mut operation: impl FnMut(&AuthenticationSourceAccess<'_>) -> Result<T, AuthReadError>,
    ) -> ApiResult<T> {
        let deadline = std::time::Instant::now() + READ_CONTENTION_WAIT;
        loop {
            self.check()?;
            let (audit, source) = self.authentication.as_ref().ok_or_else(unavailable)?;
            if audit.is_state_busy()
                && !self.owner.has_writer_waiting()
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(
                    WRITER_GATE_POLL
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
                continue;
            }
            let epoch = match self.owner.try_read_epoch() {
                Ok(epoch) => epoch,
                Err(HumanAuthorityFailure::GateBusy)
                    if !self.owner.has_writer_waiting() && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                    continue;
                }
                Err(error) => return Err(epoch_failure(error)),
            };
            let access =
                AuthenticationSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
            if preverify {
                match audit.verify_owned(&access) {
                    Ok(_) => {}
                    Err(error)
                        if crate::audit::authentication::is_in_process_busy(&error)
                            && !self.owner.has_writer_waiting()
                            && std::time::Instant::now() < deadline =>
                    {
                        let _ = access;
                        drop(epoch);
                        std::thread::sleep(
                            WRITER_GATE_POLL
                                .min(deadline.saturating_duration_since(std::time::Instant::now())),
                        );
                        continue;
                    }
                    Err(_) => return Err(oidc::audit_unavailable()),
                }
            }
            match operation(&access) {
                Ok(value) => {
                    epoch.check().map_err(|_| unavailable())?;
                    self.check()?;
                    return Ok(value);
                }
                Err(AuthReadError::InProcessBusy)
                    if !self.owner.has_writer_waiting() && std::time::Instant::now() < deadline =>
                {
                    let _ = access;
                    drop(epoch);
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                    continue;
                }
                Err(AuthReadError::InProcessBusy) => return Err(oidc::audit_unavailable()),
                Err(AuthReadError::Api(error)) => return Err(error),
            }
        }
    }
    #[cfg(test)]
    pub(super) fn inspect_authentication_for_test<T>(
        &self,
        work: impl FnOnce(&AuthenticationAudit, &AuthenticationSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let (audit, source) = self
            .authentication
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing test authentication"))?;
        let epoch = self.owner.try_read_epoch()?;
        let access = AuthenticationSourceAccess::read(&epoch, source)?;
        work(audit, &access)
    }

    pub(super) fn authentication_write(&self) -> ApiResult<OwnedAuthenticationWrite<'_>> {
        self.try_authentication_write().map_err(|_| unavailable())
    }
    /// The non-waiting exclusive authentication write, with the real cause of
    /// a refusal: a held gate, or no epoch at all (owner check or no source).
    pub(super) fn try_authentication_write(
        &self,
    ) -> Result<OwnedAuthenticationWrite<'_>, WriteEpochUnavailable> {
        self.check()
            .map_err(|_| WriteEpochUnavailable::Unavailable)?;
        self.authentication
            .as_ref()
            .ok_or(WriteEpochUnavailable::Unavailable)?;
        let epoch = self
            .owner
            .try_write_epoch()
            .map_err(WriteEpochUnavailable::from)?;
        self.authentication_write_with(epoch)
            .map_err(|_| WriteEpochUnavailable::Unavailable)
    }
    /// Wait, bounded and fairly, for the exclusive epoch of an owned
    /// authentication write. A logout takes it before its blocking close so
    /// that concurrent reads, which only delay it, do not turn the close into
    /// a debt. A refusal names its real cause.
    pub(super) async fn authentication_write_epoch(
        &self,
    ) -> Result<crate::human_authority::HumanSourcesWriteEpoch, WriteEpochUnavailable> {
        self.check()
            .map_err(|_| WriteEpochUnavailable::Unavailable)?;
        self.authentication
            .as_ref()
            .ok_or(WriteEpochUnavailable::Unavailable)?;
        #[cfg(test)]
        self.write_epoch_waiting.notify_one();
        self.owner
            .write_epoch()
            .await
            .map_err(WriteEpochUnavailable::from)
    }
    /// Wait, bounded and fairly, past one legal concurrent read epoch for an
    /// owned authentication admission or refresh transition.
    pub(super) async fn authentication_write_epoch_for_transition(
        &self,
    ) -> Result<crate::human_authority::HumanSourcesWriteEpoch, WriteEpochUnavailable> {
        self.check()
            .map_err(|_| WriteEpochUnavailable::Unavailable)?;
        self.authentication
            .as_ref()
            .ok_or(WriteEpochUnavailable::Unavailable)?;
        self.owner
            .write_epoch_within(crate::human_authority::MAX_TRANSITION_GATE_WAIT)
            .await
            .map_err(WriteEpochUnavailable::from)
    }
    /// The owned authentication write under an exclusive epoch already held.
    pub(super) fn authentication_write_with(
        &self,
        epoch: crate::human_authority::HumanSourcesWriteEpoch,
    ) -> ApiResult<OwnedAuthenticationWrite<'_>> {
        self.check()?;
        let (_, source) = self.authentication.as_ref().ok_or_else(unavailable)?;
        // Each caller's first Auth5 operation verifies the retained prefix and
        // incarnation in its own transaction: the admission intention write,
        // or the logout's current-binding projection read. An admission reads
        // only tenant membership metadata under this epoch before that write.
        AuthenticationSourceAccess::write(&epoch, source).map_err(|_| unavailable())?;
        Ok(OwnedAuthenticationWrite {
            gateway: self,
            epoch,
            source,
        })
    }
    fn begin_close(&self) {
        self.coverage.store(CLOSING, Ordering::Release);
        self.usages.fetch_or(CLOSED, Ordering::AcqRel);
        self.human.close_contexts();
        self.owner.begin_close();
        self.drained.notify_waiters();
    }
    async fn drain(&self) -> anyhow::Result<()> {
        self.begin_close();
        loop {
            let notification = self.drained.notified();
            tokio::pin!(notification);
            notification.as_mut().enable();
            if self.usages.load(Ordering::Acquire) == CLOSED {
                break;
            }
            notification.await;
        }
        self.owner.drain().await?;
        Ok(())
    }
    pub(super) fn credential_collision(&self, digest: &[u8; 32]) -> bool {
        match self.candidates.read() {
            Ok(candidates) => candidates.entries.contains_key(digest),
            // Fail closed on lock poison so a newly-minted credential can never collide.
            Err(_) => true,
        }
    }

    pub(super) fn source(&self, digest: &[u8; 32]) -> ApiResult<Option<usize>> {
        self.check()?;
        let candidates = self.candidates.read().map_err(|_| unavailable())?;
        candidates.local_source(digest).map_err(|_| unavailable())
    }

    /// Test-only: publish the next generation of one source, as a concurrent
    /// delegated change would.
    #[cfg(test)]
    pub(super) fn advance_discovery_generation_for_test(&self, index: usize) {
        let generation = &self.discovery_generations[index];
        generation.store(std::sync::Arc::new(
            (**generation.load()).advanced_for_test(),
        ));
    }

    /// Read the expected generation while holding the owner's read or write
    /// epoch. The checked Store still compares it to the durable projection.
    pub(super) fn discovery_generation(&self, index: usize) -> Option<HumanDiscoveryGeneration> {
        self.discovery_generations
            .get(index)
            .map(|generation| **generation.load())
    }

    fn read<T>(
        &self,
        index: usize,
        store: &Store,
        work: impl FnMut(&crate::audit::HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.read_scoped(index, store, false, work)
    }

    #[cfg(feature = "mysql-storage")]
    fn mysql_read<T>(
        &self,
        index: usize,
        work: impl FnOnce(u64) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.check()?;
        let token = self.mysql_sources.get(&index).ok_or_else(unavailable)?;
        let expected_revision = *self.mysql_revisions.get(&index).ok_or_else(unavailable)?;
        let epoch = self.owner.try_read_epoch().map_err(|error| {
            if matches!(
                error,
                crate::human_authority::HumanAuthorityFailure::OwnerInvalid
                    | crate::human_authority::HumanAuthorityFailure::StorageBindingMismatch
                    | crate::human_authority::HumanAuthorityFailure::ConfigurationMismatch
            ) {
                self.coverage.store(INVALID, Ordering::Release);
            }
            epoch_failure(error)
        })?;
        epoch
            .validate_mysql_source(token)
            .map_err(|_| unavailable())?;
        let result = match work(expected_revision) {
            Ok(value) => value,
            Err(error) if error.is::<HumanDiscoveryStale>() => {
                self.require_rebuild();
                return Err(unavailable());
            }
            Err(error) => return Err(human::store_failure(error)),
        };
        epoch.check().map_err(|_| unavailable())?;
        self.check()?;
        Ok(result)
    }

    /// Authenticate a local human digest on either SQLite or MySQL owned sources.
    pub(super) fn authenticate_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        digest: &[u8; 32],
        wait_for_busy: bool,
    ) -> ApiResult<Option<VerifiedLocalCredentialV1>> {
        match store {
            TenantStore::Sqlite(store) => {
                if wait_for_busy {
                    self.authenticate_for_writer(index, store, digest)
                } else {
                    self.authenticate(index, store, digest)
                }
            }
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |revision| {
                mysql.owned_authenticate_local_digest(revision, digest)
            }),
        }
    }

    /// Read a human profile snapshot on either SQLite or MySQL owned sources.
    pub(super) fn profile_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        principal: &PrincipalRefV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanProfileSnapshotV1> {
        match store {
            TenantStore::Sqlite(store) => self.profile(index, store, principal, redactor),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |revision| {
                mysql.owned_human_profile(revision, principal, redactor)
            }),
        }
    }

    /// Authorize one selected human context on either SQLite or MySQL owned sources.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn authorize_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        principal: &PrincipalRefV1,
        membership_id: &str,
        revision: u64,
        mode: ContextModeV1,
        wait_for_busy: bool,
    ) -> ApiResult<AuthorizedScopeV1> {
        match store {
            TenantStore::Sqlite(store) => {
                if wait_for_busy {
                    self.authorize_for_writer(
                        index,
                        store,
                        principal,
                        membership_id,
                        revision,
                        mode,
                    )
                } else {
                    self.authorize(index, store, principal, membership_id, revision, mode)
                }
            }
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_authorize_human_context(
                    expected,
                    principal,
                    membership_id,
                    revision,
                    mode,
                )
            }),
        }
    }

    /// List authorized resources on either SQLite or MySQL owned sources.
    pub(super) fn resources_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        after: &str,
        window: crate::identity::RegistryWindow<'_>,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanStorePageV1<HumanResourceItemV1>> {
        match store {
            TenantStore::Sqlite(store) => {
                self.resources(index, store, scope, after, window, redactor)
            }
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_resources(expected, scope, after, window, redactor)
            }),
        }
    }

    /// Read authorized metadata events on either SQLite or MySQL owned sources.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn events_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        filter: &crate::audit::HumanEventFilterV1,
        after: i64,
        upper: Option<i64>,
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanEventPollV1> {
        match store {
            TenantStore::Sqlite(store) => {
                self.events(index, store, scope, filter, after, upper, limit, redactor)
            }
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_events(expected, scope, filter, after, upper, limit, redactor)
            }),
        }
    }

    /// AUD-P5-AIGUARD-008: Read administrative configuration facts on either SQLite or MySQL.
    pub(super) fn configuration_facts_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanConfigurationStoreFactsV1> {
        match store {
            TenantStore::Sqlite(store) => self.configuration_facts(index, store, scope, redactor),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_configuration_facts(expected, scope, redactor)
            }),
        }
    }

    /// AUD-P5-AIGUARD-008: Read verified audit integrity on either SQLite or MySQL.
    pub(super) fn audit_integrity_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<OwnedAuditIntegrity> {
        match store {
            TenantStore::Sqlite(store) => self.audit_integrity(index, store, scope, redactor),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_integrity(expected, scope, redactor)
            }),
        }
    }

    /// AUD-P5-AIGUARD-008: Read tenant worker quota on either SQLite or MySQL.
    pub(super) fn quota_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        frame: &HumanUsageFrameV1,
        policy: &QuotaPolicyV1,
        redactor: &Redactor,
    ) -> ApiResult<HumanQuotaV1> {
        match store {
            TenantStore::Sqlite(store) => self.quota(index, store, scope, frame, policy, redactor),
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_quota(expected, scope, frame, policy, redactor)
            }),
        }
    }

    /// AUD-P5-AIGUARD-008: Read per-context 360° summary on either SQLite or MySQL.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn summary_tenant(
        &self,
        index: usize,
        store: &TenantStore,
        scope: &AuthorizedScopeV1,
        frame: &crate::audit::HumanSummaryFrameV1,
        window: SummaryWindowV1,
        quota: &crate::control::QuotaPolicyV1,
        redactor: &Redactor,
    ) -> ApiResult<HumanSummaryV1> {
        match store {
            TenantStore::Sqlite(store) => {
                self.summary(index, store, scope, frame, window, quota, redactor)
            }
            #[cfg(feature = "mysql-storage")]
            TenantStore::Mysql(mysql) => self.mysql_read(index, |expected| {
                mysql.owned_human_summary(expected, scope, frame, window, quota, redactor)
            }),
        }
    }

    /// Bounded retry for a writer's own read-only authentication/authorization
    /// step when a concurrent stream poll or page read briefly holds the owner
    /// gate or `Store.db` mutex. Never retries durable, integrity, stale
    /// discovery or business failures, and always drops the read epoch before
    /// sleeping.
    fn read_for_writer<T>(
        &self,
        index: usize,
        store: &Store,
        work: impl FnMut(&crate::audit::HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.read_scoped(index, store, true, work)
    }

    fn acquire_read_epoch(
        &self,
        index: usize,
        wait_on_gate: bool,
        deadline: std::time::Instant,
    ) -> ApiResult<(
        crate::human_authority::HumanSourcesReadEpoch,
        &crate::human_authority::OwnedSourceToken,
    )> {
        loop {
            self.check()?;
            let source = self.sources.get(index).ok_or_else(unavailable)?;
            match self.owner.try_read_epoch() {
                Ok(epoch) => return Ok((epoch, source)),
                Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
                    if wait_on_gate && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                }
                Err(error) => {
                    if matches!(
                        error,
                        crate::human_authority::HumanAuthorityFailure::OwnerInvalid
                            | crate::human_authority::HumanAuthorityFailure::StorageBindingMismatch
                            | crate::human_authority::HumanAuthorityFailure::ConfigurationMismatch
                    ) {
                        self.coverage.store(INVALID, Ordering::Release);
                    }
                    return Err(epoch_failure(error));
                }
            }
        }
    }

    /// Execute one owned read with pre/post discovery-generation checks.
    ///
    /// Uses a single read epoch on the fast path; drops and reacquires a fresh
    /// read epoch only when transient in-process mutex contention (or an epoch
    /// expiry on slow fsync storage) requires a retry.
    ///
    /// - When `wait_gate` is false (ordinary HTTP/stream reads), a held write
    ///   epoch (`GateBusy`) and an external SQLite lock (`SQLITE_BUSY`) fail
    ///   closed immediately with 503; only transient in-process mutex contention
    ///   (e.g., an overlapping SSE poll on the same gateway's `Store.db`)
    ///   retries within `READ_CONTENTION_WAIT`, dropping the read epoch before
    ///   sleeping.
    /// - When `wait_gate` is true (a writer's authentication/authorization read),
    ///   `GateBusy` and external `SQLITE_BUSY` retry within `WRITER_GATE_WAIT`,
    ///   while transient in-process `Store.db` contention retries within
    ///   `READ_CONTENTION_WAIT`.
    /// - Once `work` succeeds, only its post-commit generation and authority
    ///   checks may retry on contention or epoch expiry. They share one deadline.
    fn read_scoped<T>(
        &self,
        index: usize,
        store: &Store,
        wait_gate: bool,
        mut work: impl FnMut(&crate::audit::HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        let now = std::time::Instant::now();
        let gate_deadline = now + WRITER_GATE_WAIT;
        let contention_deadline = now + READ_CONTENTION_WAIT;
        let retry_deadline = |error: &anyhow::Error| -> Option<std::time::Instant> {
            if is_in_process_store_busy(error) {
                Some(contention_deadline)
            } else if wait_gate && is_store_busy(error) {
                Some(gate_deadline)
            } else {
                None
            }
        };
        let is_epoch_expired = |error: &anyhow::Error| -> bool {
            matches!(
                error.downcast_ref::<crate::human_authority::HumanAuthorityFailure>(),
                Some(crate::human_authority::HumanAuthorityFailure::EpochExpired)
            )
        };
        let map_store_error = |error: anyhow::Error| {
            if is_in_process_store_busy(&error) || (wait_gate && is_store_busy(&error)) {
                busy()
            } else {
                human::store_failure(error)
            }
        };
        let (result, expected, mut epoch, mut source) =
            loop {
                self.check()?;
                if store.is_db_busy()
                    && (wait_gate || !self.owner.has_writer_waiting())
                    && std::time::Instant::now() < contention_deadline
                {
                    std::thread::sleep(WRITER_GATE_POLL.min(
                        contention_deadline.saturating_duration_since(std::time::Instant::now()),
                    ));
                    continue;
                }
                let (epoch, source) = self.acquire_read_epoch(index, wait_gate, gate_deadline)?;
                let access = HumanSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
                let expected = self.discovery_generation(index).ok_or_else(unavailable)?;
                match store.modern_discovery_generation(&access) {
                    Ok(current) if current != expected => {
                        self.require_rebuild();
                        return Err(unavailable());
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if let Some(deadline) = retry_deadline(&error)
                            && std::time::Instant::now() < deadline
                        {
                            drop(epoch);
                            std::thread::sleep(WRITER_GATE_POLL.min(
                                deadline.saturating_duration_since(std::time::Instant::now()),
                            ));
                            continue;
                        }
                        return Err(map_store_error(error));
                    }
                }
                match work(&access) {
                    Ok(result) => break (result, expected, epoch, source),
                    Err(error) => {
                        if let Some(deadline) = retry_deadline(&error)
                            && std::time::Instant::now() < deadline
                        {
                            drop(epoch);
                            std::thread::sleep(WRITER_GATE_POLL.min(
                                deadline.saturating_duration_since(std::time::Instant::now()),
                            ));
                            continue;
                        }
                        return Err(map_store_error(error));
                    }
                }
            };
        // Post-check discovery generation without ever re-running `work`.
        // Use a fresh bounded contention window so a slow fsync inside `work`
        // never exhausts the post-check retry budget before it starts.
        let post_deadline = std::time::Instant::now() + READ_CONTENTION_WAIT;
        // A permanent owner refusal keeps its identity error. Only expiration
        // can be resolved by proving the source under a fresh read epoch.
        let post_authority_error = |error: anyhow::Error| {
            if is_epoch_expired(&error) {
                Ok(error)
            } else {
                Err(unavailable())
            }
        };
        loop {
            let observed = match HumanSourceAccess::read(&epoch, source) {
                Ok(access) => store.modern_discovery_generation(&access),
                Err(error) => Err(post_authority_error(error)?),
            };
            let error = match observed {
                Ok(current) if current != expected => {
                    self.require_rebuild();
                    return Err(unavailable());
                }
                Ok(_) => match epoch.check() {
                    Ok(()) => {
                        self.check()?;
                        return Ok(result);
                    }
                    Err(error) => post_authority_error(error.into())?,
                },
                Err(error) => error,
            };

            let retry = is_in_process_store_busy(&error)
                || (wait_gate && is_store_busy(&error))
                || is_epoch_expired(&error);
            if !retry || std::time::Instant::now() >= post_deadline {
                return Err(map_store_error(error));
            }
            drop(epoch);
            std::thread::sleep(
                WRITER_GATE_POLL
                    .min(post_deadline.saturating_duration_since(std::time::Instant::now())),
            );
            while store.is_db_busy() && std::time::Instant::now() < post_deadline {
                self.check()?;
                std::thread::sleep(
                    WRITER_GATE_POLL
                        .min(post_deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
            if std::time::Instant::now() >= post_deadline {
                return Err(map_store_error(error));
            }
            let next = self.acquire_read_epoch(index, true, post_deadline)?;
            epoch = next.0;
            source = next.1;
        }
    }
    pub(super) fn authenticate(
        &self,
        index: usize,
        store: &Store,
        digest: &[u8; 32],
    ) -> ApiResult<Option<VerifiedLocalCredentialV1>> {
        self.authenticate_with_wait(index, store, digest, false)
    }
    pub(super) fn authenticate_for_writer(
        &self,
        index: usize,
        store: &Store,
        digest: &[u8; 32],
    ) -> ApiResult<Option<VerifiedLocalCredentialV1>> {
        self.authenticate_with_wait(index, store, digest, true)
    }
    fn authenticate_with_wait(
        &self,
        index: usize,
        store: &Store,
        digest: &[u8; 32],
        wait_for_busy: bool,
    ) -> ApiResult<Option<VerifiedLocalCredentialV1>> {
        if self.source(digest)? != Some(index) {
            return Err(unavailable());
        }
        let verified = if wait_for_busy {
            self.read_for_writer(index, store, |access| {
                store.modern_authenticate_local_digest(access, digest)
            })?
        } else {
            self.read(index, store, |access| {
                store.modern_authenticate_local_digest(access, digest)
            })?
        };
        // A complete candidate was actually present at startup. Its removal
        // without an adopted writer makes discovery stale, not an absent key.
        if verified.is_none() {
            self.coverage.store(REBUILD_REQUIRED, Ordering::Release);
            return Err(unavailable());
        }
        Ok(verified)
    }
    pub(super) fn profile(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanProfileSnapshotV1> {
        self.read(index, store, |access| {
            store.modern_human_profile(access, principal, redactor)
        })
    }
    pub(super) fn authorize(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
        membership: &str,
        revision: u64,
        mode: ContextModeV1,
    ) -> ApiResult<AuthorizedScopeV1> {
        self.read(index, store, |access| {
            store.modern_authorize_human_context(access, principal, membership, revision, mode)
        })
    }
    pub(super) fn authorize_for_writer(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
        membership: &str,
        revision: u64,
        mode: ContextModeV1,
    ) -> ApiResult<AuthorizedScopeV1> {
        self.read_for_writer(index, store, |access| {
            store.modern_authorize_human_context(access, principal, membership, revision, mode)
        })
    }
    pub(super) fn resources(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        after: &str,
        window: crate::identity::RegistryWindow<'_>,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanStorePageV1<HumanResourceItemV1>> {
        self.read(index, store, |access| {
            store.modern_human_resources(access, scope, after, window, redactor)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn guard_telemetry(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        window: crate::audit::human::trends::TrendWindow,
        live_kill_switches: &[crate::guard_v1::kill_switch::KillSwitchRecord],
        ks_visible: Option<
            &dyn Fn(&crate::audit::human::guard_telemetry::GuardKillSwitchItemV1) -> bool,
        >,
        egress_visible: Option<
            crate::audit::human::guard_telemetry::DataWorkspaceScopePredicate<'_>,
        >,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::GuardTelemetryResponseV1> {
        self.read(index, store, |access| {
            store.modern_guard_telemetry(
                access,
                scope,
                window,
                live_kill_switches,
                ks_visible,
                egress_visible,
                redactor,
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn seed_fixture_egress_events(
        &self,
        index: usize,
        store: &Store,
        events: Vec<crate::model::Event>,
    ) -> ApiResult<Vec<crate::model::StoredEvent>> {
        self.change_delegated_identity(index, human::store_failure, |epoch, source, _| {
            let stored = store.seed_fixture_egress_events_scoped(epoch, source, events)?;
            Ok((stored, None))
        })
    }

    pub(super) fn human_approvals(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanApprovalsResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_approvals(access, scope, redactor)
        })
    }

    pub(super) fn human_egress_policies(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        egress_visible: Option<
            crate::audit::human::guard_telemetry::DataWorkspaceVisibilityPredicate<'_>,
        >,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressPoliciesResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_policies(access, scope, egress_visible, redactor)
        })
    }

    pub(super) fn human_egress_attempts(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        query: &crate::audit::human::guard_telemetry::HumanEgressAttemptsQueryV1,
        egress_visible: Option<
            crate::audit::human::guard_telemetry::DataWorkspaceVisibilityPredicate<'_>,
        >,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressAttemptsResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_attempts(access, scope, query, egress_visible, redactor)
        })
    }

    pub(super) fn human_egress_grants(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        query: &crate::audit::human::guard_telemetry::HumanEgressGrantsQueryV1,
        egress_visible: Option<
            crate::audit::human::guard_telemetry::DataWorkspaceVisibilityPredicate<'_>,
        >,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressGrantsResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_grants(access, scope, query, egress_visible, redactor)
        })
    }

    pub(super) fn human_egress_coverage(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        mediator_configured: bool,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressCoverageResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_coverage(access, scope, mediator_configured, redactor)
        })
    }

    pub(super) fn human_egress_summary(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        live_kill_switches: &[crate::guard_v1::kill_switch::KillSwitchRecord],
        egress_visible: Option<
            crate::audit::human::guard_telemetry::DataWorkspaceVisibilityPredicate<'_>,
        >,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressSummaryResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_summary(
                access,
                scope,
                live_kill_switches,
                egress_visible,
                redactor,
            )
        })
    }

    pub(super) fn human_egress_simulate(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        input: &crate::audit::human::guard_telemetry::HumanEgressSimulateInputV1,
        live_kill_switches: &[crate::guard_v1::kill_switch::KillSwitchRecord],
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::guard_telemetry::HumanEgressSimulateResponseV1> {
        self.read(index, store, |access| {
            store.modern_human_egress_simulate(access, scope, input, live_kill_switches, redactor)
        })
    }

    pub(super) fn human_capabilities_snapshot(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::policy_tools::CapabilitiesStoreSnapshotV1> {
        self.read(index, store, |access| {
            store.modern_human_capabilities_snapshot(access, scope, redactor)
        })
    }

    pub(super) fn human_policy_context_snapshot(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        query: crate::audit::human::policy_tools::PolicyContextSnapshotQuery<'_>,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::human::policy_tools::PolicyToolStoreContextV1> {
        self.read(index, store, |access| {
            store.modern_human_policy_context_snapshot(access, scope, query, redactor)
        })
    }

    pub(super) fn profile_snapshot_display_name(
        &self,
        index: usize,
        store: &Store,
        principal: &PrincipalRefV1,
        redactor: &Redactor,
    ) -> Option<String> {
        self.read_for_writer(index, store, |access| {
            store.human_profile_scoped(access, principal, redactor)
        })
        .ok()
        .and_then(|snap| snap.account.map(|a| a.display_name))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_human_approval_decision(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        workspace_allowed: impl Fn(Option<&str>, Option<&str>) -> bool,
        approval_id: &str,
        operation_id: &str,
        decision: &str,
        reason: Option<&str>,
        actor_display_name: &str,
        now_ms: i64,
        before_commit: impl FnOnce() -> anyhow::Result<()>,
    ) -> ApiResult<crate::audit::guard_v1::StoredHumanApprovalDecision> {
        self.with_guard_store_access(index, store, |access| {
            store.guard_v1_record_human_approval_decision(
                Some(access),
                scope,
                workspace_allowed,
                approval_id,
                operation_id,
                decision,
                reason,
                actor_display_name,
                now_ms,
                before_commit,
            )
        })
        .map_err(human::store_failure)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_human_egress_keep_denied(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        workspace_allowed: impl Fn(Option<&str>, Option<&str>) -> bool,
        attempt_id: &str,
        operation_id: &str,
        reason: Option<&str>,
        actor_display_name: &str,
        before_commit: impl FnOnce() -> anyhow::Result<()>,
    ) -> ApiResult<crate::audit::guard_v1::StoredEgressKeepDeniedDecision> {
        self.with_guard_store_access(index, store, |access| {
            store.egress_record_attempt_keep_denied(
                Some(access),
                scope,
                workspace_allowed,
                attempt_id,
                operation_id,
                reason,
                actor_display_name,
                before_commit,
            )
        })
        .map_err(human::store_failure)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn human_workers(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &HumanWorkerFrameV1,
        after: Option<&str>,
        window: crate::identity::RegistryWindow<'_>,
        redactor: &Redactor,
    ) -> ApiResult<HumanWorkerStorePageV1> {
        self.read(index, store, |access| {
            store.modern_human_workers(access, scope, frame, after, window, redactor)
        })
    }

    pub(super) fn change_membership(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        membership_id: &str,
        change: &HumanMembershipChangeV1,
    ) -> ApiResult<IdentityReceiptV1> {
        self.change_delegated_identity(
            index,
            human::membership_change_failure,
            |epoch, source, expected| {
                store.modern_human_change_membership(
                    epoch,
                    source,
                    scope,
                    membership_id,
                    change,
                    expected,
                )
            },
        )
    }

    pub(super) fn change_grant(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        change: &HumanGrantChangeV1,
    ) -> ApiResult<IdentityReceiptV1> {
        self.change_delegated_identity(
            index,
            human::grant_change_failure,
            |epoch, source, expected| {
                store.modern_human_change_grant(epoch, source, scope, change, expected)
            },
        )
    }

    /// Retain one nominative launch preparation on the proof's own retained
    /// source under its write epoch. Prepare creates no grant, reservation or
    /// claim and changes no authorization revision, so the discovery generation
    /// is unchanged. An exact replay returns the original receipt; a divergent
    /// intent under the same operation is a conflict; revocation closes it.
    /// `still_authorized` re-proves the caller's live session and context
    /// immediately before COMMIT.
    pub(super) fn session_launch_prepare(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &crate::control::session_control::SessionLaunchPrepareRequestV1,
        initiator: &crate::audit::session_prepare::LaunchInitiator,
        still_authorized: &dyn Fn() -> anyhow::Result<()>,
    ) -> ApiResult<crate::control::session_control::SessionPrepareReceiptV1> {
        self.change_delegated_identity(
            index,
            human::session_prepare_failure,
            |epoch, source, expected| {
                store.modern_session_launch_prepare_guarded(
                    crate::audit::session_prepare::OwnedSessionWrite {
                        epoch,
                        source,
                        expected,
                    },
                    scope,
                    request,
                    initiator,
                    still_authorized,
                )
            },
        )
    }

    /// Commit one retained preparation as a real nominative session launch on the
    /// proof's own retained source under its write epoch. The launch creates the
    /// nominative grant and retains the conversation binding; the additive grant
    /// keeps the authorization revision, so the discovery generation is reconciled
    /// exactly. An exact replay returns the original receipt; a divergent intent
    /// under the same operation, a consumed preparation or a changed target is a
    /// conflict; revocation closes it.
    /// `still_authorized` re-proves the caller's live session and context
    /// immediately before COMMIT.
    pub(super) fn session_launch(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &crate::control::session_control::SessionLaunchRequestV1,
        initiator: &crate::audit::session_prepare::LaunchInitiator,
        still_authorized: &dyn Fn() -> anyhow::Result<()>,
    ) -> ApiResult<crate::control::session_control::SessionLaunchReceiptV1> {
        self.change_delegated_identity(
            index,
            human::session_launch_failure,
            |epoch, source, expected| {
                store.modern_session_launch_guarded(
                    crate::audit::session_prepare::OwnedSessionWrite {
                        epoch,
                        source,
                        expected,
                    },
                    scope,
                    request,
                    initiator,
                    still_authorized,
                )
            },
        )
    }

    pub(super) fn session_targets(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        after: i64,
        limit: usize,
        transient: &Redactor,
    ) -> ApiResult<crate::audit::session_prepare::targets::LaunchChoicePage> {
        self.read(index, store, |access| {
            store.session_launch_targets(access, scope, after, limit, transient)
        })
    }

    /// Read one retained preparation receipt for a still-authorized caller.
    pub(super) fn session_preparation(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        operation_id: &str,
        initiator: &crate::audit::session_prepare::LaunchInitiator,
    ) -> ApiResult<crate::control::session_control::SessionPrepareReceiptV1> {
        self.read(index, store, |access| {
            store.modern_session_preparation(access, scope, operation_id, initiator)
        })
    }

    /// Durably enqueue one short instruction on the proof's own retained source
    /// under its write epoch. The enqueue changes no authorization revision, so
    /// the discovery generation is unchanged. An exact replay returns the
    /// retained result; divergent content under the same operation is a
    /// conflict; revocation, STOP, expiry or a changed binding closes it.
    pub(super) fn session_message_send(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &crate::control::session_control::SessionMessageRequestV1,
        sender: Option<crate::control::session_control::OidcInitiatorSessionV1>,
        still_authorized: &dyn Fn() -> anyhow::Result<()>,
    ) -> ApiResult<crate::control::session_control::SessionMessageReceiptV1> {
        self.change_delegated_identity(
            index,
            human::session_message_failure,
            |epoch, source, expected| {
                // Fence context revocation/logout right before SQLite COMMIT
                // (and replay publication) inside the write epoch (C16).
                store.modern_session_message_send_guarded(
                    epoch,
                    source,
                    scope,
                    request,
                    sender,
                    expected,
                    |_| still_authorized(),
                )
            },
        )
    }

    /// Durably request the one STOP of a session on the proof's own retained
    /// source under its write epoch. Authorization, the session's grant and
    /// the mandatory audit are revalidated inside the transaction; the STOP
    /// changes no authorization revision, so the generation is unchanged.
    pub(super) fn session_stop(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        session_id: uuid::Uuid,
        request: &crate::control::session_stop::SessionStopRequestV1,
        still_authorized: &dyn Fn() -> anyhow::Result<()>,
    ) -> ApiResult<crate::control::session_stop::SessionStopReceiptV1> {
        self.change_delegated_identity(
            index,
            human::owned_session_actions::session_stop_failure,
            |epoch, source, expected| {
                store.owned_session_stop(
                    epoch,
                    source,
                    scope,
                    session_id,
                    request,
                    expected,
                    |_| still_authorized(),
                )
            },
        )
    }

    /// Read one retained message receipt (metadata only) for a still-authorized
    /// owner. Revocation of the identity, membership or context closes the read.
    pub(super) fn session_message_receipt(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        operation_id: &str,
    ) -> ApiResult<crate::control::session_control::SessionMessageReceiptV1> {
        self.read(index, store, |access| {
            store.modern_session_message_receipt(access, scope, operation_id)
        })
    }

    pub(super) fn session_conversation(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        session_id: &str,
    ) -> ApiResult<crate::control::session_control::SessionConversationViewV1> {
        let found = self.read(index, store, |access| {
            store.inspect_session_conversation(access, scope, session_id)
        })?;
        // A read releases its epoch before the retained source writer makes a
        // clock observation durable. The second read rechecks the caller.
        found.resolve(
            |observed| {
                self.change_delegated_identity(
                    index,
                    human::store_failure,
                    |epoch, source, expected| {
                        store.record_observed_conversation_expiry(
                            epoch, source, expected, observed,
                        )?;
                        Ok(((), None))
                    },
                )
            },
            || {
                self.read(index, store, |access| {
                    store.modern_session_conversation(access, scope, session_id)
                })
            },
        )
    }

    /// Pre-body readiness check for an owned SQLite writer: verifies gateway
    /// health, writer epoch availability, and live discovery generation without
    /// writing anything. Fails closed (503) before reading the request body.
    pub(super) fn verify_writer_generation(&self, index: usize, store: &Store) -> ApiResult<()> {
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let generation = self
            .discovery_generations
            .get(index)
            .ok_or_else(unavailable)?;
        let epoch = writer_epoch(&self.owner).map_err(epoch_failure)?;
        self.check()?;
        let access = HumanSourceAccess::write(&epoch, source).map_err(|_| unavailable())?;
        let expected = **generation.load();
        if store
            .modern_discovery_generation(&access)
            .map_err(human::store_failure)?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        epoch.validate_source(source).map_err(|_| unavailable())?;
        self.check()
    }

    /// Pre-body readiness check for an owned SQLite business writer (such as
    /// GuardPort approval decisions that commit under `StoreOperationClass::Business`):
    /// verifies gateway health, read-epoch availability (with bounded retry behind
    /// active identity-authority writers), and live discovery generation without
    /// acquiring an exclusive write epoch or starving concurrent UI reads with `GateBusy`.
    pub(super) fn verify_business_writer_generation(
        &self,
        index: usize,
        store: &Store,
    ) -> ApiResult<()> {
        self.read_for_writer(index, store, |_| Ok(()))
    }

    #[cfg(test)]
    pub(super) fn force_stale_generation_for_test(&self, index: usize) {
        if let Some(slot) = self.discovery_generations.get(index) {
            let current = **slot.load();
            slot.store(Arc::new(current.advanced_for_test()));
        }
    }

    /// Test-only: issue one live worker workload binding (`WorkloadSubjectV1::Worker`)
    /// on the retained SQLite source `index` under the exclusive write epoch,
    /// updating the candidate index and discovery generation atomically before
    /// releasing the write epoch so the live `SupervisionLease` stays active.
    #[cfg(test)]
    pub(in crate::api) fn issue_worker_binding_for_test(
        &self,
        index: usize,
        store: &Store,
        input: &crate::workload::WorkloadBindingIssueV1,
    ) -> ApiResult<crate::workload::WorkloadBindingReceiptV1> {
        if !matches!(
            input.subject,
            crate::workload::WorkloadSubjectV1::Worker { .. }
        ) {
            return Err(super::workload::invalid());
        }
        let digest_bytes =
            hex::decode(&input.sha256_digest).map_err(|_| super::workload::invalid())?;
        let digest: [u8; 32] = digest_bytes
            .try_into()
            .map_err(|_| super::workload::invalid())?;
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let generation = self
            .discovery_generations
            .get(index)
            .ok_or_else(unavailable)?;
        let epoch = writer_epoch(&self.owner).map_err(epoch_failure)?;
        self.check()?;
        epoch.validate_source(source).map_err(|_| unavailable())?;
        let access = HumanSourceAccess::write(&epoch, source).map_err(|_| unavailable())?;
        let expected = **generation.load();
        if store
            .modern_discovery_generation(&access)
            .map_err(human::store_failure)?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        {
            let guard = self.candidates.read().map_err(|_| unavailable())?;
            if guard.entries.contains_key(&digest) {
                return Err(unavailable());
            }
        }
        let receipt = store
            .issue_workload_binding_scoped(&access, input)
            .map_err(super::workload::failure)?;
        let next = store
            .modern_discovery_generation(&access)
            .map_err(human::store_failure)?;
        {
            let mut guard = self.candidates.write().map_err(|_| unavailable())?;
            guard
                .insert(digest, Candidate::Workload(index))
                .map_err(|_| unavailable())?;
        }
        generation.store(Arc::new(next));
        epoch.validate_source(source).map_err(|_| unavailable())?;
        self.check()?;
        Ok(receipt)
    }

    /// Test-only: apply one identity mutation under the live exclusive write epoch
    /// and advance `discovery_generation` atomically without invalidating `SupervisionLease`.
    #[cfg(test)]
    pub(in crate::api) fn mutate_identity_for_test(
        &self,
        index: usize,
        store: &Store,
        principal: &crate::identity::PrincipalRefV1,
        edit: impl FnOnce(&mut crate::identity::MembershipV1),
    ) -> ApiResult<()> {
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let generation = self
            .discovery_generations
            .get(index)
            .ok_or_else(unavailable)?;
        let epoch = writer_epoch(&self.owner).map_err(epoch_failure)?;
        self.check()?;
        epoch.validate_source(source).map_err(|_| unavailable())?;
        let access = HumanSourceAccess::write(&epoch, source).map_err(|_| unavailable())?;
        let membership = store
            .identity_memberships_scoped(&access, principal)
            .map_err(human::store_failure)?
            .into_iter()
            .next()
            .ok_or_else(unavailable)?;
        let mut changed = membership.clone();
        changed.revision += 1;
        edit(&mut changed);
        let mutation = crate::identity::IdentityMutationV1 {
            version: 1,
            operation_id: uuid::Uuid::new_v4().to_string(),
            actor: crate::identity::PrincipalRefV1::trusted_control(
                source.descriptor().installation_id,
                crate::identity::TrustedControlComponentV1::Installer,
            ),
            change: crate::identity::IdentityChangeV1::Membership {
                expected_revision: membership.revision,
                membership: changed,
            },
        };
        store
            .mutate_identity_scoped(&epoch, source, &mutation)
            .map_err(human::store_failure)?;
        let next = store
            .modern_discovery_generation(&access)
            .map_err(human::store_failure)?;
        generation.store(Arc::new(next));
        epoch.validate_source(source).map_err(|_| unavailable())?;
        self.check()
    }

    #[cfg(test)]
    pub(in crate::api) fn set_active_broker_candidates_for_test(
        &self,
        entries: HashMap<[u8; 32], Vec<usize>>,
    ) {
        if let Ok(mut guard) = self.active_broker_candidates.write() {
            guard.entries = entries;
            guard.sqlite_source_count = self.sources.len();
            guard.populated = true;
        }
    }

    /// Nominative operator settlement of a never-claimed owned worker whose
    /// attributed incarnation is retired (revoked or replaced by a later grant).
    /// Runs under the source's exclusive write epoch and passes both the
    /// expected discovery generation and operator `credential_id` into the
    /// committing SQLite `Business` transaction so any concurrent credential
    /// revocation or identity advance fails closed without TOCTOU.
    pub(super) fn operator_settle(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        credential_id: &str,
        request: &crate::broker_registry::owned_reservation::OwnedSettlementRequestV1,
        still_authorized: &dyn Fn() -> anyhow::Result<()>,
    ) -> ApiResult<crate::control::MutationResultV1> {
        use crate::broker_registry::owned_reservation::OwnedReservationRefusalV1 as Refusal;
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let generation = self
            .discovery_generations
            .get(index)
            .ok_or_else(unavailable)?;
        let facts = crate::audit::OwnedRetainedSourceFacts::from_token(source)
            .map_err(|_| unavailable())?;
        let epoch = writer_epoch(&self.owner).map_err(epoch_failure)?;
        self.check()?;
        still_authorized().map_err(human::store_failure)?;
        let access = HumanSourceAccess::write(&epoch, source).map_err(|_| unavailable())?;
        let expected = **generation.load();
        let outcome = store
            .owned_operator_settle_scoped(
                &access,
                &facts,
                scope,
                HumanCapabilityV1::SettleExecution,
                request,
                Some(expected),
                Some(credential_id),
            )
            .map_err(|code| {
                use crate::broker_registry::owned_supervision::OwnedSupervisionErrorCodeV2 as C;
                match code {
                    C::InvalidRequest => human::failure(
                        StatusCode::BAD_REQUEST,
                        "invalid_settlement_request",
                        "The operator settlement request is invalid.",
                        "retry",
                    ),
                    C::AuthenticationRequired => human::failure(
                        StatusCode::UNAUTHORIZED,
                        "credential_invalid",
                        "The operator credential is no longer valid.",
                        "authenticate",
                    ),
                    C::Forbidden => human::failure(
                        StatusCode::FORBIDDEN,
                        "permission_denied",
                        "This operator context does not permit settling this worker.",
                        "review_permissions",
                    ),
                    C::SourceRebuildRequired => {
                        self.require_rebuild();
                        unavailable()
                    }
                    _ => unavailable(),
                }
            })?;
        let result = outcome.map_err(|refusal| match refusal {
            Refusal::Forbidden => human::failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This operator does not hold SettleExecution for this tenant.",
                "review_permissions",
            ),
            Refusal::InvalidRequest => human::failure(
                StatusCode::BAD_REQUEST,
                "invalid_settlement_request",
                "The operator settlement request or evidence is invalid for this worker.",
                "retry",
            ),
            Refusal::OperationConflict => human::failure(
                StatusCode::CONFLICT,
                "operation_conflict",
                "This operation identifier already belongs to different durable content.",
                "retry",
            ),
            Refusal::StateConflict | Refusal::LaunchClosed | Refusal::IdentityMismatch => {
                human::failure(
                    StatusCode::CONFLICT,
                    "settlement_conflict",
                    "The worker cannot be settled by an operator in its current state or incarnation.",
                    "refresh",
                )
            }
            Refusal::FormatNotAdmitted | Refusal::SupervisionInactive | Refusal::CapabilityUnavailable => unavailable(),
        })?;
        if store
            .modern_discovery_generation(&access)
            .map_err(human::store_failure)?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        epoch.validate_source(source).map_err(|_| unavailable())?;
        self.check()?;
        Ok(result)
    }

    /// Publish a committed delegated identity change on the proof's own retained
    /// source before releasing its write epoch. Replays keep the current generation.
    fn change_delegated_identity<R>(
        &self,
        index: usize,
        map_failure: fn(anyhow::Error) -> (StatusCode, Json<Value>),
        change: impl FnOnce(
            &HumanSourcesWriteEpoch,
            &OwnedSourceToken,
            HumanDiscoveryGeneration,
        ) -> anyhow::Result<(R, Option<HumanDiscoveryGeneration>)>,
    ) -> ApiResult<R> {
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
        let generation = self
            .discovery_generations
            .get(index)
            .ok_or_else(unavailable)?;
        let receipt = {
            let epoch = writer_epoch(&self.owner).map_err(epoch_failure)?;
            self.check()?;
            epoch.validate_source(source).map_err(|_| unavailable())?;
            let expected = **generation.load();
            let result = change(&epoch, source, expected);
            if result
                .as_ref()
                .is_err_and(|error| error.is::<HumanDiscoveryStale>())
            {
                self.require_rebuild();
                return Err(unavailable());
            }
            epoch.validate_source(source).map_err(|_| unavailable())?;
            let (receipt, next) = result.map_err(map_failure)?;
            self.check()?;
            if let Some(next) = next {
                generation.store(Arc::new(next));
            }
            receipt
        };
        self.check()?;
        Ok(receipt)
    }
    pub(super) fn grant(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &crate::audit::HumanGrantFrameV1,
        resource: &ResourceRefV1,
        redactor: &Redactor,
    ) -> ApiResult<HumanGrantV1> {
        self.read(index, store, |access| {
            store.modern_human_grant(access, scope, frame, resource, redactor)
        })
    }
    /// The 360° summary of an owned source's context, read in its scoped
    /// transaction with the same receipt as the legacy profile.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn summary(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &crate::audit::HumanSummaryFrameV1,
        window: SummaryWindowV1,
        quota: &crate::control::QuotaPolicyV1,
        redactor: &Redactor,
    ) -> ApiResult<HumanSummaryV1> {
        self.read(index, store, |access| {
            store.modern_human_summary(access, scope, frame, window, quota, redactor)
        })
    }

    pub(super) fn quota(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &HumanUsageFrameV1,
        policy: &QuotaPolicyV1,
        redactor: &Redactor,
    ) -> ApiResult<HumanQuotaV1> {
        self.read(index, store, |access| {
            store.modern_human_quota(access, scope, frame, policy, redactor)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn usage(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &HumanUsageFrameV1,
        after: Option<&str>,
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<HumanUsageStorePageV1> {
        self.read(index, store, |access| {
            store.modern_human_usage(access, scope, frame, after, limit, redactor)
        })
    }

    // Each argument is a distinct authorized read input; keep the explicit signature.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn memberships(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &crate::audit::HumanMembershipFrameV1,
        after: Option<&str>,
        window: crate::identity::RegistryWindow<'_>,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanMembershipStorePageV1> {
        self.read(index, store, |access| {
            store.modern_human_memberships(access, scope, frame, after, window, redactor)
        })
    }
    pub(super) fn configuration_facts(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanConfigurationStoreFactsV1> {
        self.read(index, store, |access| {
            store.modern_human_configuration_facts(access, scope, redactor)
        })
    }

    // Each argument is a distinct authorized read input; keep the explicit signature.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn events(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        filter: &crate::audit::HumanEventFilterV1,
        after: i64,
        upper: Option<i64>,
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanEventPollV1> {
        self.read(index, store, |access| {
            store.modern_human_events(access, scope, filter, after, upper, limit, redactor)
        })
    }

    pub(super) fn audit_integrity(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        redactor: &Redactor,
    ) -> ApiResult<OwnedAuditIntegrity> {
        self.read(index, store, |access| {
            store.owned_audit_integrity(access, scope, redactor)
        })
    }

    pub(super) fn egress_inspect_policy(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &EgressPolicyInspectionRequestV1,
    ) -> Result<EgressPolicyInspectionV1, EgressPolicyAdminErrorV1> {
        use EgressPolicyAdminErrorV1 as E;
        self.check().map_err(|_| E::Unavailable)?;
        let source = self.sources.get(index).ok_or(E::Unavailable)?;
        let epoch = self.owner.try_read_epoch().map_err(|error| {
            if matches!(
                error,
                HumanAuthorityFailure::OwnerInvalid
                    | HumanAuthorityFailure::StorageBindingMismatch
                    | HumanAuthorityFailure::ConfigurationMismatch
            ) {
                self.coverage.store(INVALID, Ordering::Release);
            }
            if matches!(error, HumanAuthorityFailure::GateBusy) {
                E::Busy
            } else {
                E::Unavailable
            }
        })?;
        let access = HumanSourceAccess::read(&epoch, source).map_err(|_| E::Unavailable)?;
        let expected = self.discovery_generation(index).ok_or(E::Unavailable)?;
        let observation = store
            .modern_egress_policy_inspection(&access, scope, expected, request)
            .map_err(|error| {
                if error.downcast_ref::<EgressStoreFailure>()
                    == Some(&EgressStoreFailure::DiscoveryStale)
                {
                    self.require_rebuild();
                    E::Unavailable
                } else {
                    EgressStoreFailure::admin_error(&error)
                }
            })?;
        epoch.check().map_err(|_| E::Unavailable)?;
        self.check().map_err(|_| E::Unavailable)?;
        Ok(observation)
    }

    pub(super) fn egress_replace_policy(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &EgressReplacePolicyRequestV1,
    ) -> Result<EgressPolicyReceiptV1, EgressPolicyAdminErrorV1> {
        use EgressPolicyAdminErrorV1 as E;
        let change = request.store_request().map_err(|_| E::InvalidRequest)?;
        self.egress_mutate_policy(index, |epoch, source, expected| {
            store.egress_replace_policy_scoped(
                epoch,
                source,
                scope,
                request.expected_scope(),
                expected,
                &change,
            )
        })
    }

    pub(super) fn egress_revoke_policy(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        request: &EgressRevokePolicyRequestV1,
    ) -> Result<EgressPolicyReceiptV1, EgressPolicyAdminErrorV1> {
        use EgressPolicyAdminErrorV1 as E;
        let change = request.store_request().map_err(|_| E::InvalidRequest)?;
        self.egress_mutate_policy(index, |epoch, source, expected| {
            store.egress_revoke_policy_scoped(
                epoch,
                source,
                scope,
                request.expected_scope(),
                expected,
                &change,
            )
        })
    }

    fn egress_mutate_policy(
        &self,
        index: usize,
        mutate: impl FnOnce(
            &HumanSourcesWriteEpoch,
            &OwnedSourceToken,
            HumanDiscoveryGeneration,
        ) -> anyhow::Result<EgressPolicyReceiptV1>,
    ) -> Result<EgressPolicyReceiptV1, EgressPolicyAdminErrorV1> {
        use EgressPolicyAdminErrorV1 as E;
        self.check().map_err(|_| E::Unavailable)?;
        let source = self.sources.get(index).ok_or(E::Unavailable)?;
        let expected = self.discovery_generation(index).ok_or(E::Unavailable)?;
        let receipt = {
            let epoch = writer_epoch(&self.owner).map_err(|error| {
                if matches!(
                    error,
                    HumanAuthorityFailure::OwnerInvalid
                        | HumanAuthorityFailure::StorageBindingMismatch
                        | HumanAuthorityFailure::ConfigurationMismatch
                ) {
                    self.coverage.store(INVALID, Ordering::Release);
                }
                if matches!(error, HumanAuthorityFailure::GateBusy) {
                    E::Busy
                } else {
                    E::Unavailable
                }
            })?;
            self.check().map_err(|_| E::Unavailable)?;
            epoch.validate_source(source).map_err(|_| E::Unavailable)?;
            let receipt = mutate(&epoch, source, expected).map_err(|error| {
                if error.downcast_ref::<EgressStoreFailure>()
                    == Some(&EgressStoreFailure::DiscoveryStale)
                {
                    self.require_rebuild();
                    E::Unavailable
                } else {
                    EgressStoreFailure::admin_error(&error)
                }
            })?;
            epoch.validate_source(source).map_err(|_| E::Unavailable)?;
            self.check().map_err(|_| E::Unavailable)?;
            receipt
        };
        self.check().map_err(|_| E::Unavailable)?;
        Ok(receipt)
    }

    /// Acquire a borrowed `HumanSourceAccess` on an owned tenant SQLite store for
    /// GuardPort v1 Business read or write transactions.
    ///
    /// Serializes per-tenant GuardPort traffic through the Store's FIFO turnstile
    /// outside any `HumanSourcesReadEpoch`, uses a shared read epoch (valid for
    /// `StoreOperationClass::Business`, never starving identity-authority writers
    /// or cross-tenant traffic), and retries transient in-process `GateBusy` /
    /// `Store.db` contention within `READ_CONTENTION_WAIT` while keeping owner,
    /// storage-binding, integrity, and external SQLite errors strictly fail-closed.
    pub(super) fn with_guard_store_access<T>(
        &self,
        index: usize,
        store: &Store,
        work: impl FnOnce(&HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let deadline = std::time::Instant::now() + READ_CONTENTION_WAIT;
        self.check()
            .map_err(|_| anyhow::anyhow!("owned human gateway unavailable"))?;
        let source = self
            .sources
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("owned human source index out of range"))?;
        let _turn = store
            .acquire_owned_broker_turn(deadline, || !self.healthy())
            .ok_or_else(|| anyhow::anyhow!("owned guard_v1 store turnstile busy"))?;
        let epoch = loop {
            self.check()
                .map_err(|_| anyhow::anyhow!("owned human gateway unavailable"))?;
            if store.is_db_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(
                    WRITER_GATE_POLL
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
                continue;
            }
            match self.owner.try_read_epoch() {
                Ok(epoch) => break epoch,
                Err(HumanAuthorityFailure::GateBusy) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                }
                Err(error) => {
                    if matches!(
                        error,
                        HumanAuthorityFailure::OwnerInvalid
                            | HumanAuthorityFailure::StorageBindingMismatch
                            | HumanAuthorityFailure::ConfigurationMismatch
                    ) {
                        self.coverage.store(INVALID, Ordering::Release);
                    }
                    return Err(anyhow::anyhow!("owned guard_v1 epoch unavailable"));
                }
            }
        };
        let access = HumanSourceAccess::read(&epoch, source)?;
        let out = work(&access)?;
        epoch.check()?;
        self.check()
            .map_err(|_| anyhow::anyhow!("owned human gateway retired"))?;
        Ok(out)
    }
}

impl GatewayState {
    #[cfg(test)]
    pub(crate) fn human_admission_closed_for_test(&self) -> bool {
        self.owned_human
            .as_ref()
            .is_some_and(|owned| owned.admit().is_err())
    }
    pub fn human_retirement(&self) -> Option<GatewayHumanRetirement> {
        self.owned_human
            .as_ref()
            .map(|inner| GatewayHumanRetirement {
                stores: self
                    .tenants
                    .iter()
                    .map(|tenant| tenant.store.clone())
                    .collect(),
                inner: inner.clone(),
            })
    }

    /// The complete already opened bundle enters directly without any technical
    /// runner/viewer credential envelope. Both SQLite (Store15/Store16) and
    /// MySQL owned tenants use the same nominative-only seam.
    pub fn for_owned_human_sources(
        mut bundle: HumanOwnedStartupBundle,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        let mut sqlite_tenants = Vec::new();
        let mut sources = Vec::new();
        let mut ids = HashSet::new();
        let mut sqlite_descriptors: Vec<_> = bundle
            .owner
            .closure()
            .sources
            .iter()
            .filter(|descriptor| descriptor.tenant_id.is_some())
            .cloned()
            .collect();
        sqlite_descriptors.sort_by(|left, right| left.tenant_id.cmp(&right.tenant_id));
        for descriptor in sqlite_descriptors {
            let Some(tenant_id) = descriptor.tenant_id.clone() else {
                continue;
            };
            anyhow::ensure!(ids.insert(tenant_id.clone()), "duplicate human tenant");
            let store = bundle
                .stores
                .remove(&descriptor.source_id)
                .ok_or_else(|| anyhow::anyhow!("retained human store absent"))?;
            sources.push(bundle.owner.source_token(descriptor.source_id)?);
            sqlite_tenants.push((tenant_id, TenantStore::from(Arc::new(store))));
        }
        anyhow::ensure!(bundle.stores.is_empty(), "incomplete human tenant union");
        let sqlite_count = sqlite_tenants.len();
        #[cfg(feature = "mysql-storage")]
        let mut mysql_tenants = Vec::new();
        #[cfg(feature = "mysql-storage")]
        let mut mysql_tokens = Vec::new();
        #[cfg(feature = "mysql-storage")]
        {
            let mut mysql_descriptors = bundle.owner.closure().mysql_sources.clone();
            mysql_descriptors.sort_by(|left, right| left.tenant_id.cmp(&right.tenant_id));
            for descriptor in mysql_descriptors {
                anyhow::ensure!(
                    ids.insert(descriptor.tenant_id.clone()),
                    "duplicate human tenant"
                );
                let (token, tenant) = bundle
                    .mysql_stores
                    .remove(&descriptor.source_id)
                    .ok_or_else(|| anyhow::anyhow!("retained human store absent"))?;
                mysql_tokens.push(token);
                mysql_tenants.push((descriptor.tenant_id, TenantStore::Mysql(tenant)));
            }
        }
        #[cfg(feature = "mysql-storage")]
        anyhow::ensure!(
            bundle.mysql_stores.is_empty(),
            "incomplete human tenant union"
        );
        anyhow::ensure!(!ids.is_empty(), "incomplete human tenant union");
        anyhow::ensure!(
            sqlite_tenants
                .iter()
                .all(|(_, store)| store.owned_redaction_covers(&redactor)),
            "owned source redaction configuration differs"
        );
        if let Some(jev) = &jev {
            jev.validate_redaction(&redactor)?;
        }
        #[cfg(feature = "mysql-storage")]
        anyhow::ensure!(
            mysql_tenants
                .iter()
                .all(|(_, store)| store.owned_redaction_covers(&redactor)),
            "owned source redaction configuration differs"
        );
        let io = Arc::new(store_io::Gate::new(true));
        #[cfg_attr(not(feature = "mysql-storage"), allow(unused_mut))]
        let mut tenants = sqlite_tenants
            .into_iter()
            .map(|(tenant_id, store)| TenantState::new(tenant_id, store, io.clone()))
            .collect::<Vec<_>>();
        #[cfg(feature = "mysql-storage")]
        tenants.extend(
            mysql_tenants
                .into_iter()
                .map(|(tenant_id, store)| TenantState::new(tenant_id, store, io.clone())),
        );
        let human = Arc::new(human::HumanAccessState::for_tenants(
            tenants.iter().map(|tenant| tenant.tenant_id.as_str()),
        )?);
        let mut candidates = CandidateIndex::default();
        let mut active_broker_candidates = ActiveBrokerCandidates {
            entries: HashMap::new(),
            sqlite_source_count: sqlite_count,
            populated: true,
        };
        let mut discovery_generations = Vec::new();
        for (i, tenant) in tenants.iter().enumerate().take(sqlite_count) {
            let epoch = bundle.owner.try_read_epoch()?;
            let access = HumanSourceAccess::read(&epoch, &sources[i])?;
            let store = tenant.store.sqlite()?;
            let revision = store.modern_visit_candidates(&access, |digest, workload| {
                candidates.insert(
                    digest,
                    if workload {
                        Candidate::Workload(i)
                    } else {
                        Candidate::Local(i)
                    },
                )
            })?;
            discovery_generations.push(arc_swap::ArcSwap::from_pointee(revision));
            let active_revision =
                store.modern_visit_active_broker_candidates(&access, |digest| {
                    active_broker_candidates
                        .entries
                        .entry(digest)
                        .or_default()
                        .push(i);
                    Ok(())
                })?;
            anyhow::ensure!(
                active_revision == revision,
                "active broker discovery generation diverged"
            );
            epoch.check()?;
        }
        #[cfg(feature = "mysql-storage")]
        let mut mysql_sources = HashMap::new();
        #[cfg(feature = "mysql-storage")]
        let mut mysql_revisions = HashMap::new();
        #[cfg(feature = "mysql-storage")]
        for (offset, token) in mysql_tokens.into_iter().enumerate() {
            let index = sqlite_count + offset;
            let epoch = bundle.owner.try_read_epoch()?;
            epoch.validate_mysql_source(&token)?;
            let mysql = tenants[index]
                .store
                .mysql()
                .ok_or_else(|| anyhow::anyhow!("retained MySQL store absent"))?;
            let (revision, entries) = mysql.owned_visit_candidates()?;
            for (digest, workload) in entries {
                candidates.insert(
                    digest,
                    if workload {
                        Candidate::Workload(index)
                    } else {
                        Candidate::Local(index)
                    },
                )?;
            }
            mysql_sources.insert(index, token);
            mysql_revisions.insert(index, revision);
            epoch.check()?;
        }
        let oidc_selected = bundle.owner.closure().configuration.oidc.is_some();
        anyhow::ensure!(
            oidc_selected == bundle.authentication.is_some(),
            "authentication source selection differs"
        );
        let authentication = bundle
            .authentication
            .take()
            .map(|audit| {
                let descriptor = bundle
                    .owner
                    .closure()
                    .sources
                    .iter()
                    .find(|source| source.kind == HumanSourceKindV1::AuthenticationLedger)
                    .ok_or_else(|| anyhow::anyhow!("retained authentication source absent"))?;
                Ok::<_, anyhow::Error>((
                    Arc::new(audit),
                    bundle.owner.source_token(descriptor.source_id)?,
                ))
            })
            .transpose()?;
        let oidc = if let Some((public, trust)) = bundle.gateway_oidc.take() {
            let (audit, source) = authentication
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("owned OIDC requires Auth5"))?;
            let epoch = bundle.owner.try_read_epoch()?;
            let access = AuthenticationSourceAccess::read(&epoch, source)?;
            let gateway = OidcGateway::new_owned(&public, trust.as_ref(), audit, &access)?;
            epoch.check()?;
            Some(Arc::new(gateway))
        } else {
            None
        };
        let owned = Arc::new(OwnedHumanGateway {
            #[cfg(test)]
            admission_observation: Default::default(),
            owner: bundle.owner.clone(),
            sources,
            #[cfg(feature = "mysql-storage")]
            mysql_sources,
            #[cfg(feature = "mysql-storage")]
            mysql_revisions,
            discovery_generations,
            candidates: std::sync::RwLock::new(candidates),
            active_broker_candidates: std::sync::RwLock::new(active_broker_candidates),
            authentication,
            coverage: AtomicUsize::new(COMPLETE),
            usages: AtomicUsize::new(0),
            drained: Notify::new(),
            human: human.clone(),
            #[cfg(test)]
            write_epoch_waiting: Notify::new(),
        });
        if let Some(oidc) = &oidc {
            // Startup reconciliation: the closes owed for the sessions a
            // previous process left durably Active are recorded now, best
            // effort; later owned admissions and logouts settle the rest.
            oidc.settle_owned_startup(&owned);
        }
        bundle.transferred = true;
        Ok(Self {
            tenants: Arc::new(tenants),
            credential_index: Arc::new(CredentialIndex::default()),
            valid_credentials: true,
            policy: LivePolicyHandle::static_from(policy, None),
            jev: jev.map(Arc::new),
            redactor: Arc::new(redactor),
            human,
            oidc,
            io,
            io_scope: Arc::default(),
            control_recovery_epoch: Arc::new(auth::ControlRecoveryAuthEpochV2::new()),
            owned_human: Some(owned),
            aifm: None,
            guard_v1: Arc::new(guard_v1::GuardV1Runtime::default()),
            persistent_sessions: None,
            explicit_deployment_mode: None,
            ai_assistant: None,
            configured_worker_images: Arc::new(Vec::new()),
            l7_rate_limiter: Arc::new(super::L7RateLimiter::new(super::DEFAULT_GATEWAY_L7_RPS)),
        })
    }
}

#[cfg(test)]
mod journal_tests;
#[cfg(all(test, unix))]
mod owned_policy_cli_tests;
#[cfg(all(test, unix))]
mod owned_policy_inspection_cli_tests;
#[cfg(all(test, unix))]
mod owned_policy_inspection_regression_tests;
#[cfg(all(test, unix))]
mod owned_policy_inspection_tests;
#[cfg(all(test, unix))]
mod owned_policy_tests;
#[cfg(test)]
pub(super) mod tests;

const HUMAN_EVENT_DETAIL_PATH: &str = "/api/v1/human/events/{id}";
pub(super) const HUMAN_SESSION_TARGETS_PATH: &str = "/api/v1/human/owned/sessions/targets";
const HUMAN_SESSION_PREPARE_PATH: &str = "/api/v1/human/owned/sessions/prepare";
const HUMAN_SESSION_LAUNCH_PATH: &str = "/api/v1/human/owned/sessions/launch";
const HUMAN_SESSION_PREPARATION_PATH: &str =
    "/api/v1/human/owned/sessions/preparations/{operation_id}";
const HUMAN_SESSION_STOP_PATH: &str = "/api/v1/human/owned/sessions/{session_id}/stop";
const HUMAN_SESSION_MESSAGE_SEND_PATH: &str = "/api/v1/human/owned/sessions/messages";
const HUMAN_SESSION_MESSAGE_RECEIPT_PATH: &str =
    "/api/v1/human/owned/sessions/messages/{operation_id}";
const HUMAN_SESSION_CONVERSATION_PATH: &str =
    "/api/v1/human/owned/sessions/{session_id}/conversation";
pub(super) const HUMAN_GRANT_CHANGE_PATH: &str = "/api/v1/human/admin/grants";
pub(super) const HUMAN_OWNED_GRANT_CHANGE_PATH: &str = "/api/v1/human/owned/admin/grants";
pub(super) const HUMAN_MEMBERSHIP_CHANGE_PATH: &str =
    "/api/v1/human/admin/memberships/{membership_id}";
pub(super) const HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH: &str =
    "/api/v1/human/owned/admin/memberships/{membership_id}";
pub(super) const HUMAN_OWNED_WORKER_SETTLE_PATH: &str =
    "/api/v1/human/owned/admin/workers/{id}/settle";
pub(super) const HUMAN_GUARD_TELEMETRY_PATH: &str = "/api/v1/human/guard/telemetry";
pub(super) const HUMAN_APPROVALS_PATH: &str = "/api/v1/human/approvals";
pub(super) const HUMAN_APPROVAL_DECIDE_PATH: &str = "/api/v1/human/approvals/{approval_id}/decide";
pub(super) const HUMAN_EGRESS_POLICIES_PATH: &str = "/api/v1/human/egress/policies";
pub(super) const HUMAN_EGRESS_ATTEMPTS_PATH: &str = "/api/v1/human/egress/attempts";
pub(super) const HUMAN_EGRESS_ATTEMPT_KEEP_DENIED_PATH: &str =
    "/api/v1/human/egress/attempts/{attempt_id}/keep-denied";
pub(super) const HUMAN_EGRESS_GRANTS_PATH: &str = "/api/v1/human/egress/grants";
pub(super) const HUMAN_EGRESS_COVERAGE_PATH: &str = "/api/v1/human/egress/coverage";
pub(super) const HUMAN_EGRESS_SUMMARY_PATH: &str = "/api/v1/human/egress/summary";
pub(super) const HUMAN_EGRESS_SIMULATE_PATH: &str = "/api/v1/human/egress/simulate";
pub(super) const HUMAN_CAPABILITIES_PATH: &str = "/api/v1/human/capabilities";
pub(super) const HUMAN_POLICY_SIMULATE_PATH: &str = "/api/v1/human/policy/simulate";
pub(super) const HUMAN_POLICY_EXPLAIN_PATH: &str = "/api/v1/human/policy/explain";

pub(super) fn membership_change_id<'a>(
    uri: &'a axum::http::Uri,
    template: &str,
) -> Option<&'a str> {
    if uri.query().is_some() {
        return None;
    }
    let prefix = template.strip_suffix("{membership_id}")?;
    uri.path()
        .strip_prefix(prefix)
        .filter(|id| crate::control::uuid(id).is_ok())
}

const OWNED_HUMAN_GET_PATHS: &[&str] = &[
    "/api/v1/human/admin/configuration",
    HUMAN_GRANT_CHANGE_PATH,
    "/api/v1/human/admin/integrity",
    "/api/v1/human/admin/memberships",
    "/api/v1/human/admin/quota",
    "/api/v1/human/admin/usage",
    HUMAN_APPROVALS_PATH,
    HUMAN_CAPABILITIES_PATH,
    HUMAN_EGRESS_POLICIES_PATH,
    HUMAN_EGRESS_ATTEMPTS_PATH,
    HUMAN_EGRESS_GRANTS_PATH,
    HUMAN_EGRESS_COVERAGE_PATH,
    HUMAN_EGRESS_SUMMARY_PATH,
    "/api/v1/human/events",
    "/api/v1/human/events/recent",
    "/api/v1/human/export",
    HUMAN_GUARD_TELEMETRY_PATH,
    "/api/v1/human/journal/trends",
    "/api/v1/human/identity",
    "/api/v1/human/owned/brokers",
    HUMAN_SESSION_TARGETS_PATH,
    "/api/v1/human/resources",
    // Metadata only: the route gate below refuses a content stream before
    // authentication; the handler requires a sealed start position.
    "/api/v1/human/stream",
    "/api/v1/human/summary",
    "/api/v1/human/workers",
];

// Exact existing route templates, reviewed in CONTRACT_W0_R2.
pub(super) const REGISTERED_ROUTES: &[(&str, &[&str])] = &[
    ("/api/v1/egress/channel-openings", &["POST"]),
    ("/api/v1/egress/connect-permits", &["POST"]),
    ("/api/v1/egress/decisions", &["POST"]),
    ("/api/v1/egress/events", &["GET", "HEAD"]),
    ("/api/v1/egress/observations", &["POST"]),
    ("/api/v1/egress/renewals", &["POST"]),
    ("/api/v1/egress/policies/replace", &["POST"]),
    ("/api/v1/egress/policies/revoke", &["POST"]),
    ("/api/v1/egress/policies/inspect", &["POST"]),
    ("/api/agents", &["GET", "HEAD"]),
    ("/api/decide", &["POST"]),
    ("/api/events", &["GET", "POST", "HEAD"]),
    ("/api/export", &["GET", "HEAD"]),
    ("/api/identity", &["GET", "HEAD"]),
    ("/api/integrity", &["GET", "HEAD"]),
    ("/api/overview", &["GET", "HEAD"]),
    ("/api/quota", &["GET", "HEAD"]),
    ("/api/sandboxes", &["GET", "HEAD"]),
    ("/api/stream", &["GET", "HEAD"]),
    ("/api/usage", &["GET", "HEAD"]),
    ("/api/v1/agents", &["GET", "HEAD"]),
    ("/api/v1/brokers", &["GET", "HEAD"]),
    ("/api/v1/brokers/checkpoints", &["POST"]),
    ("/api/v1/brokers/checkpoints/self", &["GET", "HEAD"]),
    ("/api/v1/brokers/grants", &["POST"]),
    ("/api/v1/brokers/heartbeat", &["POST"]),
    ("/api/v1/brokers/identity", &["GET", "HEAD"]),
    (
        "/api/v1/brokers/kubernetes/held-create-protocol",
        &["GET", "HEAD"],
    ),
    ("/api/v1/brokers/kubernetes/held-creates", &["POST"]),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/cancellations",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/claims",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/claims/{operation_id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/recoveries",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/recoveries/{operation_id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/brokers/kubernetes/held-creates/{create_id}/results",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservation-protocol",
        &["GET", "HEAD"],
    ),
    ("/api/v1/brokers/kubernetes/session-reservations", &["POST"]),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/abandonments",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/confirmations",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/effect-results",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/effects",
        &["GET", "POST", "HEAD"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/settlements",
        &["POST"],
    ),
    (
        "/api/v1/brokers/kubernetes/session-reservations/{id}/terminals",
        &["POST"],
    ),
    ("/api/v1/brokers/self", &["GET", "HEAD"]),
    ("/api/v1/brokers/{id}/revoke", &["POST"]),
    ("/api/v1/control/capabilities", &["GET", "HEAD"]),
    ("/api/v1/control/events", &["POST"]),
    ("/api/v1/control/protocol", &["GET", "HEAD"]),
    ("/api/v1/decide", &["POST"]),
    ("/api/v1/events", &["GET", "POST", "HEAD"]),
    ("/api/v1/events/batch", &["POST"]),
    ("/api/v1/export", &["GET", "HEAD"]),
    ("/api/v1/federation/workers", &["GET", "HEAD"]),
    ("/api/v1/human/admin/configuration", &["GET", "HEAD"]),
    (HUMAN_GRANT_CHANGE_PATH, &["GET", "POST", "HEAD"]),
    ("/api/v1/human/admin/integrity", &["GET", "HEAD"]),
    ("/api/v1/human/admin/memberships", &["GET", "HEAD"]),
    (HUMAN_MEMBERSHIP_CHANGE_PATH, &["POST"]),
    ("/api/v1/human/admin/quota", &["GET", "HEAD"]),
    ("/api/v1/human/admin/usage", &["GET", "HEAD"]),
    (HUMAN_APPROVALS_PATH, &["GET", "HEAD"]),
    (HUMAN_APPROVAL_DECIDE_PATH, &["POST"]),
    ("/api/v1/human/brokers", &["GET", "HEAD"]),
    (HUMAN_CAPABILITIES_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_POLICIES_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_ATTEMPTS_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_ATTEMPT_KEEP_DENIED_PATH, &["POST"]),
    (HUMAN_EGRESS_GRANTS_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_COVERAGE_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_SUMMARY_PATH, &["GET", "HEAD"]),
    (HUMAN_EGRESS_SIMULATE_PATH, &["POST"]),
    (HUMAN_POLICY_SIMULATE_PATH, &["POST"]),
    (HUMAN_POLICY_EXPLAIN_PATH, &["POST"]),
    ("/api/v1/human/events", &["GET", "HEAD"]),
    ("/api/v1/human/events/recent", &["GET", "HEAD"]),
    (HUMAN_GUARD_TELEMETRY_PATH, &["GET", "HEAD"]),
    ("/api/v1/human/journal/trends", &["GET", "HEAD"]),
    (HUMAN_EVENT_DETAIL_PATH, &["GET", "HEAD"]),
    ("/api/v1/human/export", &["GET", "HEAD"]),
    ("/api/v1/human/federation/workers", &["GET", "HEAD"]),
    ("/api/v1/human/identity", &["GET", "HEAD"]),
    (HUMAN_OWNED_GRANT_CHANGE_PATH, &["POST"]),
    (HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH, &["POST"]),
    (HUMAN_OWNED_WORKER_SETTLE_PATH, &["POST"]),
    ("/api/v1/human/owned/brokers", &["GET", "HEAD"]),
    (HUMAN_SESSION_TARGETS_PATH, &["GET", "HEAD"]),
    (HUMAN_SESSION_PREPARE_PATH, &["POST"]),
    (HUMAN_SESSION_LAUNCH_PATH, &["POST"]),
    (HUMAN_SESSION_PREPARATION_PATH, &["GET", "HEAD"]),
    (HUMAN_SESSION_STOP_PATH, &["POST"]),
    (HUMAN_SESSION_MESSAGE_SEND_PATH, &["POST"]),
    (HUMAN_SESSION_MESSAGE_RECEIPT_PATH, &["GET", "HEAD"]),
    (HUMAN_SESSION_CONVERSATION_PATH, &["GET", "HEAD"]),
    ("/api/v1/human/resources", &["GET", "HEAD"]),
    ("/api/v1/human/stream", &["GET", "HEAD"]),
    ("/api/v1/human/summary", &["GET", "HEAD"]),
    ("/api/v1/human/workers", &["GET", "HEAD"]),
    ("/api/v1/identity", &["GET", "HEAD"]),
    ("/api/v1/integrity", &["GET", "HEAD"]),
    (
        "/api/v1/kubernetes/session-reservations/{id}/control-recovery",
        &["POST"],
    ),
    ("/api/v1/overview", &["GET", "HEAD"]),
    ("/api/v1/owned/brokers/checkpoints", &["POST"]),
    ("/api/v1/owned/brokers/checkpoints/reconcile", &["POST"]),
    ("/api/v1/owned/brokers/checkpoints/self", &["GET", "HEAD"]),
    ("/api/v1/owned/brokers/heartbeats", &["POST"]),
    ("/api/v1/owned/brokers/heartbeats/reconcile", &["POST"]),
    ("/api/v1/owned/brokers/identity", &["GET", "HEAD"]),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservation-protocol",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/abandonments",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/confirmations",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/effect-results",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/effects",
        &["GET", "POST", "HEAD"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/settlements",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/terminals",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/uncertain-resolutions",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/launch-inbox", &["POST"]),
    ("/api/v1/owned/brokers/relay-grants", &["POST"]),
    ("/api/v1/owned/brokers/relay-prunes", &["POST"]),
    ("/api/v1/owned/brokers/relay-retention", &["GET", "HEAD"]),
    ("/api/v1/owned/brokers/relay-revokes", &["POST"]),
    ("/api/v1/owned/brokers/stop-inbox", &["POST"]),
    (
        "/api/v1/owned/brokers/launches/{operation_id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/owned/brokers/launches/{operation_id}/decision",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/self", &["GET", "HEAD"]),
    ("/api/v1/owned/brokers/supervised-reservations", &["POST"]),
    (
        "/api/v1/owned/brokers/workers/{id}/armed-start-claims",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/workers/{id}/arms", &["POST"]),
    (
        "/api/v1/owned/brokers/workers/{id}/arms/{arm_id}",
        &["GET", "HEAD"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/conversation-observe",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/conversation-open",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/conversation-reserve",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/conversation-state",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/egress-channel-openings",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/egress-connect-permits",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/egress-decisions",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/egress-observations",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/egress-renewals",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/workers/{id}/events", &["POST"]),
    (
        "/api/v1/owned/brokers/workers/{id}/export-requests",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/helper-cleanup",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/helper-observations",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/helper-start-claims",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/workers/{id}/provider-activity",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/workers/{id}/settlements", &["POST"]),
    ("/api/v1/owned/brokers/workers/{id}/transitions", &["POST"]),
    ("/api/v1/quota", &["GET", "HEAD"]),
    ("/api/v1/relay/channels/admissions", &["POST"]),
    ("/api/v1/relay/channels/{id}/claims", &["POST"]),
    ("/api/v1/relay/channels/{id}/reconcile", &["POST"]),
    ("/api/v1/relay/channels/{id}/transitions", &["POST"]),
    ("/api/v1/relay/grants", &["POST"]),
    ("/api/v1/relay/grants/{id}/revoke", &["POST"]),
    ("/api/v1/relay/messages", &["GET", "POST", "HEAD"]),
    ("/api/v1/relay/messages/{id}/ack", &["POST"]),
    ("/api/v1/relay/messages/{id}/prune", &["POST"]),
    ("/api/v1/relay/retention", &["GET", "HEAD"]),
    ("/api/v1/sandboxes", &["GET", "HEAD"]),
    ("/api/v1/status", &["GET", "HEAD"]),
    ("/api/v1/stream", &["GET", "HEAD"]),
    ("/api/v1/usage", &["GET", "HEAD"]),
    ("/api/v1/workers", &["GET", "HEAD"]),
    ("/api/v1/workers/operations/{id}", &["GET", "HEAD"]),
    ("/api/v1/workers/reservations", &["POST"]),
    ("/api/v1/workers/supervised-reservations", &["POST"]),
    ("/api/v1/workers/{id}", &["GET", "HEAD"]),
    ("/api/v1/workers/{id}/armed-start-claims", &["POST"]),
    ("/api/v1/workers/{id}/arms", &["POST"]),
    ("/api/v1/workers/{id}/arms/{arm_id}", &["GET", "HEAD"]),
    ("/api/v1/workers/{id}/export-requests", &["POST"]),
    ("/api/v1/workers/{id}/helper-cleanup", &["POST"]),
    ("/api/v1/workers/{id}/helper-observations", &["POST"]),
    ("/api/v1/workers/{id}/helper-start-claims", &["POST"]),
    ("/api/v1/workers/{id}/transitions", &["POST"]),
    ("/api/v1/workload-bindings", &["POST"]),
    ("/api/v1/workload-bindings/{id}/revoke", &["POST"]),
    ("/api/workers", &["GET", "HEAD"]),
    ("/api/workers/operations/{id}", &["GET", "HEAD"]),
    ("/api/workers/reservations", &["POST"]),
    ("/api/workers/{id}", &["GET", "HEAD"]),
    ("/api/workers/{id}/transitions", &["POST"]),
    ("/auth/oidc/admit", &["POST"]),
    ("/auth/oidc/callback", &["GET", "HEAD"]),
    ("/auth/oidc/cli-profile", &["GET", "HEAD"]),
    ("/auth/oidc/logout", &["POST"]),
    ("/auth/oidc/native-intent", &["POST"]),
    ("/auth/oidc/refresh", &["POST"]),
    ("/auth/oidc/rotate", &["POST"]),
    ("/auth/oidc/start", &["POST"]),
    ("/auth/oidc/status", &["GET", "HEAD"]),
    ("/auth/oidc/tokens", &["POST"]),
    ("/healthz", &["GET", "HEAD"]),
];

/// Runs only on a matched existing route, before extractors or body polling.
pub(super) async fn route_gate(
    State(state): State<GatewayState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(owned) = &state.owned_human else {
        return next.run(request).await;
    };
    let template = super::control_transport::matched_template(&request);
    let Some(template) = template else {
        return next.run(request).await;
    };
    // 11-014 / 11-009: Mode 2 AIFM-023 routes are only mounted when
    // state.aifm is present. In Mode 1 fail closed with opaque 404; in Mode 2
    // delegate directly to the AIFM extractor so invalid auth returns 401 and
    // unexpected query strings return 400 INVALID_REQUEST (never 503).
    if aifm::is_aifm_template(template) {
        if state.aifm.is_none() {
            return StatusCode::NOT_FOUND.into_response();
        }
        return next.run(request).await;
    }
    if ui_proxy::is_ui_proxy_template(template) {
        if state.aifm.is_none() {
            return StatusCode::NOT_FOUND.into_response();
        }
        return next.run(request).await;
    }
    if guard_v1::is_guard_v1_template(template, state.guard_v1.path_prefix().as_deref()) {
        if !state.guard_v1.explicit_enabled() {
            return StatusCode::NOT_FOUND.into_response();
        }
        return next.run(request).await;
    }
    if human::persistent_sessions::is_persistent_session_template(template) {
        if state.persistent_sessions.is_none() {
            return StatusCode::NOT_FOUND.into_response();
        }
        return next.run(request).await;
    }
    if human::ephemeral_sandboxes::is_ephemeral_sandbox_human_template(template) {
        return next.run(request).await;
    }
    if human::persistent_workspaces::is_persistent_workspace_human_template(template) {
        return next.run(request).await;
    }
    let Some((_, methods)) = REGISTERED_ROUTES.iter().find(|(path, _)| *path == template) else {
        return unavailable().into_response();
    };
    if !methods.contains(&request.method().as_str()) {
        if request.method() == axum::http::Method::HEAD {
            return unavailable().into_response();
        }
        return next.run(request).await;
    }
    let template = Some(template);
    if let Some(membership_template) = template.filter(|path| {
        request.method() == "POST"
            && matches!(
                *path,
                HUMAN_MEMBERSHIP_CHANGE_PATH | HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH
            )
    }) {
        if membership_change_id(request.uri(), membership_template).is_none() {
            return human::invalid_membership_request().into_response();
        }
        return next.run(request).await;
    }
    if matches!(
        template,
        Some(HUMAN_GRANT_CHANGE_PATH | HUMAN_OWNED_GRANT_CHANGE_PATH)
    ) && request.method() == "POST"
    {
        if request.uri().query().is_some() {
            return human::invalid_grant_request().into_response();
        }
        return next.run(request).await;
    }
    if template == Some(HUMAN_OWNED_WORKER_SETTLE_PATH) && request.method() == "POST" {
        if request.uri().query().is_some() {
            return human::invalid_settlement_request().into_response();
        }
        return next.run(request).await;
    }
    let path = request.uri().path();
    // 02-016: unexpected query strings on OIDC POST endpoints return 400
    // invalid_request before any source-coverage refusal or body polling.
    if state.oidc.is_some()
        && request.method() == "POST"
        && request.uri().query().is_some()
        && matches!(
            path,
            "/auth/oidc/start"
                | "/auth/oidc/tokens"
                | "/auth/oidc/refresh"
                | "/auth/oidc/logout"
                | "/auth/oidc/native-intent"
                | "/auth/oidc/admit"
                | "/auth/oidc/rotate"
        )
    {
        return super::oidc::invalid_request().into_response();
    }
    // 02-015: HEAD on owned human GET routes never runs an audited Store read
    // and returns 405 Method Not Allowed (Allow: GET) rather than a misleading
    // 503 identity_unavailable, except for OIDC bearers outside OWNED_OIDC_ROUTES
    // which keep the fail-closed allowlist refusal.
    if request.method() == axum::http::Method::HEAD
        && (OWNED_HUMAN_GET_PATHS.contains(&path)
            || matches!(
                template,
                Some(
                    HUMAN_EVENT_DETAIL_PATH
                        | HUMAN_SESSION_CONVERSATION_PATH
                        | HUMAN_SESSION_PREPARATION_PATH
                        | HUMAN_SESSION_MESSAGE_RECEIPT_PATH
                )
            ))
    {
        let oidc_bearer = owned.owner.closure().configuration.oidc.is_some()
            && super::oidc::human_bearer(request.headers())
                .is_some_and(|token| !crate::identity::local_credential_format(token));
        if oidc_bearer {
            return unavailable().into_response();
        }
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, "GET")],
        )
            .into_response();
    }
    let allowed = (["/healthz", "/api/v1/status"].contains(&path)
        && (request.method() == "GET" || request.method() == "HEAD"))
        || super::control_transport::owned_broker_request(&request)
        || super::control_transport::owned_kubernetes_session_request(&request)
        || super::control_transport::owned_execution_request(&request)
        || super::control_transport::owned_worker_relay_request(&request)
        || request.method() == "POST"
            && request.uri().query().is_none()
            && matches!(
                template,
                Some(
                    HUMAN_SESSION_PREPARE_PATH
                        | HUMAN_SESSION_LAUNCH_PATH
                        | HUMAN_SESSION_STOP_PATH
                        | HUMAN_SESSION_MESSAGE_SEND_PATH
                        | HUMAN_APPROVAL_DECIDE_PATH
                )
            )
        || request.method() == "POST"
            && matches!(
                template,
                Some(
                    HUMAN_POLICY_SIMULATE_PATH
                        | HUMAN_POLICY_EXPLAIN_PATH
                        | HUMAN_EGRESS_SIMULATE_PATH
                )
            )
        || request.method() == "GET"
            && request.uri().query().is_none()
            && matches!(
                template,
                Some(HUMAN_SESSION_PREPARATION_PATH | HUMAN_SESSION_MESSAGE_RECEIPT_PATH)
            )
        || request.method() == "POST"
            && request.uri().query().is_none()
            && matches!(
                path,
                "/api/v1/egress/policies/replace"
                    | "/api/v1/egress/policies/revoke"
                    | "/api/v1/egress/policies/inspect"
            )
        || request.method() == "GET"
            && (OWNED_HUMAN_GET_PATHS.contains(&path)
                && (path != "/api/v1/human/stream" || human::owned_stream_query(request.uri()))
                || matches!(
                    template,
                    Some(HUMAN_EVENT_DETAIL_PATH | HUMAN_SESSION_CONVERSATION_PATH)
                ))
        || request.method() == "GET"
            && !owned.oidc_selected()
            && ["/auth/oidc/status", "/auth/oidc/cli-profile"].contains(&path)
        || state.oidc.is_some()
            && ((request.method() == "GET" && path == "/auth/oidc/callback")
                || request.uri().query().is_none()
                    && ((request.method() == "GET"
                        && matches!(path, "/auth/oidc/status" | "/auth/oidc/cli-profile"))
                        || (request.method() == "POST"
                            && matches!(
                                path,
                                "/auth/oidc/start"
                                    | "/auth/oidc/tokens"
                                    | "/auth/oidc/refresh"
                                    | "/auth/oidc/logout"
                                    | "/auth/oidc/native-intent"
                                    | "/auth/oidc/admit"
                                    | "/auth/oidc/rotate"
                            ))));
    if allowed {
        next.run(request).await
    } else {
        unavailable().into_response()
    }
}
