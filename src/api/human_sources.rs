//! Adopted local human source bundle. Discovery proposes; Store proves.
use super::*;
use crate::{
    audit::{
        HumanDiscoveryGeneration, HumanDiscoveryStale, HumanSourceAccess, HumanUsageFrameV1,
        HumanUsageStorePageV1, HumanWorkerFrameV1, HumanWorkerStorePageV1,
        authentication::{AuthenticationAudit, AuthenticationSourceAccess},
    },
    control::QuotaPolicyV1,
    control_fs::PrivateFile,
    human_authority::{
        HumanSourceKindV1, HumanSourcesWriteEpoch, OwnedHumanSources, OwnedSourceToken,
        startup::HumanOwnedStartupBundle,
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

#[cfg(test)]
mod owned_policy_cli_tests;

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
    Technical,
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

pub(super) struct OwnedHumanGateway {
    #[cfg(test)]
    pub(super) admission_observation:
        std::sync::Mutex<crate::audit::read_test_observer::OwnedAdmissionObservation>,
    pub(super) owner: OwnedHumanSources,
    pub(super) sources: Vec<OwnedSourceToken>,
    discovery_generations: Vec<arc_swap::ArcSwap<HumanDiscoveryGeneration>>,
    candidates: CandidateIndex,
    /// Absent exactly when no tenant has runner/viewer credentials: an owned
    /// MySQL tenant has none.
    pub(super) registry: Option<Arc<auth::ReviewCredentialRegistry>>,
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

/// How long one gateway writer polls for the owner write epoch while the gate
/// is busy: an open stream's poll or a page read holds a read epoch for an
/// instant. The writer runs on a blocking thread, so it repeats the
/// nonblocking acquisition (the same pattern as the broker conversation
/// writer) instead of the async queued wait of `write_epoch`. The poll does
/// not queue: steady overlapping reads can still keep it busy for the whole
/// bound, which then answers a transient refusal. Admission, owner validity
/// and the epoch's own checks are unchanged, and no Store work starts before
/// the epoch is held.
pub(super) const WRITER_GATE_WAIT: std::time::Duration = std::time::Duration::from_millis(300);
pub(super) const WRITER_GATE_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// Whether a Store error is the zero-wait contention refusal (`Store.db`,
/// SQLite busy/locked, or lease/capacity mutex). Any other error (invalid
/// owner, schema, integrity, quota or IO fault) returns at once.
pub(super) fn is_store_busy(error: &anyhow::Error) -> bool {
    error.downcast_ref::<crate::audit::ReviewAccessFailure>()
        == Some(&crate::audit::ReviewAccessFailure::Busy)
}

enum ReadAtFailure {
    Busy,
    Other((StatusCode, Json<Value>)),
}
/// Test builds count the busy polls of every writer, so a regression can wait
/// until a writer is seen waiting.
#[cfg(test)]
pub(super) static WRITER_GATE_BUSY_POLLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The owner write epoch of one gateway writer, on its blocking thread. A busy
/// gate is retried until the bounded wait ends; every other failure returns at
/// once, unchanged.
pub(super) fn writer_epoch(
    owner: &OwnedHumanSources,
) -> Result<HumanSourcesWriteEpoch, crate::human_authority::HumanAuthorityFailure> {
    let deadline = std::time::Instant::now() + WRITER_GATE_WAIT;
    loop {
        match owner.try_write_epoch() {
            Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
                if std::time::Instant::now() < deadline =>
            {
                #[cfg(test)]
                WRITER_GATE_BUSY_POLLS.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(
                    WRITER_GATE_POLL
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
            result => return result,
        }
    }
}

/// The owner lock stayed busy: a transient refusal. A writer retries the same
/// operation identifier; a reader reads again. Never a fault to escalate.
fn busy() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "The retained source is busy. Retry the same request.",
        "retry",
    )
}

/// A busy gate is transient; any other owner failure keeps the fail-closed
/// coverage refusal.
fn epoch_failure(
    error: crate::human_authority::HumanAuthorityFailure,
) -> (StatusCode, Json<Value>) {
    if error == crate::human_authority::HumanAuthorityFailure::GateBusy {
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

/// Created only after authenticating the technical viewer against the configuration
/// checked at startup and revalidated under its own source's read epoch.
pub(crate) struct AuthenticatedAuditViewer<'a> {
    tenant_id: &'a str,
    source: &'a OwnedSourceToken,
}

impl AuthenticatedAuditViewer<'_> {
    pub(crate) fn matches(&self, tenant_id: &str, source: &OwnedSourceToken) -> bool {
        self.tenant_id == tenant_id
            && self.source.same_owner_and_source(source)
            && source.descriptor().tenant_id.as_deref() == Some(tenant_id)
    }
}

pub(super) async fn viewer_integrity(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::audit::retention::OwnedAuditIntegrity>> {
    let owned = state.owned_human.as_ref().ok_or_else(unavailable)?;
    let (tenant, binding) = state.control_binding(&headers, false)?;
    if binding.role != CredentialRole::Viewer {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Identité de consultation requise.",
        ));
    }
    let token = bearer(&headers).ok_or_else(unavailable)?;
    let digest = Sha256::digest(token.as_bytes()).into();
    if !owned.technical_candidate(&digest)? {
        return Err(unavailable());
    }
    let usage = owned.admit()?;
    let job = owned.clone();
    let report = store_io::run_retaining(
        state.io.clone(),
        Some(tenant.io.clone()),
        store_io::Lane::Read,
        true,
        usage,
        move || {
            if !job.technical_candidate(&digest)? {
                return Err(unavailable());
            }
            let store = tenant.store.sqlite_api()?;
            let source = job
                .sources
                .get(binding.tenant_index)
                .ok_or_else(unavailable)?;
            if source.descriptor().required_format != 15 {
                return Err(unavailable());
            }
            job.read(binding.tenant_index, store, |access| {
                let viewer = AuthenticatedAuditViewer {
                    tenant_id: &tenant.tenant_id,
                    source,
                };
                store.owned_audit_integrity(access, &viewer)
            })
        },
    )
    .await?;
    if !owned.healthy() {
        return Err(unavailable());
    }
    Ok(Json(report))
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
            .map_err(|_| unavailable())?;
        Ok(Arc::new(HumanOwnedUsage {
            bundle: self.clone(),
        }))
    }
    fn check(&self) -> ApiResult<()> {
        if self.coverage.load(Ordering::Acquire) != COMPLETE {
            return Err(unavailable());
        }
        Ok(())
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
        self.with_authentication_read(|_| operation())
    }

    pub(super) fn with_authentication_read<T>(
        &self,
        operation: impl FnOnce(&AuthenticationSourceAccess<'_>) -> ApiResult<T>,
    ) -> ApiResult<T> {
        self.check()?;
        let (audit, source) = self.authentication.as_ref().ok_or_else(unavailable)?;
        let epoch = self.owner.try_read_epoch().map_err(|_| unavailable())?;
        let access = AuthenticationSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
        audit
            .verify_owned(&access)
            .map_err(|_| oidc::audit_unavailable())?;
        let value = operation(&access)?;
        epoch.check().map_err(|_| unavailable())?;
        self.check()?;
        Ok(value)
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
        self.candidates.entries.contains_key(digest)
    }

    pub(super) fn source(&self, digest: &[u8; 32]) -> ApiResult<Option<usize>> {
        self.check()?;
        self.candidates
            .local_source(digest)
            .map_err(|_| unavailable())
    }
    /// Complete startup collision coverage, not a substitute for the live
    /// registry, source generation or transaction-bound runner binding.
    pub(super) fn technical_candidate(&self, digest: &[u8; 32]) -> ApiResult<bool> {
        self.check()?;
        Ok(matches!(
            self.candidates.entries.get(digest).map(Vec::as_slice),
            Some([Candidate::Technical])
        ))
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
        work: impl FnOnce(&crate::audit::HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.check()?;
        let source = self.sources.get(index).ok_or_else(unavailable)?;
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
        let access = HumanSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
        let result = self.read_at(index, store, &access, work)?;
        epoch.check().map_err(|_| unavailable())?;
        self.check()?;
        Ok(result)
    }

    /// Bounded retry for a writer's own read-only authentication/authorization
    /// step when a concurrent stream poll or page read briefly holds the owner
    /// gate or `Store.db` mutex. Never retries durable, integrity, stale
    /// discovery or business failures, and always drops the read epoch before
    /// sleeping. Ordinary GET/stream reads stay zero-wait via [`Self::read`].
    fn read_for_writer<T>(
        &self,
        index: usize,
        store: &Store,
        mut work: impl FnMut(&crate::audit::HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        let deadline = std::time::Instant::now() + WRITER_GATE_WAIT;
        loop {
            self.check()?;
            let source = self.sources.get(index).ok_or_else(unavailable)?;
            let epoch = match self.owner.try_read_epoch() {
                Ok(epoch) => epoch,
                Err(crate::human_authority::HumanAuthorityFailure::GateBusy)
                    if std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                    continue;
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
            };
            let access = HumanSourceAccess::read(&epoch, source).map_err(|_| unavailable())?;
            match self.try_read_at(index, store, &access, &mut work) {
                Ok(result) => {
                    epoch.check().map_err(|_| unavailable())?;
                    self.check()?;
                    return Ok(result);
                }
                Err(ReadAtFailure::Busy) if std::time::Instant::now() < deadline => {
                    drop(epoch);
                    std::thread::sleep(
                        WRITER_GATE_POLL
                            .min(deadline.saturating_duration_since(std::time::Instant::now())),
                    );
                }
                Err(ReadAtFailure::Busy) => return Err(busy()),
                Err(ReadAtFailure::Other(error)) => return Err(error),
            }
        }
    }

    fn read_at<T>(
        &self,
        index: usize,
        store: &Store,
        access: &HumanSourceAccess<'_>,
        work: impl FnOnce(&HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> ApiResult<T> {
        self.check()?;
        let expected = self.discovery_generation(index).ok_or_else(unavailable)?;
        if store
            .modern_discovery_generation(access)
            .map_err(human::store_failure)?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        let result = work(access).map_err(human::store_failure)?;
        if store
            .modern_discovery_generation(access)
            .map_err(human::store_failure)?
            != expected
        {
            self.require_rebuild();
            return Err(unavailable());
        }
        self.check()?;
        Ok(result)
    }

    fn try_read_at<T>(
        &self,
        index: usize,
        store: &Store,
        access: &HumanSourceAccess<'_>,
        work: impl FnOnce(&HumanSourceAccess<'_>) -> anyhow::Result<T>,
    ) -> Result<T, ReadAtFailure> {
        self.check().map_err(ReadAtFailure::Other)?;
        let expected = self
            .discovery_generation(index)
            .ok_or_else(|| ReadAtFailure::Other(unavailable()))?;
        let map_store = |error: anyhow::Error| {
            if is_store_busy(&error) {
                ReadAtFailure::Busy
            } else {
                ReadAtFailure::Other(human::store_failure(error))
            }
        };
        if store
            .modern_discovery_generation(access)
            .map_err(map_store)?
            != expected
        {
            self.require_rebuild();
            return Err(ReadAtFailure::Other(unavailable()));
        }
        let result = work(access).map_err(map_store)?;
        if store
            .modern_discovery_generation(access)
            .map_err(map_store)?
            != expected
        {
            self.require_rebuild();
            return Err(ReadAtFailure::Other(unavailable()));
        }
        self.check().map_err(ReadAtFailure::Other)?;
        Ok(result)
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
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanStorePageV1<HumanResourceItemV1>> {
        self.read(index, store, |access| {
            store.modern_human_resources(access, scope, after, limit, redactor)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn human_workers(
        &self,
        index: usize,
        store: &Store,
        scope: &AuthorizedScopeV1,
        frame: &HumanWorkerFrameV1,
        after: Option<&str>,
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<HumanWorkerStorePageV1> {
        self.read(index, store, |access| {
            store.modern_human_workers(access, scope, frame, after, limit, redactor)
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
                    epoch,
                    source,
                    scope,
                    request,
                    expected,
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
                    epoch,
                    source,
                    scope,
                    request,
                    expected,
                    initiator,
                    still_authorized,
                )
            },
        )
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
    ) -> ApiResult<crate::control::session_control::SessionMessageReceiptV1> {
        self.change_delegated_identity(
            index,
            human::session_message_failure,
            |epoch, source, expected| {
                store.modern_session_message_send(epoch, source, scope, request, expected)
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
                    |_| Ok(()),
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
        self.read(index, store, |access| {
            store.modern_session_conversation(access, scope, session_id)
        })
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
        limit: usize,
        redactor: &Redactor,
    ) -> ApiResult<crate::audit::HumanMembershipStorePageV1> {
        self.read(index, store, |access| {
            store.modern_human_memberships(access, scope, frame, after, limit, redactor)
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

    /// The complete already opened bundle and exact configured technical
    /// credentials enter together. No legacy opener/integrity/metadata scan.
    pub fn for_owned_human_sources(
        bundle: HumanOwnedStartupBundle,
        credentials: PrivateFile,
        tokens: Vec<(String, String, String)>,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        Self::for_owned_human_sources_with_mysql(
            bundle,
            Some(credentials),
            tokens,
            policy,
            jev,
            redactor,
        )
    }

    /// As `for_owned_human_sources`, with the union's owned MySQL tenants.
    /// `tokens` names the SQLite tenants, which keep runner/viewer
    /// credentials and come first. Each MySQL tenant follows with none: it is
    /// absent from the credential index, the envelope registry, the technical
    /// redaction and the discovery of local credentials, and its index has no
    /// file source, so every owned route that needs one answers unavailable.
    /// `credentials` is absent exactly when `tokens` is empty.
    pub fn for_owned_human_sources_with_mysql(
        mut bundle: HumanOwnedStartupBundle,
        credentials: Option<PrivateFile>,
        tokens: Vec<(String, String, String)>,
        policy: Policy,
        jev: Option<JevBackend>,
        redactor: Redactor,
    ) -> anyhow::Result<Self> {
        let mut gateways = Vec::new();
        let mut sources = Vec::new();
        let mut ids = HashSet::new();
        for (tenant_id, runner_token, viewer_token) in tokens {
            anyhow::ensure!(ids.insert(tenant_id.clone()), "duplicate human tenant");
            let descriptor = bundle
                .owner
                .closure()
                .sources
                .iter()
                .find(|source| source.tenant_id.as_deref() == Some(&tenant_id))
                .ok_or_else(|| anyhow::anyhow!("human source absent"))?;
            let store = bundle
                .stores
                .remove(&descriptor.source_id)
                .ok_or_else(|| anyhow::anyhow!("retained human store absent"))?;
            sources.push(bundle.owner.source_token(descriptor.source_id)?);
            gateways.push(TenantGateway {
                tenant_id,
                runner_token,
                viewer_token,
                store: TenantStore::from(Arc::new(store)),
            });
        }
        anyhow::ensure!(bundle.stores.is_empty(), "incomplete human tenant union");
        let technical_tenants = gateways.len();
        #[cfg(feature = "mysql-storage")]
        let mut mysql_tenants = Vec::new();
        #[cfg(feature = "mysql-storage")]
        for descriptor in bundle.owner.closure().mysql_sources.clone() {
            anyhow::ensure!(
                ids.insert(descriptor.tenant_id.clone()),
                "duplicate human tenant"
            );
            let (_token, tenant) = bundle
                .mysql_stores
                .remove(&descriptor.source_id)
                .ok_or_else(|| anyhow::anyhow!("retained human store absent"))?;
            mysql_tenants.push((descriptor.tenant_id, TenantStore::Mysql(tenant)));
        }
        #[cfg(feature = "mysql-storage")]
        anyhow::ensure!(
            bundle.mysql_stores.is_empty()
                && (mysql_tenants.is_empty()
                    || bundle.authentication.is_none() && bundle.gateway_oidc.is_none()),
            "incomplete human tenant union or owned OIDC with a MySQL tenant"
        );
        anyhow::ensure!(
            !ids.is_empty() && credentials.is_some() == (technical_tenants > 0),
            "incomplete human tenant union"
        );
        let index = if gateways.is_empty() {
            CredentialIndex::default()
        } else {
            CredentialIndex::for_tenants(&gateways)?
        };
        let redactor = gateways.iter().fold(redactor, |redactor, tenant| {
            redactor.union(&Redactor::new(vec![
                tenant.runner_token.clone(),
                tenant.viewer_token.clone(),
            ]))
        });
        anyhow::ensure!(
            gateways
                .iter()
                .all(|gateway| gateway.store.owned_redaction_covers(&redactor)),
            "owned source redaction configuration differs"
        );
        if let Some(jev) = &jev {
            jev.validate_control_credentials(
                gateways.iter().flat_map(|tenant| {
                    [tenant.runner_token.as_str(), tenant.viewer_token.as_str()]
                }),
            )?;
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
        let mut tenants = gateways
            .into_iter()
            .map(|gateway| TenantState::from_gateway(gateway, io.clone()))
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
        let registry = credentials
            .map(|credentials| {
                auth::ReviewCredentialRegistry::from_private_file(
                    credentials,
                    bundle.owner.clone(),
                    &index,
                    &tenants[..technical_tenants],
                )
                .map(Arc::new)
            })
            .transpose()?;
        let mut candidates = CandidateIndex::default();
        let mut discovery_generations = Vec::new();
        for (i, tenant) in tenants.iter().enumerate().take(technical_tenants) {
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
            epoch.check()?;
        }
        for digest in index.digests() {
            candidates.insert(*digest, Candidate::Technical)?;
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
            let gateway = OidcGateway::new_owned(&public, &trust, audit, &access)?;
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
            discovery_generations,
            candidates,
            registry,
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
            credential_index: Arc::new(index),
            valid_credentials: true,
            policy: Arc::new(policy),
            jev: jev.map(Arc::new),
            redactor: Arc::new(redactor),
            human,
            oidc,
            io,
            io_scope: Arc::default(),
            control_recovery_epoch: Arc::new(auth::ControlRecoveryAuthEpochV2::new()),
            owned_human: Some(owned),
            #[cfg(test)]
            owned_control_hook: Arc::default(),
        })
    }
}

#[cfg(test)]
mod journal_tests;
#[cfg(all(test, unix))]
mod owned_control_tests;
#[cfg(all(test, unix))]
pub(super) fn provision_runner_b_for_test(bundle: &HumanOwnedStartupBundle) {
    owned_control_tests::negative::provision_b(bundle);
}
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
const HUMAN_SESSION_CONVERSATION_PATH: &str =
    "/api/v1/human/owned/sessions/{session_id}/conversation";
pub(super) const HUMAN_GRANT_CHANGE_PATH: &str = "/api/v1/human/admin/grants";
pub(super) const HUMAN_OWNED_GRANT_CHANGE_PATH: &str = "/api/v1/human/owned/admin/grants";
pub(super) const HUMAN_MEMBERSHIP_CHANGE_PATH: &str =
    "/api/v1/human/admin/memberships/{membership_id}";
pub(super) const HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH: &str =
    "/api/v1/human/owned/admin/memberships/{membership_id}";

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
    "/api/v1/human/admin/memberships",
    "/api/v1/human/admin/quota",
    "/api/v1/human/admin/usage",
    "/api/v1/human/events",
    "/api/v1/human/events/recent",
    "/api/v1/human/identity",
    "/api/v1/human/owned/brokers",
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
    ("/api/v1/brokers/self", &["GET", "HEAD"]),
    ("/api/v1/brokers/{id}/revoke", &["POST"]),
    ("/api/v1/control/events", &["POST"]),
    ("/api/v1/control/protocol", &["GET", "HEAD"]),
    ("/api/v1/decide", &["POST"]),
    ("/api/v1/events", &["GET", "POST", "HEAD"]),
    ("/api/v1/events/batch", &["POST"]),
    ("/api/v1/export", &["GET", "HEAD"]),
    ("/api/v1/federation/workers", &["GET", "HEAD"]),
    ("/api/v1/human/admin/configuration", &["GET", "HEAD"]),
    // The S6 POST on this path still uses the existing mutation handler.
    (HUMAN_GRANT_CHANGE_PATH, &["GET", "HEAD"]),
    ("/api/v1/human/admin/memberships", &["GET", "HEAD"]),
    (HUMAN_MEMBERSHIP_CHANGE_PATH, &["POST"]),
    ("/api/v1/human/admin/quota", &["GET", "HEAD"]),
    ("/api/v1/human/admin/usage", &["GET", "HEAD"]),
    ("/api/v1/human/brokers", &["GET", "HEAD"]),
    ("/api/v1/human/events", &["GET", "HEAD"]),
    ("/api/v1/human/events/recent", &["GET", "HEAD"]),
    (HUMAN_EVENT_DETAIL_PATH, &["GET", "HEAD"]),
    ("/api/v1/human/export", &["GET", "HEAD"]),
    ("/api/v1/human/federation/workers", &["GET", "HEAD"]),
    ("/api/v1/human/identity", &["GET", "HEAD"]),
    ("/api/v1/human/legacy/sessions/confirm", &["POST"]),
    ("/api/v1/human/legacy/sessions/prepare", &["POST"]),
    (HUMAN_OWNED_GRANT_CHANGE_PATH, &["POST"]),
    (HUMAN_OWNED_MEMBERSHIP_CHANGE_PATH, &["POST"]),
    ("/api/v1/human/owned/brokers", &["GET", "HEAD"]),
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
        &["GET"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}",
        &["GET"],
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
        &["GET", "POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/settlements",
        &["POST"],
    ),
    (
        "/api/v1/owned/brokers/kubernetes/session-reservations/{id}/terminals",
        &["POST"],
    ),
    ("/api/v1/owned/brokers/launch-inbox", &["POST"]),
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
    ("/healthz", &["GET", "HEAD", "HEAD"]),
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
    let template = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str());
    let known =
        template.and_then(|template| REGISTERED_ROUTES.iter().find(|(path, _)| *path == template));
    if !known.is_some_and(|(_, methods)| methods.contains(&request.method().as_str())) {
        return next.run(request).await;
    }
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
    if template == Some(HUMAN_OWNED_GRANT_CHANGE_PATH) && request.method() == "POST" {
        if request.uri().query().is_some() {
            return human::invalid_grant_request().into_response();
        }
        return next.run(request).await;
    }
    let path = request.uri().path();
    let allowed = (["/healthz", "/api/v1/status"].contains(&path)
        && (request.method() == "GET" || request.method() == "HEAD"))
        || super::control_transport::owned_protocol_request(&request)
        || super::control_transport::owned_broker_request(&request)
        || super::control_transport::owned_kubernetes_session_request(&request)
        || super::control_transport::owned_execution_request(&request)
        || super::control_transport::owned_policy_request(&request)
        || super::control_transport::owned_policy_inspection_request(&request)
        || request.method() == "GET"
            && matches!(path, "/api/integrity" | "/api/v1/integrity")
            && request.uri().query().is_none()
            && owned
                .sources
                .iter()
                .any(|source| source.descriptor().required_format == 15)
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
            && request.uri().query().is_none()
            && ((request.method() == "GET" && path == "/auth/oidc/cli-profile")
                || (request.method() == "POST" && path == "/auth/oidc/native-intent"));
    if allowed {
        next.run(request).await
    } else {
        unavailable().into_response()
    }
}
