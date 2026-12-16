//! Confirmed STOP metadata and restricted cancellation capabilities. The reader
//! is read-only; StopJournal can append only CancelRequested through the shared
//! publisher. Neither opens credential blobs or constructs a business job,
//! fresh-start permission, credential handoff or enforcer registration.
use super::*;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
use crate::control::MutationReceiptV1;
use crate::{
    broker::{
        checkpoint::SupervisionOperationV1, lifecycle::LocalCommandRequestV1,
        retirement_checkpoint::Full3RegistrationBindingV1,
    },
    control::{
        ArmReceiptV1, ArmSubjectV1, ArmV1, ArmedStartClaimV1, MutationResultV1, RuntimeStatusV1,
        WorkerStateV1, WorkerTransitionV1, WorkerV1,
    },
    runtime::{OwnedContainerSnapshot, RuntimeAuthority},
};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
#[cfg(all(test, unix))]
#[path = "recovery_retirement_tests.rs"]
mod retirement_owner_tests;

pub struct StopRecoveryReaderV1 {
    scope: JournalScopeV1,
    scope_hash: String,
    namespace: Directory,
    directory: Directory,
    jobs: Directory,
    lock: PrivateFile,
    exclusions: FsExclusions,
    limits: JournalLimitsV1,
    control: ControlSecrets,
    synchronize_reads: bool,
}

/// A post-ACK diagnostic borrows the confirmed reader and its lock. It cannot
/// publish or confirm a STOP. Check its cooperative budget between reads.
struct RecoveryRead<'a> {
    reader: &'a StopRecoveryReaderV1,
    proceed: Option<&'a dyn Fn() -> bool>,
}

impl std::ops::Deref for RecoveryRead<'_> {
    type Target = StopRecoveryReaderV1;
    fn deref(&self) -> &Self::Target {
        self.reader
    }
}

impl RecoveryRead<'_> {
    fn check_budget(&self) -> JournalResult<()> {
        if self.proceed.is_some_and(|proceed| !proceed()) {
            return Err(JournalError::Interrupted);
        }
        Ok(())
    }

    fn synchronize(&self) -> bool {
        self.proceed.is_none() && self.reader.synchronize_reads
    }
}
/// Retains the existing exclusive lease while stop targets are restored. One
/// profile actor can then inherit that same FD before this report is dropped;
/// admission never releases and reacquires the lease or grants a fresh start.
pub struct StopRecoveryReportV1 {
    reader: Arc<StopRecoveryReaderV1>,
    jobs: Vec<RecoveredJobV1>,
    issues: Vec<StopRecoveryIssueV1>,
    incomplete: bool,
    issues_truncated: bool,
    observed_jobs: HashSet<Uuid>,
    rejected_floors: HashMap<Uuid, String>,
    actor_claimed: AtomicBool,
    retained_core: OnceLock<Arc<Inner>>,
}
pub struct RecoveredJobV1 {
    operation_id: Uuid,
    head: RevisionRefV1,
    managed_workspace: bool,
    cancel_command_ids: Vec<Uuid>,
    stops: Vec<RecoveredStopV1>,
    chain: Vec<RevisionRefV1>,
    command_receipts: HashMap<Uuid, LocalCommandReceiptV1>,
    outbox_receipts: HashMap<(Uuid, Option<i64>), OutboxReceiptV1>,
    cancel_boundaries: HashMap<Uuid, usize>,
    pending_arms: usize,
    settled_for_fresh_genesis: bool,
    metadata: Option<Box<StopMetadata>>,
    retirements: Vec<crate::broker::retirement_checkpoint::RetirementEntryV1>,
}
struct StopMetadata {
    intent: ExecutionIntentV1,
    binding: BindingManifestV1,
    launch_binding: Option<DockerLaunchProfileBindingV1>,
    checkpoint: LoadedCheckpoint,
    legacy_managed_seen: bool,
    last_cancel_operations: Option<usize>,
}
pub struct RecoveredStopV1 {
    arm: ArmV1,
    receipt: ArmReceiptV1,
    authority: RuntimeAuthority,
    owned: OwnedContainerSnapshot,
    cancel_after_arm: Option<Uuid>,
    birth_index: usize,
    full3_binding: Option<crate::broker::retirement_checkpoint::Full3RegistrationBindingV1>,
    retirement: Option<crate::broker::retirement_checkpoint::RetirementEntryV1>,
    observed_terminal: bool,
}

/// Verified V5 facts from the startup reader or a retained STOP projection. The claim
/// was acknowledged before STOP and the same running attempt is still recorded.
/// This evidence can corroborate a terminal observation. It grants no authority
/// to publish completion or release the worker's allocation.
pub(in crate::broker) struct Full3WorkerTerminalEvidenceV1 {
    source: Full3TerminalSource,
    operation: Uuid,
    head: RevisionRefV1,
    directory: Directory,
    head_pointer: PrivateFile,
    target: RecoveredStopV1,
    binding: Full3RegistrationBindingV1,
    stop: LocalCommandReceiptV1,
    worker: WorkerV1,
}

enum Full3TerminalSource {
    Startup(Arc<StopRecoveryReportV1>),
    DeliveredCancel {
        // Only the adopted projection may keep the STOP writer's lease alive.
        owner: std::sync::Weak<CancelStopProjectionV1>,
        generation: u64,
        scope: JournalScopeV1,
    },
}

/// Facts at a confirmed V5 head. The native START outcome is still unknown.
pub(in crate::broker) struct Full3StartReconciliationV1 {
    pub arm_id: Uuid,
    pub claim_operation_id: Uuid,
    pub stop_command_id: Uuid,
    pub worker_state: Full3StartWorkerStateV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::broker) enum Full3StartWorkerStateV1 {
    StartIssued,
    Running,
}

struct RecoveredFull3WorkerClaim {
    directory: Directory,
    head_pointer: PrivateFile,
    target: RecoveredStopV1,
    binding: Full3RegistrationBindingV1,
    stop: LocalCommandReceiptV1,
    worker: WorkerV1,
    reconciliation_state: Option<Full3StartWorkerStateV1>,
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    claim: ArmedStartClaimV1,
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    claim_receipt: MutationReceiptV1,
}

#[derive(Clone, Copy)]
enum Full3ClaimRead {
    StartStatus,
    Terminal,
}

impl Full3ClaimRead {
    fn stop_receipts(
        self,
        prefix: &ConfirmedCancelPrefixV1,
        expected_last: Uuid,
    ) -> JournalResult<(&LocalCommandReceiptV1, &LocalCommandReceiptV1)> {
        let first = prefix.receipts().first().ok_or(JournalError::Conflict)?;
        let last = prefix
            .receipts()
            .last()
            .filter(|receipt| receipt.command_id() == expected_last)
            .ok_or(JournalError::Conflict)?;
        let correlation = match self {
            Self::StartStatus => first,
            Self::Terminal => last,
        };
        Ok((first, correlation))
    }
}

#[cfg(test)]
#[test]
fn full3_start_and_terminal_bound_the_claim_by_the_first_applicable_stop() {
    let receipt = |id, revision| LocalCommandReceiptV1 {
        command_id: Uuid::from_u128(id),
        input_hash: format!("{id:064x}"),
        head: RevisionRefV1::new(revision, &format!("{revision:064x}")).unwrap(),
    };
    let first = receipt(20, 3);
    let last = receipt(10, 5);
    let prefix = ConfirmedCancelPrefixV1 {
        head: last.head().clone(),
        receipts: vec![first.clone(), last.clone()],
    };
    for (read, correlation) in [
        (Full3ClaimRead::StartStatus, &first),
        (Full3ClaimRead::Terminal, &last),
    ] {
        let (claim_stop, returned_stop) = read.stop_receipts(&prefix, last.command_id()).unwrap();
        assert_eq!(claim_stop.command_id(), first.command_id());
        assert_eq!(claim_stop.head(), first.head());
        assert_eq!(returned_stop.command_id(), correlation.command_id());
        assert_eq!(returned_stop.head(), correlation.head());
    }
    assert!(matches!(
        Full3ClaimRead::Terminal.stop_receipts(&prefix, first.command_id()),
        Err(JournalError::Conflict)
    ));
}

impl Full3WorkerTerminalEvidenceV1 {
    fn from_running(
        source: Full3TerminalSource,
        operation: Uuid,
        head: &RevisionRefV1,
        recovered: RecoveredFull3WorkerClaim,
    ) -> JournalResult<Self> {
        if recovered.reconciliation_state != Some(Full3StartWorkerStateV1::Running) {
            return Err(JournalError::Interrupted);
        }
        let evidence = Self {
            source,
            operation,
            head: head.clone(),
            directory: recovered.directory,
            head_pointer: recovered.head_pointer,
            target: recovered.target,
            binding: recovered.binding,
            stop: recovered.stop,
            worker: recovered.worker,
        };
        evidence.revalidate()?;
        Ok(evidence)
    }

    pub(in crate::broker) fn scope(&self) -> &JournalScopeV1 {
        match &self.source {
            Full3TerminalSource::Startup(report) => report.scope(),
            Full3TerminalSource::DeliveredCancel { scope, .. } => scope,
        }
    }

    pub(in crate::broker) fn operation_id(&self) -> Uuid {
        self.operation
    }

    pub(in crate::broker) fn head(&self) -> &RevisionRefV1 {
        &self.head
    }

    pub(in crate::broker) fn arm(&self) -> &ArmV1 {
        self.target.arm()
    }

    pub(in crate::broker) fn arm_receipt(&self) -> &ArmReceiptV1 {
        self.target.receipt()
    }

    pub(in crate::broker) fn authority(&self) -> &RuntimeAuthority {
        self.target.authority()
    }

    pub(in crate::broker) fn owned(&self) -> &OwnedContainerSnapshot {
        self.target.owned()
    }

    pub(in crate::broker) fn binding(&self) -> &Full3RegistrationBindingV1 {
        &self.binding
    }

    pub(in crate::broker) fn cancel_receipt(&self) -> &LocalCommandReceiptV1 {
        &self.stop
    }

    pub(in crate::broker) fn worker(&self) -> &WorkerV1 {
        &self.worker
    }

    pub(in crate::broker) fn belongs_to(&self, report: &Arc<StopRecoveryReportV1>) -> bool {
        matches!(&self.source, Full3TerminalSource::Startup(owner) if Arc::ptr_eq(owner, report))
    }

    pub(in crate::broker) fn belongs_to_cancel(
        &self,
        projection: &Arc<CancelStopProjectionV1>,
        generation: u64,
    ) -> bool {
        matches!(&self.source, Full3TerminalSource::DeliveredCancel { owner, generation: captured, .. }
            if owner.ptr_eq(&Arc::downgrade(projection)) && *captured == generation)
    }

    pub(in crate::broker) fn revalidate(&self) -> JournalResult<()> {
        match &self.source {
            Full3TerminalSource::Startup(report) => {
                report.revalidate_full3_observation_lease()?;
                fscheck(self.directory.revalidate())?;
                report.revalidate_full3_observation_lease()
            }
            Full3TerminalSource::DeliveredCancel { owner, .. } => {
                let projection = owner.upgrade().ok_or(JournalError::Interrupted)?;
                let read = projection.confirmed_diagnostic(&|| true);
                read.check_shared()?;
                fscheck(self.directory.revalidate())?;
                // The STOP writer remains live. A later journal publication replaces
                // this exact current.json and makes the sampled head ineligible.
                fscheck(self.head_pointer.persistent_revalidate())?;
                read.check_shared()
            }
        }
    }
}

/// A verified, immutable cancellation prefix that shares the lock FD of the
/// existing writer or startup reader.
/// No business job, credential bytes or start capability can be obtained here.
pub struct CancelStopProjectionV1 {
    reader: Arc<StopRecoveryReaderV1>,
    operation_id: Uuid,
    command_id: Uuid,
    receipt: LocalCommandReceiptV1,
    /// The recorded origin of this cancellation, absent for a historical one.
    origin: Option<crate::broker::lifecycle::CancelOriginV1>,
    stops: Vec<RecoveredStopV1>,
    cancel_prefixes: Vec<ConfirmedCancelPrefixV1>,
    incomplete: bool,
}

/// Metadata attested by the existing reader's verified revision chain. This
/// type has no deserializer or caller constructor and grants no new mutation.
#[derive(Clone)]
pub(crate) struct ConfirmedCancelPrefixV1 {
    head: RevisionRefV1,
    receipts: Vec<LocalCommandReceiptV1>,
}
impl ConfirmedCancelPrefixV1 {
    pub(crate) fn head(&self) -> &RevisionRefV1 {
        &self.head
    }
    pub(crate) fn receipts(&self) -> &[LocalCommandReceiptV1] {
        &self.receipts
    }
}

/// An existing profile's metadata-only cancellation capability. No API can
/// obtain a business journal, credential source, or fresh-start permission.
#[derive(Clone)]
pub struct StopJournal {
    core: Arc<Inner>,
    scope_incomplete: bool,
}
pub struct StopJobSnapshotV1 {
    // Original retained producer, not reconstructed from scope or contents.
    origin: Arc<Inner>,
    reader: StopRecoveryReaderV1,
    operation_id: Uuid,
    head: RevisionRefV1,
    ancestry: Vec<RevisionRefV1>,
    cancel_receipts: Vec<LocalCommandReceiptV1>,
    stops: Vec<RecoveredStopV1>,
    pending_arms: usize,
    incomplete: bool,
    retirements: Vec<crate::broker::retirement_checkpoint::RetirementEntryV1>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopRecoveryPhaseV1 {
    Inventory,
    SharedScope,
    Job,
}
pub struct StopRecoveryIssueV1 {
    operation_id: Option<Uuid>,
    phase: StopRecoveryPhaseV1,
    error: JournalError,
}
macro_rules! opaque {
    ($($kind:ty),+ $(,)?) => {$(impl fmt::Debug for $kind {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(concat!(stringify!($kind), "(<private>)"))
        }
    })+};
}
opaque!(
    StopRecoveryReaderV1,
    StopRecoveryReportV1,
    RecoveredJobV1,
    RecoveredStopV1,
    StopRecoveryIssueV1,
    CancelStopProjectionV1,
    StopJournal,
    StopJobSnapshotV1
);

pub(in crate::broker) mod cold_audit;
pub mod inventory;

impl StopJobSnapshotV1 {
    pub(crate) fn retirements(&self) -> &[crate::broker::retirement_checkpoint::RetirementEntryV1] {
        &self.retirements
    }
    pub fn scope(&self) -> &JournalScopeV1 {
        &self.reader.scope
    }
    pub fn operation_id(&self) -> Uuid {
        self.operation_id
    }
    pub fn head(&self) -> &RevisionRefV1 {
        &self.head
    }
    pub fn cancel_receipts(&self) -> &[LocalCommandReceiptV1] {
        &self.cancel_receipts
    }
    pub fn stops(&self) -> &[RecoveredStopV1] {
        &self.stops
    }
    pub fn pending_arms(&self) -> usize {
        self.pending_arms
    }
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
    pub(crate) fn confirms_ancestor(&self, revision: u64, hash: &str) -> bool {
        self.ancestry
            .iter()
            .any(|entry| entry.revision() == revision && entry.hash() == hash)
    }
    pub(crate) fn revalidate(&self) -> JournalResult<()> {
        self.reader.check_shared()
    }

    pub(in crate::broker) fn full3_start_reconciliation(
        &self,
    ) -> JournalResult<Option<Full3StartReconciliationV1>> {
        self.revalidate()?;
        if self.incomplete {
            return Ok(None);
        }
        let mut workers = self
            .stops()
            .iter()
            .filter(|target| matches!(&target.arm().subject, ArmSubjectV1::Worker));
        let Some(worker) = workers.next() else {
            return Ok(None);
        };
        if workers.next().is_some() {
            return Err(JournalError::Conflict);
        }
        let (Some(command), Some(binding), None) = (
            worker.cancel_after_arm(),
            worker.full3_registration_binding(),
            worker.retirement(),
        ) else {
            return Ok(None);
        };
        let recovered = self.reader.ordinary().read_full3_worker_claim_before_stop(
            self.operation_id,
            &self.head,
            command,
            binding,
            Full3ClaimRead::StartStatus,
        )?;
        self.revalidate()?;
        let Some(recovered) = recovered else {
            return Ok(None);
        };
        let Some(worker_state) = recovered.reconciliation_state else {
            return Ok(None);
        };
        let claim_operation_id = recovered
            .worker
            .attempt
            .start_operation_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(JournalError::Corrupt)?;
        Ok(Some(Full3StartReconciliationV1 {
            arm_id: recovered.binding.arm_id(),
            claim_operation_id,
            stop_command_id: recovered.stop.command_id(),
            worker_state,
        }))
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn full3_start_reconciliation_for_test(
        &mut self,
        replace_binding: Option<Full3RegistrationBindingV1>,
    ) -> JournalResult<Option<(Uuid, Uuid, Uuid, WorkerStateV1)>> {
        if let Some(binding) = replace_binding {
            let worker = self
                .stops
                .iter_mut()
                .find(|target| matches!(&target.arm().subject, ArmSubjectV1::Worker))
                .ok_or(JournalError::Interrupted)?;
            worker.full3_binding = Some(binding);
        }
        Ok(self.full3_start_reconciliation()?.map(|facts| {
            let state = match facts.worker_state {
                Full3StartWorkerStateV1::StartIssued => WorkerStateV1::StartIssued,
                Full3StartWorkerStateV1::Running => WorkerStateV1::Running,
            };
            (
                facts.arm_id,
                facts.claim_operation_id,
                facts.stop_command_id,
                state,
            )
        }))
    }
}

impl CancelStopProjectionV1 {
    fn confirmed_diagnostic<'a>(&'a self, proceed: &'a dyn Fn() -> bool) -> RecoveryRead<'a> {
        RecoveryRead {
            reader: &self.reader,
            proceed: Some(proceed),
        }
    }

    pub(in crate::broker) fn full3_worker_terminal_evidence(
        self: &Arc<Self>,
        generation: u64,
        proceed: &dyn Fn() -> bool,
    ) -> JournalResult<Full3WorkerTerminalEvidenceV1> {
        let read = self.confirmed_diagnostic(proceed);
        read.check_shared()?;
        if self.incomplete() || generation == u64::MAX {
            return Err(JournalError::Interrupted);
        }
        let mut workers = self
            .stops
            .iter()
            .enumerate()
            .filter(|(_, stop)| matches!(&stop.arm().subject, ArmSubjectV1::Worker));
        let (index, stop) = workers.next().ok_or(JournalError::Interrupted)?;
        if workers.next().is_some() {
            return Err(JournalError::Conflict);
        }
        let binding = stop
            .full3_registration_binding()
            .ok_or(JournalError::Interrupted)?;
        let prefix = self
            .cancel_prefix_for_stop(index)
            .ok_or(JournalError::Corrupt)?;
        let (_, last) = Full3ClaimRead::Terminal.stop_receipts(prefix, self.command_id())?;
        if last.head() != self.receipt().head() || last.input_hash() != self.receipt().input_hash()
        {
            return Err(JournalError::Conflict);
        }
        let recovered = read
            .read_full3_worker_claim_before_stop(
                self.operation_id(),
                prefix.head(),
                self.command_id(),
                binding,
                Full3ClaimRead::Terminal,
            )?
            .ok_or(JournalError::Interrupted)?;
        Full3WorkerTerminalEvidenceV1::from_running(
            Full3TerminalSource::DeliveredCancel {
                owner: Arc::downgrade(self),
                generation,
                scope: self.scope().clone(),
            },
            self.operation_id(),
            prefix.head(),
            recovered,
        )
    }

    pub(crate) fn cancel_prefix_for_stop(&self, index: usize) -> Option<&ConfirmedCancelPrefixV1> {
        self.cancel_prefixes.get(index)
    }
    pub(crate) fn revalidate(&self) -> JournalResult<()> {
        self.reader.check_shared()
    }
    pub fn scope(&self) -> &JournalScopeV1 {
        &self.reader.scope
    }
    pub fn operation_id(&self) -> Uuid {
        self.operation_id
    }
    pub fn command_id(&self) -> Uuid {
        self.command_id
    }
    pub fn receipt(&self) -> &LocalCommandReceiptV1 {
        &self.receipt
    }
    pub fn origin(&self) -> Option<&crate::broker::lifecycle::CancelOriginV1> {
        self.origin.as_ref()
    }
    pub fn stops(&self) -> &[RecoveredStopV1] {
        &self.stops
    }
    /// Job or retained profile coverage could not be proved complete. Known
    /// targets remain usable even when unrelated metadata is unavailable.
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
}

impl Journal {
    pub(crate) fn matches_recovery_origin(&self, snapshot: &StopJobSnapshotV1) -> bool {
        Arc::ptr_eq(&self.0, &snapshot.origin)
    }

    /// Read STOP-only facts on the writer's bounded FS thread. In contrast to
    /// load/status/command_receipt, this never opens the credential blob.
    pub fn cancel_stop_projection(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<Option<CancelStopProjectionV1>> {
        StopJournal::from_full(self).cancel_stop_projection(operation_id, command_id)
    }
}

type StopRead = (StopRecoveryReaderV1, RecoveredJobV1, bool);

// Recovery bounds the control records it actually reads independently of blob
// metadata. A broken blob cannot revoke a proven STOP projection. Its observed
// bytes still diagnose the physical budget; overflow is unknown, never zero.
// Mutation uses stop_budget_usage's unchanged strict accounting, not this data.
struct RecoveryBlobBytes {
    scope: Option<u64>,
    job: Option<u64>,
}
impl Default for RecoveryBlobBytes {
    fn default() -> Self {
        Self {
            scope: Some(0),
            job: Some(0),
        }
    }
}
impl RecoveryBlobBytes {
    fn next_job(&mut self) {
        self.job = Some(0);
    }
    fn observe(&mut self, bytes: u64) {
        self.scope = self.scope.and_then(|total| total.checked_add(bytes));
        self.job = self.job.and_then(|total| total.checked_add(bytes));
    }
    fn exceeds_or_unknown(&self, records: &Usage, limits: &JournalLimitsV1) -> bool {
        self.scope
            .and_then(|bytes| records.bytes.checked_add(bytes))
            .is_none_or(|bytes| bytes > limits.scope_bytes)
            || self
                .job
                .and_then(|bytes| records.job_bytes.checked_add(bytes))
                .is_none_or(|bytes| bytes > limits.job_bytes)
    }
}

impl StopJournal {
    pub(crate) fn from_full(journal: &Journal) -> Self {
        Self {
            core: Arc::clone(&journal.0),
            scope_incomplete: false,
        }
    }
    pub fn scope(&self) -> &JournalScopeV1 {
        &self.core.scope
    }

    fn read_locked(
        &self,
        operation_id: Uuid,
        writer: &mut Writer,
    ) -> JournalResult<Option<StopRead>> {
        let result = self.read_locked_inner(operation_id, writer);
        if result.is_err() {
            writer.verified_prefix = None;
        }
        super::note_status_read_failure(&self.core, &result);
        result
    }
    fn read_locked_inner(
        &self,
        operation_id: Uuid,
        writer: &mut Writer,
    ) -> JournalResult<Option<StopRead>> {
        if operation_id.is_nil() {
            return Err(JournalError::InvalidInput);
        }
        let reader = StopRecoveryReaderV1::from_core(&self.core)?;
        if fscheck(
            self.core
                .jobs
                .persistent_child(&operation_id.to_string(), false),
        )?
        .is_none()
        {
            return if writer.observed_jobs.contains(&operation_id)
                || writer.floors.contains_key(&operation_id)
                || writer.rejected_floors.contains_key(&operation_id)
            {
                Err(JournalError::Conflict)
            } else {
                Ok(None)
            };
        }
        if !writer.observed_jobs.contains(&operation_id)
            && writer.observed_jobs.len() >= self.core.limits.jobs as usize
        {
            return Err(JournalError::LimitExceeded);
        }
        // Existence itself is observed even when the accepted prefix is later
        // found interrupted. A subsequent disappearance cannot become Absent.
        writer.observed_jobs.insert(operation_id);
        let previous_prefix = writer.verified_prefix.take();
        let (recovered, rejected_hash, partial, updated_prefix) = reader.read_job_with_prefix(
            operation_id,
            &mut Usage::default(),
            &mut RecoveryBlobBytes::default(),
            previous_prefix,
        )?;
        writer.verified_prefix = updated_prefix;
        if writer
            .rejected_floors
            .get(&operation_id)
            .is_some_and(|old| Some(old) != rejected_hash.as_ref())
            || writer.floors.contains_key(&operation_id) && rejected_hash.is_some()
        {
            return Err(JournalError::Conflict);
        }
        if let Some(hash) = rejected_hash {
            writer.rejected_floors.insert(operation_id, hash);
            return Err(JournalError::Interrupted);
        }
        let Some(recovered) = recovered else {
            return Err(if writer.floors.contains_key(&operation_id) {
                JournalError::Conflict
            } else if writer
                .tickets
                .get(&operation_id)
                .and_then(std::sync::Weak::upgrade)
                .is_some()
            {
                // A live in-process reservation has not written rev-0 yet; it
                // is in flight, not an interrupted crash, and must not taint
                // status observation.
                JournalError::Busy
            } else {
                JournalError::Interrupted
            });
        };
        if writer.rejected_floors.contains_key(&operation_id) {
            return Err(JournalError::Conflict);
        }
        if let Some(floor) = writer.floors.get(&operation_id) {
            let index = usize::try_from(floor.revision).map_err(|_| JournalError::Corrupt)?;
            if recovered.chain.get(index) != Some(floor) {
                return Err(JournalError::Conflict);
            }
        }
        // Scope inventory is diagnostic here, never a reason to discard a
        // selected job's proven stops. Mutation separately requires exact usage.
        let scope_partial =
            reader
                .inventory_scopes(&mut Usage::default())
                .map_or(true, |(entries, partial)| {
                    partial
                        || entries.iter().any(|entry| {
                            !entry.directory
                                || Uuid::parse_str(&entry.name)
                                    .map_or(true, |id| id.is_nil() || id.to_string() != entry.name)
                        })
                });
        if scope_partial
            || self.scope_incomplete
            || self.core.budget_incomplete.load(Ordering::SeqCst)
        {
            self.core
                .status_observation_failed
                .store(true, Ordering::SeqCst);
        }
        reader.check_shared()?;
        writer.floors.insert(operation_id, recovered.head.clone());
        writer.observed_jobs.insert(operation_id);
        Ok(Some((
            reader,
            recovered,
            partial
                || scope_partial
                || self.scope_incomplete
                || self.core.budget_incomplete.load(Ordering::SeqCst),
        )))
    }

    pub fn cancel_stop_projection(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<Option<CancelStopProjectionV1>> {
        if command_id.is_nil() {
            return Err(JournalError::InvalidInput);
        }
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        let Some((reader, recovered, incomplete)) = self.read_locked(operation_id, &mut writer)?
        else {
            return Ok(None);
        };
        project_cancel(Arc::new(reader), recovered, incomplete, command_id)
    }

    pub fn recovery_status(&self, operation_id: Uuid) -> JournalResult<Option<StopJobSnapshotV1>> {
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        let Some((reader, recovered, incomplete)) = self.read_locked(operation_id, &mut writer)?
        else {
            return Ok(None);
        };
        let cancel_receipts = recovered
            .cancel_command_ids
            .iter()
            .map(|id| {
                recovered
                    .command_receipts
                    .get(id)
                    .cloned()
                    .ok_or(JournalError::Corrupt)
            })
            .collect::<JournalResult<Vec<_>>>()?;
        Ok(Some(StopJobSnapshotV1 {
            origin: Arc::clone(&self.core),
            reader,
            operation_id,
            retirements: recovered.retirements,
            head: recovered.head,
            ancestry: recovered.chain,
            cancel_receipts,
            stops: recovered.stops,
            pending_arms: recovered.pending_arms,
            incomplete,
        }))
    }

    pub fn append_cancel(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
    ) -> JournalResult<CancelStopProjectionV1> {
        self.append_cancel_from(operation_id, command_id, None)
    }

    /// The same durable cancellation, recording the origin its path
    /// establishes; `None` keeps the historical record without an origin.
    pub fn append_cancel_from(
        &self,
        operation_id: Uuid,
        command_id: Uuid,
        origin: Option<crate::broker::lifecycle::CancelOriginV1>,
    ) -> JournalResult<CancelStopProjectionV1> {
        if command_id.is_nil() {
            return Err(JournalError::InvalidInput);
        }
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        let (reader, recovered, incomplete) = self
            .read_locked(operation_id, &mut writer)?
            .ok_or(JournalError::InvalidInput)?;
        if recovered.command_receipts.contains_key(&command_id) {
            let result = project_cancel(Arc::new(reader), recovered, incomplete, command_id)?
                .ok_or(JournalError::Conflict)?;
            // A replay repeats the recorded cancellation exactly, its origin
            // included: the same command under another origin, or with none,
            // is a conflict, so a local cancellation is never replayed as a
            // human STOP (decision D4 of 29 November 2026).
            if result.origin() != origin.as_ref() {
                return Err(JournalError::Conflict);
            }
            #[cfg(test)]
            stop_before_ack()?;
            return Ok(result);
        }
        let metadata = recovered.metadata.as_ref().ok_or(JournalError::Corrupt)?;
        let id = command_id.to_string();
        if metadata.checkpoint.retirement().is_some_and(|cp| cp.retirements().iter().any(|entry| *entry.request().identity().retirement_id() == command_id || entry.request().intention_event_id() == command_id || entry.request().final_event_id() == command_id))
            || metadata.checkpoint.outbox().is_some_and(|cp| cp.events().iter().any(|event| event.event_id() == command_id))
            || metadata.checkpoint.supervised().is_some_and(|cp| cp.supervision().operations().iter().any(|op| {
                matches!(op, SupervisionOperationV1::Export { request, .. } if request.operation_id == id)
            }))
        { return Err(JournalError::Conflict); }
        let command = crate::broker::lifecycle::LocalCommandV1::cancel(
            operation_id,
            &metadata
                .intent
                .intent_hash()
                .map_err(|_| JournalError::Corrupt)?,
            command_id,
            origin,
        )?;
        let mut commands = metadata
            .checkpoint
            .lifecycle()
            .map_or_else(Vec::new, |cp| cp.commands().to_vec());
        commands.push(command);
        let broker = metadata.checkpoint.supervised().cloned().map_or_else(
            || {
                BrokerCheckpointV2::new(
                    metadata.checkpoint.runner().clone(),
                    crate::broker::checkpoint::SupervisionCheckpointV1::new(
                        self.core.scope.control_namespace_uuid(),
                        Vec::new(),
                        Vec::new(),
                    )?,
                )
            },
            Ok,
        )?;
        let lifecycle = BrokerCheckpointV3::new(broker, commands)?;
        let next = if let Some(cp) = metadata.checkpoint.retirement() {
            LoadedCheckpoint::v5(cp.with_outbox(BrokerCheckpointV4::new(
                lifecycle,
                cp.outbox().events().to_vec(),
            )?)?)
        } else {
            match metadata.checkpoint.outbox() {
                Some(cp) => {
                    LoadedCheckpoint::v4(BrokerCheckpointV4::new(lifecycle, cp.events().to_vec())?)
                }
                None => LoadedCheckpoint::v3(lifecycle),
            }
        };
        // The only mutable field is the appended Cancel. Canonical inner data
        // comparisons make this restriction explicit, including opaque events.
        if canonical(metadata.checkpoint.runner())? != canonical(next.runner())? {
            return Err(JournalError::Conflict);
        }
        if let Some(cp) = metadata.checkpoint.supervised()
            && canonical(cp)? != canonical(next.supervised().ok_or(JournalError::Corrupt)?)?
        {
            return Err(JournalError::Conflict);
        }
        if let Some(cp) = metadata.checkpoint.outbox()
            && canonical(&cp.events())?
                != canonical(&next.outbox().ok_or(JournalError::Corrupt)?.events())?
        {
            return Err(JournalError::Conflict);
        }
        confirmed::context_checkpoint_with_launch(
            &self.core.scope,
            &self.core.control,
            &next,
            &metadata.intent,
            &metadata.binding,
            metadata.launch_binding.as_ref(),
        )?;
        confirmed::check_transition(
            &metadata.checkpoint,
            &next,
            metadata.legacy_managed_seen,
            metadata.last_cancel_operations,
        )?;
        let intent_hash = metadata
            .intent
            .intent_hash()
            .map_err(|_| JournalError::Corrupt)?;
        let (bytes, head) = encode_checkpoint(
            &self.core,
            operation_id,
            &intent_hash,
            &recovered.head,
            &next,
        )?;
        let usage = stop_budget_usage(&self.core, operation_id)?;
        reader.check_shared()?;
        publish_revision(
            &self.core,
            operation_id,
            &intent_hash,
            &recovered.head,
            &head,
            &bytes,
            PublicationResources {
                usage,
                budget: retirement::PublicationBudget::Cancel,
                writer: &mut writer,
            },
        )?;
        writer.floors.insert(operation_id, head.clone());
        writer.observed_jobs.insert(operation_id);
        let (reader, confirmed, incomplete) = self
            .read_locked(operation_id, &mut writer)?
            .ok_or(JournalError::Corrupt)?;
        if confirmed.head != head {
            return Err(JournalError::Corrupt);
        }
        let result = project_cancel(Arc::new(reader), confirmed, incomplete, command_id)?
            .ok_or(JournalError::Corrupt)?;
        #[cfg(test)]
        stop_before_ack()?;
        Ok(result)
    }
}

impl StopJournal {
    pub(crate) fn finalize_retirement(
        &self,
        verified: &crate::broker::enforcer::retirement::VerifiedRetirementReceipt,
    ) -> Result<CheckpointReceiptV1, super::retirement::RetirementMutationError> {
        let identity = verified.identity().clone();
        let operation = *identity.job_operation_id();
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        if writer.cold_audit.upgrade().is_some() {
            return Err(super::retirement::RetirementMutationError::ColdReserved);
        }
        let (reader, recovered, _) = self
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::InvalidInput)?;
        let metadata = recovered.metadata.as_ref().ok_or(JournalError::Corrupt)?;
        let current = metadata
            .checkpoint
            .retirement()
            .ok_or(JournalError::Conflict)?;
        let next = crate::broker::journal::retirement::finalized_checkpoint(
            current,
            &metadata.intent,
            &identity,
            verified.receipt().clone(),
            verified.head().clone(),
            verified.accepted().clone(),
        )?;
        if canonical(current)? == canonical(&next)? {
            return Ok(CheckpointReceiptV1 {
                operation_id: operation,
                head: recovered.head,
            });
        }
        let publication =
            retirement::PublicationBudget::retirement_final(operation, current, &next, verified)?;
        let next = LoadedCheckpoint::v5(next);
        confirmed::context_checkpoint_with_launch(
            &self.core.scope,
            &self.core.control,
            &next,
            &metadata.intent,
            &metadata.binding,
            metadata.launch_binding.as_ref(),
        )?;
        confirmed::check_transition(
            &metadata.checkpoint,
            &next,
            metadata.legacy_managed_seen,
            metadata.last_cancel_operations,
        )?;
        let intent_hash = metadata
            .intent
            .intent_hash()
            .map_err(|_| JournalError::Corrupt)?;
        let (bytes, head) =
            encode_checkpoint(&self.core, operation, &intent_hash, &recovered.head, &next)?;
        let usage = stop_budget_usage(&self.core, operation)?;
        reader.check_shared()?;
        publish_revision(
            &self.core,
            operation,
            &intent_hash,
            &recovered.head,
            &head,
            &bytes,
            PublicationResources {
                usage,
                budget: publication,
                writer: &mut writer,
            },
        )?;
        writer.floors.insert(operation, head.clone());
        writer.observed_jobs.insert(operation);
        let (_, confirmed, _) = self
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::Corrupt)?;
        if confirmed.head != head {
            return Err(JournalError::Corrupt.into());
        }
        #[cfg(test)]
        stop_before_ack()?;
        Ok(CheckpointReceiptV1 {
            operation_id: operation,
            head,
        })
    }
}

impl StopJournal {
    pub(crate) fn pending_retirement_events(
        &self,
        operation: Uuid,
    ) -> JournalResult<Vec<crate::broker::outbox::OutboxEventV1>> {
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        let (_, recovered, _) = match self.read_locked(operation, &mut writer) {
            Ok(Some(read)) => read,
            Ok(None) | Err(JournalError::Busy) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let metadata = recovered.metadata.as_ref().ok_or(JournalError::Conflict)?;
        let Some(checkpoint) = metadata.checkpoint.retirement() else {
            // A confirmed V1–V4 checkpoint cannot own retirement events.
            return Ok(Vec::new());
        };
        Ok(checkpoint
            .outbox()
            .events()
            .iter()
            .filter(|event| {
                event.audit_seq().is_none()
                    && checkpoint.retirements().iter().any(|entry| {
                        entry.request().intention_event_id() == event.event_id()
                            || (entry.finalized().is_some()
                                && entry.request().final_event_id() == event.event_id())
                    })
            })
            .cloned()
            .collect())
    }
    pub(crate) fn acknowledge_retirement_events(
        &self,
        operation: Uuid,
        acknowledgements: Vec<(Uuid, String, i64)>,
    ) -> JournalResult<Vec<OutboxReceiptV1>> {
        if operation.is_nil() || acknowledgements.is_empty() || acknowledgements.len() > 512 {
            return Err(JournalError::InvalidInput);
        }
        let mut writer = self.core.writer.lock().map_err(|_| JournalError::Corrupt)?;
        if writer.cold_audit.upgrade().is_some() {
            return Err(JournalError::Busy);
        }
        let (reader, recovered, _) = self
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::InvalidInput)?;
        let metadata = recovered.metadata.as_ref().ok_or(JournalError::Corrupt)?;
        let current = metadata
            .checkpoint
            .retirement()
            .ok_or(JournalError::Conflict)?;
        let mut events = current.outbox().events().to_vec();
        let mut ids = HashSet::new();
        for (id, hash, seq) in &acknowledgements {
            if !ids.insert(*id)
                || *seq <= 0
                || !current.retirements().iter().any(|entry| {
                    entry.request().intention_event_id() == *id
                        || (entry.finalized().is_some() && entry.request().final_event_id() == *id)
                })
            {
                return Err(JournalError::Conflict);
            }
            let event = events
                .iter_mut()
                .find(|event| event.event_id() == *id)
                .ok_or(JournalError::Conflict)?;
            if event.input_hash() != hash {
                return Err(JournalError::Conflict);
            }
            *event = event.acknowledged(*seq)?;
        }
        let next = current.with_outbox(BrokerCheckpointV4::new(
            current.outbox().lifecycle().clone(),
            events,
        )?)?;
        if canonical(current)? != canonical(&next)? {
            let publication =
                retirement::PublicationBudget::retirement_ack(operation, current, &next, &ids)?;
            let next = LoadedCheckpoint::v5(next);
            confirmed::context_checkpoint_with_launch(
                &self.core.scope,
                &self.core.control,
                &next,
                &metadata.intent,
                &metadata.binding,
                metadata.launch_binding.as_ref(),
            )?;
            confirmed::check_transition(
                &metadata.checkpoint,
                &next,
                metadata.legacy_managed_seen,
                metadata.last_cancel_operations,
            )?;
            let intent_hash = metadata
                .intent
                .intent_hash()
                .map_err(|_| JournalError::Corrupt)?;
            let (bytes, head) =
                encode_checkpoint(&self.core, operation, &intent_hash, &recovered.head, &next)?;
            let usage = stop_budget_usage(&self.core, operation)?;
            reader.check_shared()?;
            publish_revision(
                &self.core,
                operation,
                &intent_hash,
                &recovered.head,
                &head,
                &bytes,
                PublicationResources {
                    usage,
                    budget: publication,
                    writer: &mut writer,
                },
            )?;
            writer.floors.insert(operation, head);
            writer.observed_jobs.insert(operation);
        }
        let (_, recovered, _) = self
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::Corrupt)?;
        let receipts = acknowledgements
            .iter()
            .map(|(id, _, seq)| {
                recovered
                    .outbox_receipts
                    .get(&(*id, Some(*seq)))
                    .cloned()
                    .ok_or(JournalError::Corrupt)
            })
            .collect::<JournalResult<Vec<_>>>()?;
        #[cfg(test)]
        stop_before_ack()?;
        Ok(receipts)
    }
}

fn project_cancel(
    reader: Arc<StopRecoveryReaderV1>,
    recovered: RecoveredJobV1,
    incomplete: bool,
    command_id: Uuid,
) -> JournalResult<Option<CancelStopProjectionV1>> {
    let Some(boundary) = recovered.cancel_boundaries.get(&command_id).copied() else {
        return if recovered.command_receipts.contains_key(&command_id) {
            Err(JournalError::Conflict)
        } else {
            Ok(None)
        };
    };
    let receipt = recovered
        .command_receipts
        .get(&command_id)
        .cloned()
        .ok_or(JournalError::Corrupt)?;
    let origin = recovered
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.checkpoint.lifecycle())
        .and_then(|lifecycle| {
            lifecycle
                .commands()
                .iter()
                .find(|command| command.command_id() == command_id)
        })
        .and_then(|command| command.origin().copied());
    let cancel_prefixes = recovered
        .stops
        .iter()
        .filter(|stop| stop.birth_index < boundary)
        .map(|stop| recovered.cancel_prefix(stop))
        .collect::<JournalResult<Vec<_>>>()?;
    let stops = recovered
        .stops
        .into_iter()
        .filter(|stop| stop.birth_index < boundary)
        .map(|mut stop| {
            stop.cancel_after_arm = Some(command_id);
            stop
        })
        .collect();
    Ok(Some(CancelStopProjectionV1 {
        reader,
        operation_id: recovered.operation_id,
        command_id,
        receipt,
        origin,
        stops,
        cancel_prefixes,
        incomplete,
    }))
}

/// Count every safely inspected entry even when its schema/name is invalid.
/// Failed metadata, truncation or unknown nested directories refuse mutation.
fn stop_budget_usage(core: &Inner, operation_id: Uuid) -> JournalResult<Usage> {
    let mut usage = Usage::default();
    let selected_name = operation_id.to_string();
    for entry in fscheck(core.directory.persistent_entries(core.limits.scope_entries))? {
        if entry.directory && entry.name != "jobs" {
            return Err(JournalError::UnsafeFilesystem);
        }
        usage.add(entry.bytes, 1, false, &core.limits)?;
    }
    for entry in fscheck(core.jobs.persistent_entries(core.limits.scope_entries))? {
        let selected = entry.name == selected_name;
        usage.add(entry.bytes, 1, selected, &core.limits)?;
        if !entry.directory {
            continue;
        }
        usage.jobs = usage
            .jobs
            .checked_add(1)
            .ok_or(JournalError::LimitExceeded)?;
        usage.add(0, 0, false, &core.limits)?;
        let mut job_usage = Usage::default();
        job_usage.add(0, 1, true, &core.limits)?;
        let mut revisions = 0_u32;
        let job = fscheck(core.jobs.persistent_child(&entry.name, false))?
            .ok_or(JournalError::UnsafeFilesystem)?;
        for file in fscheck(job.persistent_entries(core.limits.job_entries))? {
            usage.add(file.bytes, 1, selected, &core.limits)?;
            job_usage.add(file.bytes, 1, true, &core.limits)?;
            if file.name.starts_with("rev-") && file.name.ends_with(".json") {
                revisions = revisions
                    .checked_add(1)
                    .ok_or(JournalError::LimitExceeded)?;
                if revisions > core.limits.revisions {
                    return Err(JournalError::LimitExceeded);
                }
            }
            if file.directory {
                if file.name != "bindings" && file.name != crate::runtime::launch_profile::DIRECTORY
                {
                    return Err(JournalError::UnsafeFilesystem);
                }
                let bindings = fscheck(job.persistent_child(&file.name, false))?
                    .ok_or(JournalError::UnsafeFilesystem)?;
                for binding in fscheck(bindings.persistent_entries(core.limits.job_entries))? {
                    if binding.directory {
                        return Err(JournalError::UnsafeFilesystem);
                    }
                    usage.add(binding.bytes, 1, selected, &core.limits)?;
                    job_usage.add(binding.bytes, 1, true, &core.limits)?;
                }
            }
        }
    }
    Ok(usage)
}

pub(super) fn admit_report(
    report: &StopRecoveryReportV1,
    force_stops: bool,
) -> JournalResult<ExistingProfileV1> {
    report.reader.check_shared()?;
    if report
        .actor_claimed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(JournalError::Busy);
    }
    let result = admit_claimed_report(report, force_stops);
    if result.is_err() {
        // Failure permits retry of this retained frame, preserving its existing
        // OnceLock/core/mutex. Success consumes the single actor factory.
        report.actor_claimed.store(false, Ordering::SeqCst);
    }
    result
}

fn admit_claimed_report(
    report: &StopRecoveryReportV1,
    force_stops: bool,
) -> JournalResult<ExistingProfileV1> {
    let core = Arc::clone(report.retained_core()?);
    let mut stops = StopJournal {
        core,
        scope_incomplete: report.incomplete,
    };
    if !force_stops && !report.incomplete {
        // The only internal factory creating a full facade from an existing
        // frame. Its lease is the same retained Arc; no flock/open/create.
        let full = Journal(Arc::clone(&stops.core));
        full.check_writer()?;
        if full.usage(None).is_ok() {
            // Existing-only equivalents of Journal::open's durable admission
            // barriers. The retained FD lease is never released or re-locked.
            fscheck(report.reader.namespace.durable_bootstrap())?;
            io(report.reader.lock.persistent_sync())?;
            let scope = report
                .reader
                .read_file(&report.reader.directory, "scope.json", SMALL)?
                .ok_or(JournalError::Corrupt)?;
            io(scope.persistent_sync())?;
            io(report.reader.directory.sync())?;
            io(report.reader.jobs.sync())?;
            io(report.reader.directory.sync())?;
            report.reader.check_shared()?;
            #[cfg(test)]
            full_namespace_durable()?;
            return Ok(ExistingProfileV1::Full(full));
        }
        stops.scope_incomplete = true;
    }
    Ok(ExistingProfileV1::Stops(stops))
}

#[derive(Clone)]
pub(in crate::broker) struct RecoveredUnobservedWorkerV1 {
    pub operation_id: Uuid,
    pub source_revision: u64,
    pub worker: WorkerV1,
    pub authority: RuntimeAuthority,
    pub owned: OwnedContainerSnapshot,
}

impl StopRecoveryReportV1 {
    #[cfg(test)]
    pub(super) fn test_retained_core(&self) -> JournalResult<Arc<Inner>> {
        self.retained_core().map(Arc::clone)
    }
    fn retained_core(&self) -> JournalResult<&Arc<Inner>> {
        self.reader.check_shared()?;
        if self.observed_jobs.len() > self.reader.limits.jobs as usize {
            return Err(JournalError::LimitExceeded);
        }
        let mut seen = HashSet::new();
        if self.jobs.iter().any(|job| !seen.insert(job.operation_id)) {
            return Err(JournalError::Corrupt);
        }
        // All fallible anchor, cardinality and uniqueness validation precedes
        // OnceLock initialization. The closure only clones retained owners and
        // installs their single in-memory writer mutex; no open/flock or IO.
        Ok(self.retained_core.get_or_init(|| {
            let mut writer = Writer {
                observed_jobs: self.observed_jobs.clone(),
                rejected_floors: self.rejected_floors.clone(),
                ..Writer::default()
            };
            for job in &self.jobs {
                writer.floors.insert(job.operation_id, job.head.clone());
                writer.observed_jobs.insert(job.operation_id);
            }
            Arc::new(Inner {
                scope: self.reader.scope.clone(),
                scope_hash: self.reader.scope_hash.clone(),
                directory: self.reader.directory.clone(),
                jobs: self.reader.jobs.clone(),
                lock: self.reader.lock.clone(),
                exclusions: self.reader.exclusions.clone(),
                limits: self.reader.limits.clone(),
                control: self.reader.control.clone(),
                writer: Mutex::new(writer),
                budget_incomplete: AtomicBool::new(self.incomplete),
                status_observation_failed: AtomicBool::new(false),
            })
        }))
    }
    fn pre_factory_core(&self) -> JournalResult<Arc<Inner>> {
        if self.actor_claimed.load(Ordering::SeqCst) {
            return Err(JournalError::Busy);
        }
        self.retained_core().map(Arc::clone)
    }
    #[cfg(test)]
    pub(crate) fn finalize_retirement(
        &mut self,
        verified: crate::broker::enforcer::retirement::VerifiedRetirementReceipt,
    ) -> JournalResult<CheckpointReceiptV1> {
        self.finalize_retirement_retained(&verified)
    }
    pub(crate) fn retirement_factory_consumed(&self) -> bool {
        self.actor_claimed.load(Ordering::Acquire)
    }
    pub(crate) fn finalize_retirement_retained(
        &mut self,
        verified: &crate::broker::enforcer::retirement::VerifiedRetirementReceipt,
    ) -> JournalResult<CheckpointReceiptV1> {
        if self.actor_claimed.load(Ordering::SeqCst) {
            return Err(JournalError::Busy);
        }
        let operation = *verified.identity().job_operation_id();
        // A startup completion is restricted to the exact confirmed retirement
        // already present in this frame. It cannot discover/introduce a new P.
        let known = self
            .jobs
            .iter()
            .find(|job| job.operation_id == operation)
            .and_then(|job| {
                job.retirements.iter().find(|entry| {
                    entry.request().identity().retirement_id()
                        == verified.identity().retirement_id()
                })
            })
            .ok_or(JournalError::Conflict)?;
        if canonical(known.request().identity())? != canonical(verified.identity())?
            || known.request().audit_ack().is_none()
        {
            return Err(JournalError::Conflict);
        }
        let core = self.pre_factory_core()?;
        let stops = StopJournal {
            core,
            scope_incomplete: self.incomplete,
        };
        let receipt = stops
            .finalize_retirement(verified)
            .map_err(JournalError::from)?;
        let mut writer = stops
            .core
            .writer
            .lock()
            .map_err(|_| JournalError::Corrupt)?;
        let (_, mut recovered, incomplete) = stops
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::Corrupt)?;
        recovered.metadata = None;
        let slot = self
            .jobs
            .iter_mut()
            .find(|job| job.operation_id == operation)
            .ok_or(JournalError::Conflict)?;
        *slot = recovered;
        if incomplete {
            self.incomplete = true;
        }
        Ok(receipt)
    }

    /// Resolve only an already committed Final after a retained IO ambiguity.
    /// This shares the original reader/core/floors and never publishes a revision,
    /// admits a writer actor, queries the guardian or recreates a live witness.
    pub(crate) fn confirm_retirement_retained(
        &mut self,
        verified: &crate::broker::enforcer::retirement::VerifiedRetirementReceipt,
    ) -> JournalResult<CheckpointReceiptV1> {
        let operation = *verified.identity().job_operation_id();
        let known = self
            .jobs
            .iter()
            .find(|job| job.operation_id == operation)
            .and_then(|job| {
                job.retirements.iter().find(|entry| {
                    entry.request().identity().retirement_id()
                        == verified.identity().retirement_id()
                })
            })
            .ok_or(JournalError::Conflict)?;
        if canonical(known.request().identity())? != canonical(verified.identity())?
            || known.request().audit_ack().is_none()
        {
            return Err(JournalError::Conflict);
        }
        let stops = StopJournal {
            core: self.pre_factory_core()?,
            scope_incomplete: self.incomplete,
        };
        let mut writer = stops
            .core
            .writer
            .lock()
            .map_err(|_| JournalError::Corrupt)?;
        let (reader, mut recovered, incomplete) = stops
            .read_locked(operation, &mut writer)?
            .ok_or(JournalError::Conflict)?;
        let metadata = recovered.metadata.as_ref().ok_or(JournalError::Corrupt)?;
        let current = metadata
            .checkpoint
            .retirement()
            .ok_or(JournalError::Conflict)?;
        let entry = current
            .retirements()
            .iter()
            .find(|entry| {
                entry.request().identity().retirement_id() == verified.identity().retirement_id()
            })
            .ok_or(JournalError::Conflict)?;
        // An absent F is never permission to try the mutation again. Compare
        // the complete immutable P, then reuse the production Q/F checks.
        if entry.finalized().is_none() || canonical(entry.request())? != canonical(known.request())?
        {
            return Err(JournalError::Conflict);
        }
        let exact = crate::broker::journal::retirement::finalized_checkpoint(
            current,
            &metadata.intent,
            verified.identity(),
            verified.receipt().clone(),
            verified.head().clone(),
            verified.accepted().clone(),
        )?;
        if canonical(current)? != canonical(&exact)? {
            return Err(JournalError::Conflict);
        }
        reader.check_shared()?;
        let receipt = CheckpointReceiptV1 {
            operation_id: operation,
            head: recovered.head.clone(),
        };
        recovered.metadata = None;
        *self
            .jobs
            .iter_mut()
            .find(|job| job.operation_id == operation)
            .ok_or(JournalError::Conflict)? = recovered;
        self.incomplete |= incomplete;
        Ok(receipt)
    }

    pub fn scope(&self) -> &JournalScopeV1 {
        &self.reader.scope
    }
    pub fn jobs(&self) -> &[RecoveredJobV1] {
        &self.jobs
    }

    /// M80 G09-A: Extract unretired, non-terminal post-StartClaim workers from the verified
    /// recovery report (whether or not a local `Cancel` command was recorded) so
    /// `--enforcer-full3-existing` can observe the exact journal-bound container handle and
    /// publish its verified terminal exit back to the gateway without admitting any new start.
    pub(in crate::broker) fn unobserved_full3_workers(&self) -> Vec<RecoveredUnobservedWorkerV1> {
        let mut out = Vec::new();
        for summary in &self.jobs {
            let Some(target) = summary.stops().iter().find(|target| {
                matches!(&target.arm().subject, ArmSubjectV1::Worker)
                    && target.retirement().is_none()
                    && !target.observed_terminal()
            }) else {
                continue;
            };
            let Ok((Some(job), None, false)) = self.reader.ordinary().read_job(
                summary.operation_id(),
                &mut Usage::default(),
                &mut RecoveryBlobBytes::default(),
            ) else {
                continue;
            };
            let Some(metadata) = job.metadata.as_ref() else {
                continue;
            };
            let Some(v5) = metadata.checkpoint.retirement() else {
                continue;
            };
            let expected_cid = target.owned().handle.id();
            let mut latest_worker: Option<WorkerV1> = None;
            for entry in v5.outbox().lifecycle().broker().supervision().operations() {
                let candidate = match entry {
                    SupervisionOperationV1::WorkerClaim {
                        response: Some(resp),
                        ..
                    } => Some(&resp.worker),
                    SupervisionOperationV1::WorkerMutation {
                        response: Some(resp),
                        ..
                    } => Some(&resp.worker),
                    _ => None,
                };
                if let Some(worker) = candidate
                    && worker.quota_held
                    && worker.attempt.container_id.as_deref() == Some(expected_cid)
                    && latest_worker
                        .as_ref()
                        .is_none_or(|prev| worker.revision >= prev.revision)
                {
                    latest_worker = Some(worker.clone());
                }
            }
            if let Some(worker) = latest_worker {
                out.push(RecoveredUnobservedWorkerV1 {
                    operation_id: summary.operation_id(),
                    source_revision: summary.head().revision(),
                    worker,
                    authority: target.authority().clone(),
                    owned: target.owned().clone(),
                });
            }
        }
        out
    }

    /// Select a Running attempt still confirmed by the latest worker change,
    /// under this report's lease before an admitted writer can change the head.
    pub(in crate::broker) fn full3_worker_terminal_evidence(
        self: &Arc<Self>,
        scope: &JournalScopeV1,
        operation: Uuid,
        head: &RevisionRefV1,
        stop_command: Uuid,
        expected_binding: &Full3RegistrationBindingV1,
    ) -> JournalResult<Full3WorkerTerminalEvidenceV1> {
        let recovered = self.full3_worker_claim_before_stop(
            scope,
            operation,
            head,
            stop_command,
            expected_binding,
        )?;
        Full3WorkerTerminalEvidenceV1::from_running(
            Full3TerminalSource::Startup(Arc::clone(self)),
            operation,
            head,
            recovered,
        )
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn full3_worker_terminal_evidence_for_test(
        self: &Arc<Self>,
        scope: &JournalScopeV1,
        operation: Uuid,
        head: &RevisionRefV1,
        stop_command: Uuid,
        expected_binding: &Full3RegistrationBindingV1,
    ) -> JournalResult<(
        WorkerV1,
        LocalCommandReceiptV1,
        ArmV1,
        RevisionRefV1,
        Full3RegistrationBindingV1,
    )> {
        let evidence = self.full3_worker_terminal_evidence(
            scope,
            operation,
            head,
            stop_command,
            expected_binding,
        )?;
        evidence.revalidate()?;
        Ok((
            evidence.worker().clone(),
            evidence.cancel_receipt().clone(),
            evidence.arm().clone(),
            evidence.head().clone(),
            evidence.binding().clone(),
        ))
    }

    /// The original cold fixture also exercises a claim without a Running
    /// observation. Both paths use the same exact pre-STOP acknowledgement.
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn full3_worker_claim_before_stop_for_test(
        &self,
        scope: &JournalScopeV1,
        operation: Uuid,
        head: &RevisionRefV1,
        stop_command: Uuid,
        expected_binding: &Full3RegistrationBindingV1,
    ) -> JournalResult<(LocalCommandReceiptV1, ArmedStartClaimV1, MutationReceiptV1)> {
        let recovered = self.full3_worker_claim_before_stop(
            scope,
            operation,
            head,
            stop_command,
            expected_binding,
        )?;
        Ok((recovered.stop, recovered.claim, recovered.claim_receipt))
    }

    fn revalidate_full3_observation_lease(&self) -> JournalResult<()> {
        self.revalidate()?;
        if self.incomplete
            || self.actor_claimed.load(Ordering::SeqCst)
            || self.retained_core.get().is_some()
        {
            return Err(JournalError::Interrupted);
        }
        Ok(())
    }

    fn full3_worker_claim_before_stop(
        &self,
        scope: &JournalScopeV1,
        operation: Uuid,
        head: &RevisionRefV1,
        stop_command: Uuid,
        expected_binding: &Full3RegistrationBindingV1,
    ) -> JournalResult<RecoveredFull3WorkerClaim> {
        self.revalidate_full3_observation_lease()?;
        if canonical(self.scope())? != canonical(scope)?
            || !self
                .jobs()
                .iter()
                .any(|job| job.operation_id() == operation && job.head() == head)
        {
            return Err(JournalError::Conflict);
        }
        let recovered = self
            .reader
            .ordinary()
            .read_full3_worker_claim_before_stop(
                operation,
                head,
                stop_command,
                expected_binding,
                Full3ClaimRead::Terminal,
            )?
            .ok_or(JournalError::Conflict)?;
        self.revalidate_full3_observation_lease()?;
        Ok(recovered)
    }
}

impl StopRecoveryReaderV1 {
    fn ordinary(&self) -> RecoveryRead<'_> {
        RecoveryRead {
            reader: self,
            proceed: None,
        }
    }
}

impl RecoveryRead<'_> {
    /// A matching claim still pending in the checkpoint preceding STOP has no pre-STOP ACK.
    fn read_full3_worker_claim_before_stop(
        &self,
        operation: Uuid,
        head: &RevisionRefV1,
        stop_command: Uuid,
        expected_binding: &Full3RegistrationBindingV1,
        read: Full3ClaimRead,
    ) -> JournalResult<Option<RecoveredFull3WorkerClaim>> {
        let (Some(job), None, false) = self.read_job(
            operation,
            &mut Usage::default(),
            &mut RecoveryBlobBytes::default(),
        )?
        else {
            return Err(JournalError::Interrupted);
        };
        if job.head() != head {
            return Err(JournalError::Conflict);
        }

        let mut targets = job
            .stops()
            .iter()
            .enumerate()
            .filter(|(_, target)| matches!(&target.arm().subject, ArmSubjectV1::Worker));
        let (target_index, target) = targets.next().ok_or(JournalError::Interrupted)?;
        let binding = target
            .full3_registration_binding()
            .ok_or(JournalError::Interrupted)?;
        if targets.next().is_some()
            || target.retirement().is_some()
            || target.cancel_after_arm() != Some(stop_command)
            || target.owned().handle.operation_id() != operation
            || target.owned().handle.id() != target.arm().inspection.container_id
            || binding.arm_id().to_string() != target.arm().operation_id
            || binding.ledger().installation_id() != &self.scope.installation_id()
            || canonical(binding)? != canonical(expected_binding)?
        {
            return Err(JournalError::Conflict);
        }
        let stop_prefix = job.cancel_prefix(target)?;
        let (first_stop, stop) = read.stop_receipts(&stop_prefix, stop_command)?;
        let metadata = job.metadata.as_ref().ok_or(JournalError::Corrupt)?;
        let v5 = metadata
            .checkpoint
            .retirement()
            .ok_or(JournalError::UnsupportedVersion)?;
        let operations = v5.outbox().lifecycle().broker().supervision().operations();
        let mut claims = operations
            .iter()
            .enumerate()
            .filter(|(_, entry)| matches!(entry, SupervisionOperationV1::WorkerClaim { .. }));
        let (claim_index, claim) = claims.next().ok_or(JournalError::Interrupted)?;
        let SupervisionOperationV1::WorkerClaim {
            request,
            response: Some(response),
        } = claim
        else {
            return Err(JournalError::Interrupted);
        };
        if claims.next().is_some()
            || target.birth_index() >= claim_index
            || canonical(&request.arm_receipt)? != canonical(target.receipt())?
            || response.receipt.audit_seq <= target.receipt().audit_seq
            || response.worker.attempt.container_id.as_deref() != Some(target.owned().handle.id())
        {
            return Err(JournalError::Conflict);
        }

        // A claim can enter the chain pending before STOP and receive its ACK
        // later. Check the exact revision preceding STOP rather than the
        // operation count at the cancellation boundary.
        let stop_revision =
            usize::try_from(stop.head().revision()).map_err(|_| JournalError::Corrupt)?;
        let prefix = job
            .chain
            .get(..stop_revision)
            .ok_or(JournalError::Corrupt)?;
        let initial = prefix.first().ok_or(JournalError::Corrupt)?;
        let before_stop = prefix.last().ok_or(JournalError::Corrupt)?;
        let before_first_stop = first_stop
            .head()
            .revision()
            .checked_sub(1)
            .and_then(|revision| usize::try_from(revision).ok())
            .and_then(|index| prefix.get(index))
            .ok_or(JournalError::Corrupt)?;
        let directory = fscheck(self.jobs.persistent_child(&operation.to_string(), false))?
            .ok_or(JournalError::Interrupted)?;
        let pointer = self
            .read_file(&directory, "current.json", SMALL)?
            .ok_or(JournalError::Interrupted)?;
        let expected = Current {
            version: 1,
            operation_id: operation,
            intent_hash: metadata
                .intent
                .intent_hash()
                .map_err(|_| JournalError::Corrupt)?,
            head: head.clone(),
        };
        if canonical(&expected)? != pointer.bytes() {
            return Err(JournalError::Conflict);
        }
        let new_verifier = || {
            confirmed::ChainVerifierV1::new_with_launch_profile(
                &self.scope,
                &self.control,
                &metadata.intent,
                &metadata.binding,
                initial,
                metadata.launch_binding.as_ref(),
            )
        };
        let mut verifier = new_verifier()?;
        for reference in prefix {
            let revision = reference.revision();
            let file = self
                .read_file(&directory, &revision_name(revision), CHECKPOINT)?
                .ok_or(JournalError::Interrupted)?;
            verifier.push(revision, file.bytes())?;
            // Terminal observation can name a later STOP. Its claim must
            // already be acknowledged before this Arm's first applicable STOP.
            if reference == before_first_stop && reference != before_stop {
                let first_prefix = verifier.finish(before_first_stop)?;
                let first_operations = full3_operations_at_stop(&first_prefix, binding)?;
                let first_claim = first_operations
                    .get(claim_index)
                    .ok_or(JournalError::Interrupted)?;
                if canonical(first_claim)? != canonical(claim)? {
                    return Err(JournalError::Conflict);
                }
                verifier = new_verifier()?.with_verified_prefix(first_prefix);
            }
        }
        let prefix = verifier.finish(before_stop)?;
        let prior_operations = full3_operations_at_stop(&prefix, binding)?;
        let prior_claim = prior_operations
            .get(claim_index)
            .ok_or(JournalError::Interrupted)?;
        let before = prefix.payload.runner().broker_context();
        let current = metadata.checkpoint.runner().broker_context();
        if before.binding != Some(target.authority())
            || before.tenant_id != Some(self.scope.tenant_id())
            || current.tenant_id != before.tenant_id
            || current.binding != before.binding
            || canonical(&before.owned)? != canonical(&Some(target.owned()))?
            || canonical(&current.owned)? != canonical(&before.owned)?
        {
            return Err(JournalError::Conflict);
        }
        if !full3_claim_acknowledged_before_stop(
            prior_claim,
            request,
            response,
            prior_operations.get(target.birth_index()),
            before.worker,
            current.worker,
        )? {
            fscheck(pointer.persistent_revalidate())?;
            fscheck(directory.revalidate())?;
            return Ok(None);
        }
        let worker = before.worker.ok_or(JournalError::Interrupted)?;
        if !worker.quota_held
            || worker.allocation_inconsistent
            || worker.admission_operation_id != operation.to_string()
            || worker.worker_id != target.arm().worker_id
            || worker.attempt.attempt_id != target.arm().attempt_id
            || worker.attempt.created_inspection.as_ref() != Some(&target.arm().inspection)
            || worker.attempt != response.worker.attempt
            || worker.attempt.start_operation_id.as_deref() != Some(request.operation_id.as_str())
            || worker.attempt.start_emitter_id.as_deref() != Some(request.emitter_id.as_str())
            || canonical(&current.worker)? != canonical(&Some(worker))?
        {
            return Err(JournalError::Conflict);
        }
        if worker.state == WorkerStateV1::Running {
            let observation = worker
                .last_observation
                .as_ref()
                .filter(|observation| {
                    observation.status == RuntimeStatusV1::Running
                        && observation.running == Some(true)
                })
                .ok_or(JournalError::Conflict)?;
            let started_at = worker
                .observed_started_at
                .as_deref()
                .and_then(|start| chrono::DateTime::parse_from_rfc3339(start).ok())
                .filter(|time| time.timestamp() > 0)
                .ok_or(JournalError::Conflict)?;
            let observed_start = observation
                .started_at
                .as_deref()
                .and_then(|start| chrono::DateTime::parse_from_rfc3339(start).ok());
            if worker.revision <= response.worker.revision || observed_start != Some(started_at) {
                return Err(JournalError::Conflict);
            }
        }
        let reconciliation_state = confirmed_full3_start_worker_state(
            prior_operations,
            operations,
            worker,
            response.receipt.audit_seq,
        )?;
        fscheck(pointer.persistent_revalidate())?;
        fscheck(directory.revalidate())?;
        let worker = worker.clone();
        let binding = binding.clone();
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        let (claim, claim_receipt) = (request.clone(), response.receipt.clone());
        let stop = stop.clone();
        let target = job
            .stops
            .into_iter()
            .nth(target_index)
            .ok_or(JournalError::Corrupt)?;
        Ok(Some(RecoveredFull3WorkerClaim {
            directory,
            head_pointer: pointer,
            target,
            binding,
            stop,
            worker,
            reconciliation_state,
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            claim,
            #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
            claim_receipt,
        }))
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) async fn check_full3_terminal_after_delivered_cancel(
    writer: &crate::broker::writer::StopWriterClient,
    operation: Uuid,
    expected_worker: &WorkerV1,
) -> JournalResult<()> {
    use crate::broker::writer::CancelInputV1;

    let command = Uuid::new_v4();
    let projection = Arc::new(
        writer
            .append_cancel(CancelInputV1::new(operation, command)?)
            .await
            .map_err(|failure| failure.error())?,
    );
    let generation = 1;
    let calls = std::cell::Cell::new(0_usize);
    let expires = || {
        calls.set(calls.get() + 1);
        calls.get() < 12
    };
    assert!(matches!(
        projection.full3_worker_terminal_evidence(generation, &expires),
        Err(JournalError::Interrupted)
    ));
    let evidence = projection.full3_worker_terminal_evidence(generation, &|| true)?;
    let reconstructed = Arc::new(
        writer
            .cancel_stop_projection(operation, command)
            .await?
            .ok_or(JournalError::Interrupted)?,
    );
    crate::broker::enforcer::EnforcerStopClient::check_terminal_projection_owner_for_test(
        &projection,
        &reconstructed,
        &evidence,
        generation,
    );
    assert_eq!(evidence.operation_id(), operation);
    assert_eq!(evidence.cancel_receipt().command_id(), command);
    assert_eq!(evidence.head(), projection.receipt().head());
    assert_eq!(canonical(evidence.worker())?, canonical(expected_worker)?);
    evidence.revalidate()?;
    let unchanged = writer
        .recovery_status(operation)
        .await?
        .ok_or(JournalError::Interrupted)?;
    assert_eq!(unchanged.head(), evidence.head());

    // A second authorized STOP has its own source. An observer already reading
    // the first head must decline that sample, even with its original Arc.
    let next = Arc::new(
        writer
            .append_cancel(CancelInputV1::new(operation, Uuid::new_v4())?)
            .await
            .map_err(|failure| failure.error())?,
    );
    assert!(evidence.revalidate().is_err());
    assert!(
        projection
            .full3_worker_terminal_evidence(generation, &|| true)
            .is_err()
    );
    let fresh = next.full3_worker_terminal_evidence(generation + 1, &|| true)?;
    assert_eq!(fresh.head(), next.receipt().head());
    assert_ne!(fresh.cancel_receipt().command_id(), command);
    assert_eq!(canonical(fresh.worker())?, canonical(expected_worker)?);
    let current_head = fresh.head().clone();
    drop(next);
    assert!(matches!(fresh.revalidate(), Err(JournalError::Interrupted)));
    assert_eq!(
        writer
            .recovery_status(operation)
            .await?
            .ok_or(JournalError::Interrupted)?
            .head(),
        &current_head,
    );
    Ok(())
}

fn full3_operations_at_stop<'a>(
    prefix: &'a confirmed::ConfirmedChainV1,
    binding: &Full3RegistrationBindingV1,
) -> JournalResult<&'a [SupervisionOperationV1]> {
    let checkpoint = prefix
        .payload
        .retirement()
        .ok_or(JournalError::UnsupportedVersion)?;
    let prior_binding = checkpoint
        .bindings()
        .iter()
        .find(|entry| entry.arm_id() == binding.arm_id())
        .ok_or(JournalError::Interrupted)?;
    if canonical(prior_binding)? != canonical(binding)? {
        return Err(JournalError::Conflict);
    }
    Ok(checkpoint
        .outbox()
        .lifecycle()
        .broker()
        .supervision()
        .operations())
}

/// Compare the claim across two verified checkpoints. An ACK can also advance
/// the runner's worker projection from the Arm's exact parent to its result.
pub(crate) fn full3_claim_acknowledged_before_stop(
    prior_claim: &SupervisionOperationV1,
    confirmed_request: &ArmedStartClaimV1,
    confirmed_response: &MutationResultV1,
    arm: Option<&SupervisionOperationV1>,
    before: Option<&WorkerV1>,
    current: Option<&WorkerV1>,
) -> JournalResult<bool> {
    let SupervisionOperationV1::WorkerClaim { request, response } = prior_claim else {
        return Err(JournalError::Conflict);
    };
    if canonical(request)? != canonical(confirmed_request)? {
        return Err(JournalError::Conflict);
    }
    if let Some(prior_response) = response {
        if canonical(prior_response)? != canonical(confirmed_response)? {
            return Err(JournalError::Conflict);
        }
        return Ok(true);
    }
    let Some(SupervisionOperationV1::Arm { parent, .. }) = arm else {
        return Err(JournalError::Conflict);
    };
    let parent = canonical(&Some(parent))?;
    let retained = canonical(&current)?;
    if canonical(&before)? != parent
        || (retained != parent && retained != canonical(&Some(&confirmed_response.worker))?)
    {
        return Err(JournalError::Conflict);
    }
    Ok(false)
}

// A runner checkpoint can cite a past acknowledged Worker revision. Reporting
// a held quota at the snapshot head also requires its latest Worker change.
fn confirmed_full3_start_worker_state(
    before: &[SupervisionOperationV1],
    current: &[SupervisionOperationV1],
    worker: &WorkerV1,
    claim_audit_seq: i64,
) -> JournalResult<Option<Full3StartWorkerStateV1>> {
    fn latest_worker_change(entries: &[SupervisionOperationV1]) -> Option<&SupervisionOperationV1> {
        entries.iter().rfind(|entry| {
            matches!(
                entry,
                SupervisionOperationV1::WorkerClaim { .. }
                    | SupervisionOperationV1::WorkerMutation { .. }
            )
        })
    }
    let previous = latest_worker_change(before).ok_or(JournalError::Corrupt)?;
    let latest = latest_worker_change(current).ok_or(JournalError::Corrupt)?;
    if canonical(previous)? != canonical(latest)? {
        return Ok(None);
    }
    Ok(match latest {
        SupervisionOperationV1::WorkerClaim {
            response: Some(claimed),
            ..
        } if worker.state == WorkerStateV1::StartIssued
            && canonical(&claimed.worker)? == canonical(worker)? =>
        {
            Some(Full3StartWorkerStateV1::StartIssued)
        }
        SupervisionOperationV1::WorkerMutation {
            request,
            response: Some(observed),
        } if worker.state == WorkerStateV1::Running
            && matches!(&request.transition, WorkerTransitionV1::Observe { .. })
            && observed.receipt.audit_seq > claim_audit_seq
            && canonical(&observed.worker)? == canonical(worker)? =>
        {
            Some(Full3StartWorkerStateV1::Running)
        }
        _ => None,
    })
}

impl StopRecoveryReportV1 {
    pub fn issues(&self) -> &[StopRecoveryIssueV1] {
        &self.issues
    }
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
    /// Recheck the retained lease and common anchors on the filesystem thread
    /// before handing off a recovered job and after restoring its stop targets.
    pub fn revalidate(&self) -> JournalResult<()> {
        self.reader.check_shared()
    }
    fn issue(
        &mut self,
        operation_id: Option<Uuid>,
        phase: StopRecoveryPhaseV1,
        error: JournalError,
    ) {
        self.incomplete = true;
        // Error memory is bounded independently of untrusted entry names.
        if self.issues.len() < self.reader.limits.scope_entries as usize {
            self.issues.push(StopRecoveryIssueV1 {
                operation_id,
                phase,
                error,
            });
        } else {
            self.issues_truncated = true;
        }
    }
}
impl RecoveredJobV1 {
    pub(crate) fn retirements(&self) -> &[crate::broker::retirement_checkpoint::RetirementEntryV1] {
        &self.retirements
    }
    pub(crate) fn cancel_prefix_for_stop(
        &self,
        index: usize,
    ) -> JournalResult<ConfirmedCancelPrefixV1> {
        self.cancel_prefix(self.stops.get(index).ok_or(JournalError::InvalidInput)?)
    }
    fn cancel_prefix(&self, stop: &RecoveredStopV1) -> JournalResult<ConfirmedCancelPrefixV1> {
        let mut receipts = Vec::new();
        // Order comes from exact references in the verified chain, never from
        // comparing revision numbers supplied by a peer or caller.
        let confirmed = self
            .chain
            .iter()
            .map(|head| (head.revision(), head.hash()))
            .collect::<HashSet<_>>();
        // The lifecycle command order is itself preserved by verified replay,
        // including two commands first confirmed in the same revision.
        for command in &self.cancel_command_ids {
            if self
                .cancel_boundaries
                .get(command)
                .is_some_and(|boundary| stop.birth_index < *boundary)
            {
                let receipt = self
                    .command_receipts
                    .get(command)
                    .ok_or(JournalError::Corrupt)?;
                if !confirmed.contains(&(receipt.head().revision(), receipt.head().hash())) {
                    return Err(JournalError::Corrupt);
                }
                receipts.push(receipt.clone());
            }
        }
        if receipts.len() > 64
            || receipts.len()
                != self
                    .cancel_boundaries
                    .iter()
                    .filter(|(_, boundary)| stop.birth_index < **boundary)
                    .count()
        {
            return Err(JournalError::Corrupt);
        }
        Ok(ConfirmedCancelPrefixV1 {
            head: self.head.clone(),
            receipts,
        })
    }
    pub(crate) fn cancel_receipt(&self, command: Uuid) -> Option<&LocalCommandReceiptV1> {
        self.command_receipts.get(&command)
    }
    pub fn operation_id(&self) -> Uuid {
        self.operation_id
    }
    pub fn head(&self) -> &RevisionRefV1 {
        &self.head
    }
    pub fn managed_workspace(&self) -> bool {
        self.managed_workspace
    }
    pub fn cancel_command_ids(&self) -> &[Uuid] {
        &self.cancel_command_ids
    }
    pub fn stops(&self) -> &[RecoveredStopV1] {
        &self.stops
    }
    /// True when at least one unretired stop target has NOT been durably
    /// acknowledged as terminal by the gateway. Recovery prioritizes jobs with
    /// live/unobserved stops ahead of completed-only jobs under bounded slots.
    pub fn has_live_stops(&self) -> bool {
        self.stops.iter().any(|stop| !stop.observed_terminal)
    }
    /// True only when the verified job history proves that zero active or
    /// unretired runtime/guardian authority can remain (complete chain, zero
    /// unretired or pending Arms, all retirements finalized, zero pending
    /// supervision RPCs, and durably terminal/settled worker or pre-start state).
    pub fn is_settled_for_fresh_genesis(&self) -> bool {
        self.settled_for_fresh_genesis
    }
}
impl RecoveredStopV1 {
    pub(crate) fn full3_registration_binding(
        &self,
    ) -> Option<&crate::broker::retirement_checkpoint::Full3RegistrationBindingV1> {
        self.full3_binding.as_ref()
    }
    pub(crate) fn retirement(
        &self,
    ) -> Option<&crate::broker::retirement_checkpoint::RetirementEntryV1> {
        self.retirement.as_ref()
    }
    pub(crate) fn birth_index(&self) -> usize {
        self.birth_index
    }
    /// True only when this verified checkpoint proves both a gateway-acknowledged
    /// claim and a gateway-acknowledged terminal exit for this Arm.
    pub fn observed_terminal(&self) -> bool {
        self.observed_terminal
    }
    pub fn arm(&self) -> &ArmV1 {
        &self.arm
    }
    pub fn receipt(&self) -> &ArmReceiptV1 {
        &self.receipt
    }
    pub fn authority(&self) -> &RuntimeAuthority {
        &self.authority
    }
    pub fn owned(&self) -> &OwnedContainerSnapshot {
        &self.owned
    }
    /// The confirmed cancellation selecting this stop applies only to Arms
    /// born before its boundary (the last Cancel for a startup report).
    pub fn cancel_after_arm(&self) -> Option<Uuid> {
        self.cancel_after_arm
    }
}
impl StopRecoveryIssueV1 {
    pub fn operation_id(&self) -> Option<Uuid> {
        self.operation_id
    }
    pub fn phase(&self) -> StopRecoveryPhaseV1 {
        self.phase
    }
    pub fn error(&self) -> JournalError {
        self.error
    }
}

impl StopRecoveryReaderV1 {
    fn from_core(core: &Inner) -> JournalResult<Self> {
        // This namespace FD is an observation only. Job reads use the original
        // retained directory capabilities, revalidated before and after reads.
        let namespace_path = core
            .directory
            .path()
            .parent()
            .ok_or(JournalError::Corrupt)?;
        let namespace = fscheck(Directory::open_existing(namespace_path))?;
        let reader = Self {
            scope: core.scope.clone(),
            scope_hash: core.scope_hash.clone(),
            namespace,
            directory: core.directory.clone(),
            jobs: core.jobs.clone(),
            lock: core.lock.clone(),
            exclusions: core.exclusions.clone(),
            limits: core.limits.clone(),
            control: core.control.clone(),
            synchronize_reads: true,
        };
        reader.check_shared()?;
        Ok(reader)
    }
    pub fn open_existing(
        root: &Directory,
        scope: JournalScopeV1,
        exclusions: &FsExclusions,
        limits: JournalLimitsV1,
        control: ControlSecrets,
    ) -> JournalResult<Option<Self>> {
        scope.validate()?;
        let bytes = canonical(&scope)?;
        control.record(&bytes)?;
        if bytes.len() as u64 > SMALL
            || limits.scope_entries < 3
            || bytes.len() as u64 > limits.scope_bytes
        {
            return Err(JournalError::LimitExceeded);
        }
        fscheck(root.revalidate())?;
        let Some(namespace) = fscheck(root.persistent_child("broker-journal-v1", false))? else {
            return Ok(None);
        };
        let scope_hash = digest("ai-guard:broker-journal-scope:v1", &bytes);
        let directory = fscheck(namespace.persistent_child(&scope_hash, false))?
            .ok_or(JournalError::Conflict)?;
        // The same existing lease as Journal::open. Never create, replace or take over.
        let lock = fscheck(directory.persistent_read(".writer.lock", 0, &exclusions.0))?
            .ok_or(JournalError::Interrupted)?;
        if !fscheck(lock.persistent_try_lock())? {
            return Err(JournalError::Busy);
        }
        let jobs =
            fscheck(directory.persistent_child("jobs", false))?.ok_or(JournalError::Interrupted)?;
        let reader = Self {
            scope,
            scope_hash,
            namespace,
            directory,
            jobs,
            lock,
            exclusions: exclusions.clone(),
            limits,
            control,
            synchronize_reads: false,
        };
        reader.check_shared()?;
        Ok(Some(reader))
    }

    fn check_shared(&self) -> JournalResult<()> {
        self.ordinary().check_shared()
    }
}

impl RecoveryRead<'_> {
    fn check_shared(&self) -> JournalResult<()> {
        self.check_budget()?;
        fscheck(self.lock.persistent_revalidate())?;
        fscheck(self.namespace.revalidate())?;
        fscheck(self.directory.revalidate())?;
        fscheck(self.jobs.revalidate())?;
        let file = self
            .read_file(&self.directory, "scope.json", SMALL)?
            .ok_or(JournalError::Interrupted)?;
        self.control.record(file.bytes())?;
        let scope: JournalScopeV1 = parse(file.bytes())?;
        if canonical(&scope)? != file.bytes() || scope.0 != self.scope.0 {
            return Err(JournalError::Conflict);
        }
        self.check_budget()
    }
}

impl StopRecoveryReaderV1 {
    pub fn scan(self) -> StopRecoveryReportV1 {
        let mut report = StopRecoveryReportV1 {
            reader: Arc::new(self),
            jobs: Vec::new(),
            issues: Vec::new(),
            incomplete: false,
            issues_truncated: false,
            observed_jobs: HashSet::new(),
            rejected_floors: HashMap::new(),
            actor_claimed: AtomicBool::new(false),
            retained_core: OnceLock::new(),
        };
        if let Err(error) = report.reader.check_shared() {
            report.issue(None, StopRecoveryPhaseV1::SharedScope, error);
            return report;
        }
        let mut usage = Usage::default();
        let mut blobs = RecoveryBlobBytes::default();
        let inventory = match report.reader.inventory_scopes(&mut usage) {
            Ok((entries, partial)) => {
                if partial {
                    report.issue(None, StopRecoveryPhaseV1::Inventory, JournalError::Corrupt);
                }
                entries
            }
            Err(error) => {
                report.issue(None, StopRecoveryPhaseV1::Inventory, error);
                return report;
            }
        };
        let mut ids = Vec::new();
        for entry in inventory {
            match Uuid::parse_str(&entry.name) {
                Ok(id) if entry.directory && !id.is_nil() && id.to_string() == entry.name => {
                    ids.push(id)
                }
                _ => report.issue(None, StopRecoveryPhaseV1::Inventory, JournalError::Corrupt),
            }
        }
        ids.sort_unstable();
        for operation_id in ids {
            if usage.jobs >= report.reader.limits.jobs {
                report.issue(
                    None,
                    StopRecoveryPhaseV1::Inventory,
                    JournalError::LimitExceeded,
                );
                break;
            }
            usage.jobs += 1;
            usage.job_bytes = 0;
            usage.job_entries = 0;
            blobs.next_job();
            report.observed_jobs.insert(operation_id);
            let recovered = report.reader.read_job(operation_id, &mut usage, &mut blobs);
            let partial_error = if blobs.exceeds_or_unknown(&usage, &report.reader.limits) {
                JournalError::LimitExceeded
            } else {
                JournalError::Interrupted
            };
            match recovered {
                Ok((Some(mut job), None, partial)) => {
                    // Startup reports retain stop facts, not an entire copy of
                    // every job's prompts, outbox bodies and runner payload.
                    job.metadata = None;
                    report.jobs.push(job);
                    if partial {
                        report.issue(Some(operation_id), StopRecoveryPhaseV1::Job, partial_error);
                    }
                }
                Ok((None, rejected_hash, partial)) => {
                    if let Some(hash) = rejected_hash {
                        report.rejected_floors.insert(operation_id, hash);
                    }
                    if partial {
                        report.issue(Some(operation_id), StopRecoveryPhaseV1::Job, partial_error);
                    }
                }
                Ok((Some(_), Some(_), _)) => {
                    report.issue(
                        Some(operation_id),
                        StopRecoveryPhaseV1::Job,
                        JournalError::Corrupt,
                    );
                }
                Err(error) => report.issue(Some(operation_id), StopRecoveryPhaseV1::Job, error),
            }
            if usage.bytes > report.reader.limits.scope_bytes
                || usage.entries > report.reader.limits.scope_entries
            {
                report.issue(
                    None,
                    StopRecoveryPhaseV1::Inventory,
                    JournalError::LimitExceeded,
                );
                break;
            }
        }
        if let Err(error) = report.reader.check_shared() {
            // No projection survives a lost shared anchor or lease.
            report.jobs.clear();
            report.issue(None, StopRecoveryPhaseV1::SharedScope, error);
        } else {
            // Prioritize jobs with live/unobserved stop targets ahead of jobs
            // whose only remaining unretired targets are already gateway-acked
            // terminals, preserving deterministic operation-id order per tier.
            report.jobs.sort_by_key(|job| {
                if job.has_live_stops() {
                    0_u8
                } else if !job.stops().is_empty() {
                    1
                } else {
                    2
                }
            });
        }
        report
    }

    fn inventory_scopes(
        &self,
        usage: &mut Usage,
    ) -> JournalResult<(Vec<crate::control_fs::persistent::Entry>, bool)> {
        let namespace = fscheck(
            self.namespace
                .persistent_inventory(self.limits.scope_entries),
        )?;
        let mut partial = namespace.incomplete;
        for entry in &namespace.entries {
            if !entry.directory || entry.name != self.scope_hash {
                partial = true;
            }
        }
        usage.add(0, namespace.visited, false, &self.limits)?;
        for entry in &namespace.entries {
            usage.add(entry.bytes, 0, false, &self.limits)?;
        }
        let directory = fscheck(
            self.directory
                .persistent_inventory(self.limits.scope_entries),
        )?;
        partial |= directory.incomplete;
        for entry in &directory.entries {
            if !matches!(entry.name.as_str(), ".writer.lock" | "scope.json" | "jobs")
                || entry.directory != (entry.name == "jobs")
            {
                partial = true;
            }
        }
        usage.add(0, directory.visited, false, &self.limits)?;
        for entry in &directory.entries {
            usage.add(entry.bytes, 0, false, &self.limits)?;
        }
        let jobs = fscheck(self.jobs.persistent_inventory(self.limits.scope_entries))?;
        partial |= jobs.incomplete;
        usage.add(0, jobs.visited, false, &self.limits)?;
        for entry in &jobs.entries {
            usage.add(entry.bytes, 0, false, &self.limits)?;
        }
        Ok((jobs.entries, partial))
    }

    fn read_file(
        &self,
        directory: &Directory,
        name: &str,
        max: u64,
    ) -> JournalResult<Option<PrivateFile>> {
        self.ordinary().read_file(directory, name, max)
    }

    fn read_job(
        &self,
        operation_id: Uuid,
        usage: &mut Usage,
        blobs: &mut RecoveryBlobBytes,
    ) -> JournalResult<(Option<RecoveredJobV1>, Option<String>, bool)> {
        let (recovered, rejected, partial, _) =
            self.read_job_with_prefix(operation_id, usage, blobs, None)?;
        Ok((recovered, rejected, partial))
    }

    fn read_job_with_prefix(
        &self,
        operation_id: Uuid,
        usage: &mut Usage,
        blobs: &mut RecoveryBlobBytes,
        previous_prefix: Option<super::VerifiedPrefix>,
    ) -> JournalResult<PrefixedJobRead> {
        self.ordinary()
            .read_job_with_prefix(operation_id, usage, blobs, previous_prefix)
    }
}

type PrefixedJobRead = (
    Option<RecoveredJobV1>,
    Option<String>,
    bool,
    Option<super::VerifiedPrefix>,
);

impl RecoveryRead<'_> {
    fn revalidate_prefix(&self, job: &Directory, fingerprints: &[String]) -> JournalResult<bool> {
        for (revision, expected) in fingerprints.iter().enumerate() {
            let file = self
                .read_file(job, &revision_name(revision as u64), CHECKPOINT)?
                .ok_or(JournalError::Interrupted)?;
            if file.digest() != expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn read_file(
        &self,
        directory: &Directory,
        name: &str,
        max: u64,
    ) -> JournalResult<Option<PrivateFile>> {
        self.check_budget()?;
        let file = fscheck(directory.persistent_read(name, max, &self.exclusions.0))?;
        if self.synchronize()
            && let Some(file) = &file
        {
            // Live delivery must not mistake a visible, unknown-outcome
            // metadata publication for a durable Cancel. No blob is read.
            io(file.persistent_sync())?;
        }
        self.check_budget()?;
        Ok(file)
    }
    fn read_record<T: DeserializeOwned + Serialize>(
        &self,
        directory: &Directory,
        name: &str,
        max: u64,
    ) -> JournalResult<T> {
        let file = self
            .read_file(directory, name, max)?
            .ok_or(JournalError::Interrupted)?;
        self.control.record(file.bytes())?;
        let value: T = parse(file.bytes())?;
        if canonical(&value)? != file.bytes() {
            return Err(JournalError::Corrupt);
        }
        Ok(value)
    }

    fn read_job(
        &self,
        operation_id: Uuid,
        usage: &mut Usage,
        blobs: &mut RecoveryBlobBytes,
    ) -> JournalResult<(Option<RecoveredJobV1>, Option<String>, bool)> {
        let (recovered, rejected, partial, _) =
            self.read_job_with_prefix(operation_id, usage, blobs, None)?;
        Ok((recovered, rejected, partial))
    }

    fn read_job_with_prefix(
        &self,
        operation_id: Uuid,
        usage: &mut Usage,
        blobs: &mut RecoveryBlobBytes,
        previous_prefix: Option<super::VerifiedPrefix>,
    ) -> JournalResult<PrefixedJobRead> {
        self.check_shared()?;
        let job = fscheck(self.jobs.persistent_child(&operation_id.to_string(), false))?
            .ok_or(JournalError::Interrupted)?;
        let inventory = fscheck(job.persistent_inventory(self.limits.job_entries))?;
        let mut partial = inventory.incomplete;
        usage.add(0, 1, true, &self.limits)?;
        // Count rejected names as entries too. Unknown sizes make this incomplete,
        // never a claim that physical namespace usage has been qualified.
        usage.add(0, inventory.visited, true, &self.limits)?;
        let mut revision_count = 0_u32;
        let mut revisions = Vec::new();
        let mut binding_entries = None;
        let mut launch_entries = None;
        for entry in &inventory.entries {
            self.check_budget()?;
            if entry.name == crate::runtime::launch_profile::DIRECTORY {
                // Also covers a launch parent substituted by a regular file.
                blobs.observe(entry.bytes);
            } else {
                usage.add(entry.bytes, 0, true, &self.limits)?;
            }
            if entry.directory {
                if entry.name != "bindings"
                    && entry.name != crate::runtime::launch_profile::DIRECTORY
                {
                    return Err(JournalError::Corrupt);
                }
                // Inspect credentials only by metadata. Never open any blob FD.
                match fscheck(job.persistent_child(&entry.name, false)) {
                    Ok(Some(bindings)) => {
                        match fscheck(bindings.persistent_inventory(self.limits.job_entries)) {
                            Ok(items) => {
                                partial |= items.incomplete;
                                usage.add(0, items.visited, true, &self.limits)?;
                                for item in &items.entries {
                                    self.check_budget()?;
                                    blobs.observe(item.bytes);
                                    if item.directory {
                                        partial = true;
                                    }
                                }
                                if entry.name == crate::runtime::launch_profile::DIRECTORY {
                                    launch_entries = Some(items.entries);
                                } else {
                                    binding_entries = Some(items.entries);
                                }
                            }
                            Err(_) => partial = true,
                        }
                    }
                    _ => partial = true,
                }
            } else if let Some(number) = entry
                .name
                .strip_prefix("rev-")
                .and_then(|name| name.strip_suffix(".json"))
            {
                if number.len() != 20 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(JournalError::Corrupt);
                }
                let revision = number.parse::<u64>().map_err(|_| JournalError::Corrupt)?;
                revision_count = revision_count
                    .checked_add(1)
                    .ok_or(JournalError::LimitExceeded)?;
                revisions.push(revision);
            } else if entry.name == "current-next.json" {
                partial = true;
            } else if entry.name == crate::runtime::launch_profile::DIRECTORY {
                // A substituted blob parent is not a control record. Count its
                // metadata and retain the independently proven STOP projection.
                partial = true;
            } else if !matches!(
                entry.name.as_str(),
                "reservation.json"
                    | "intent.json"
                    | "bindings.json"
                    | "current.json"
                    | "accepted.json"
                    | "rejected.json"
            ) {
                return Err(JournalError::Corrupt);
            }
        }
        partial |= blobs.exceeds_or_unknown(usage, &self.limits);
        if revision_count > self.limits.revisions {
            return Err(JournalError::LimitExceeded);
        }
        let reservation: Reservation = self.read_record(&job, "reservation.json", SMALL)?;
        if reservation.operation_id != operation_id || reservation.scope_hash != self.scope_hash {
            return Err(JournalError::Corrupt);
        }
        valid_hash(&reservation.submit_hash).map_err(|_| JournalError::Corrupt)?;
        reservation.validate_submission()?;
        let accepted_file = self.read_file(&job, "accepted.json", SMALL)?;
        let rejected_file = self.read_file(&job, "rejected.json", SMALL)?;
        if accepted_file.is_some() && rejected_file.is_some() {
            return Err(JournalError::Corrupt);
        }
        let Some(accepted_file) = accepted_file else {
            if let Some(file) = rejected_file {
                self.control.record(file.bytes())?;
                let rejected: Rejected = parse(file.bytes())?;
                if rejected.scope_hash != self.scope_hash
                    || rejected.operation_id != operation_id
                    || rejected.submit_hash != reservation.submit_hash
                    || !rejected.matches_reservation_format(&reservation)
                    || canonical(&rejected)? != file.bytes()
                {
                    return Err(JournalError::Corrupt);
                }
                let rejected_hash = digest("ai-guard:broker-rejection:v1", file.bytes());
                fscheck(job.revalidate())?;
                if self.synchronize() {
                    io(job.sync())?;
                    io(self.jobs.sync())?;
                    io(self.directory.sync())?;
                }
                self.check_shared()?;
                return Ok((
                    None,
                    Some(rejected_hash),
                    partial
                        || inventory.entries.iter().any(|entry| {
                            !matches!(entry.name.as_str(), "reservation.json" | "rejected.json")
                        }),
                    None,
                ));
            }
            return Ok((None, None, true, None));
        };
        self.control.record(accepted_file.bytes())?;
        let accepted: Accepted = parse(accepted_file.bytes())?;
        if !matches!(accepted.version, 1 | 2)
            || accepted.operation_id != operation_id
            || accepted.scope_hash != self.scope_hash
            || accepted.submit_hash != reservation.submit_hash
            || canonical(&accepted)? != accepted_file.bytes()
        {
            return Err(JournalError::Corrupt);
        }
        let intent_file = self
            .read_file(&job, "intent.json", 256 * 1024)?
            .ok_or(JournalError::Interrupted)?;
        self.control.record(intent_file.bytes())?;
        let intent = ExecutionIntentV1::from_bytes(intent_file.bytes())
            .map_err(|_| JournalError::Corrupt)?;
        let intent_hash = intent.intent_hash().map_err(|_| JournalError::Corrupt)?;
        if intent.operation_id() != operation_id
            || accepted.intent_hash != intent_hash
            || !reservation.matches_intent(&intent)
            || intent
                .canonical_bytes()
                .map_err(|_| JournalError::Corrupt)?
                != intent_file.bytes()
        {
            return Err(JournalError::Corrupt);
        }
        let binding_file = self
            .read_file(&job, "bindings.json", SMALL)?
            .ok_or(JournalError::Interrupted)?;
        self.control.record(binding_file.bytes())?;
        let bindings: Bindings = parse(binding_file.bytes())?;
        if bindings.version != accepted.version
            || bindings.operation_id != operation_id
            || bindings.intent_hash != intent_hash
            || accepted.bindings_hash != bindings.hash(binding_file.bytes())?
            || canonical(&bindings)? != binding_file.bytes()
        {
            return Err(JournalError::Corrupt);
        }
        bindings.validate_launch(accepted.version, &self.scope_hash, operation_id, &intent)?;
        partial |= match &bindings.docker_launch_profile {
            Some(_) => launch_entries.as_ref().is_none_or(|entries| {
                entries.len() != 1
                    || entries[0].directory
                    || entries[0].name != crate::runtime::launch_profile::FILE
                    || entries[0].bytes != 3
            }),
            None => launch_entries.is_some(),
        };
        validate_binding_metadata(&intent, &bindings.binding)?;
        // A valid expected blob alone does not make the credential directory
        // complete. Compare its entire metadata inventory with the manifest,
        // without opening any blob or discarding confirmed stop projections.
        partial |= match bindings.binding.kind() {
            BindingKindV1::None => binding_entries
                .as_ref()
                .is_some_and(|entries| !entries.is_empty()),
            BindingKindV1::Manual | BindingKindV1::Provider => {
                binding_entries.as_ref().is_none_or(|entries| {
                    entries.len() != 1
                        || entries[0].directory
                        || Some(entries[0].name.as_str()) != bindings.binding.file_name()
                })
            }
        };
        if bindings.binding.kind() != BindingKindV1::None {
            // Presence of a safe metadata entry is diagnostic only. No secret
            // contents, digest or credential validity are asserted by recovery.
            let name = bindings.binding.file_name().ok_or(JournalError::Corrupt)?;
            match fscheck(job.persistent_child("bindings", false)) {
                Ok(Some(directory)) => {
                    if !matches!(
                        directory.private_entry(std::ffi::OsStr::new(name)),
                        Ok(Some(_))
                    ) {
                        partial = true;
                    }
                }
                _ => partial = true,
            }
        }
        let current: Current = self.read_record(&job, "current.json", SMALL)?;
        if current.version != 1
            || current.operation_id != operation_id
            || current.intent_hash != intent_hash
            || current.head.revision >= u64::from(self.limits.revisions)
        {
            return Err(JournalError::Corrupt);
        }
        valid_hash(&current.head.hash).map_err(|_| JournalError::Corrupt)?;
        partial |= revisions
            .iter()
            .any(|revision| *revision > current.head.revision);
        let verifier = confirmed::ChainVerifierV1::new_with_launch_profile(
            &self.scope,
            &self.control,
            &intent,
            &bindings.binding,
            &accepted.initial_checkpoint,
            bindings.docker_launch_profile.as_ref(),
        )?;
        let (mut verifier, mut fingerprints) = match previous_prefix {
            Some(prefix)
                if prefix.operation_id == accepted.operation_id
                    && prefix.intent_hash == accepted.intent_hash
                    && prefix.bindings_hash == accepted.bindings_hash
                    && prefix.initial == accepted.initial_checkpoint
                    && prefix.fingerprints.len() as u64 <= current.head.revision + 1
                    && self.revalidate_prefix(&job, &prefix.fingerprints)? =>
            {
                (
                    verifier.with_verified_prefix(prefix.confirmed),
                    prefix.fingerprints,
                )
            }
            _ => (verifier, Vec::new()),
        };
        for revision in fingerprints.len() as u64..=current.head.revision {
            let file = self
                .read_file(&job, &revision_name(revision), CHECKPOINT)?
                .ok_or(JournalError::Interrupted)?;
            verifier.push(revision, file.bytes())?;
            fingerprints.push(file.digest().to_owned());
        }
        let confirmed = verifier.finish(&current.head)?;
        let updated_prefix = Some(super::VerifiedPrefix {
            operation_id: accepted.operation_id,
            intent_hash: accepted.intent_hash.clone(),
            bindings_hash: accepted.bindings_hash.clone(),
            initial: accepted.initial_checkpoint.clone(),
            fingerprints,
            confirmed: confirmed.clone(),
        });
        // Historical V1 managed execution has no durable supervision Arm. A
        // later empty runner checkpoint cannot prove that execution has stopped.
        partial |= confirmed.legacy_managed_seen;
        let cancel_command_ids = confirmed
            .payload
            .lifecycle()
            .map_or_else(Vec::new, |value| {
                value
                    .commands()
                    .iter()
                    .filter(|command| {
                        matches!(command.request(), LocalCommandRequestV1::CancelRequested)
                    })
                    .map(|command| command.command_id())
                    .collect::<Vec<_>>()
            });
        let mut stops = Vec::new();
        let mut pending_arms = 0_usize;
        if let Some(value) = confirmed.payload.supervised() {
            for (index, operation) in value.supervision().operations().iter().enumerate() {
                self.check_budget()?;
                // WorkerClaim and HelperClaim already require a prior ACKed Arm
                // in V2 validation. Its older generic StartClaim mutation does
                // not: retain that uncovered execution as incomplete as well.
                // Created without any claim remains a known pre-start state.
                if let SupervisionOperationV1::WorkerMutation { request, .. } = operation
                    && matches!(request.transition, WorkerTransitionV1::StartClaim { .. })
                    && !value.supervision().operations()[..index]
                        .iter()
                        .any(|prior| {
                            matches!(prior, SupervisionOperationV1::Arm {
                            request: arm, response: Some(_), ..
                        } if matches!(arm.subject, ArmSubjectV1::Worker)
                            && arm.worker_id == request.worker_id
                            && arm.attempt_id == request.attempt_id)
                        })
                {
                    partial = true;
                }
                let SupervisionOperationV1::Arm {
                    owned,
                    request,
                    response,
                    ..
                } = operation
                else {
                    continue;
                };
                let Some(response) = response else {
                    pending_arms += 1;
                    partial = true;
                    continue;
                };
                if canonical(request)? != canonical(&response.arm)? {
                    return Err(JournalError::Corrupt);
                }
                response
                    .receipt
                    .validate_for_arm(request)
                    .map_err(|_| JournalError::Corrupt)?;
                let authority = confirmed
                    .payload
                    .runner()
                    .broker_context()
                    .binding
                    .ok_or(JournalError::Corrupt)?;
                if authority.invocation.is_none() {
                    return Err(JournalError::Corrupt);
                }
                let cancel_after_arm = match cancel_command_ids.last() {
                    Some(command_id) => {
                        let boundary = confirmed
                            .cancel_boundaries
                            .get(command_id)
                            .ok_or(JournalError::Corrupt)?;
                        (index < *boundary).then_some(*command_id)
                    }
                    None => None,
                };
                let retirement = confirmed
                    .payload
                    .retirement()
                    .and_then(|value| {
                        value.retirements().iter().find(|entry| {
                            entry.request().identity().arm().operation_id == request.operation_id
                        })
                    })
                    .cloned();
                if retirement
                    .as_ref()
                    .is_some_and(|entry| entry.finalized().is_some())
                {
                    continue;
                }
                let full3_binding = confirmed
                    .payload
                    .retirement()
                    .and_then(|value| {
                        value
                            .bindings()
                            .iter()
                            .find(|entry| entry.arm_id().to_string() == request.operation_id)
                    })
                    .cloned();
                let observed_terminal =
                    crate::broker::retirement_checkpoint::is_arm_acknowledged_terminal(
                        value.supervision(),
                        confirmed.payload.runner().broker_context().worker,
                        request,
                        &response.receipt,
                    )?;
                stops.push(RecoveredStopV1 {
                    arm: request.clone(),
                    receipt: response.receipt.clone(),
                    authority: authority.clone(),
                    owned: owned.clone(),
                    cancel_after_arm,
                    birth_index: index,
                    full3_binding,
                    retirement,
                    observed_terminal,
                });
            }
        }
        fscheck(job.revalidate())?;
        if self.synchronize() {
            io(job.sync())?;
            io(self.jobs.sync())?;
            io(self.directory.sync())?;
        }
        self.check_shared()?;
        let retirements = confirmed
            .payload
            .retirement()
            .map_or_else(Vec::new, |value| value.retirements().to_vec());
        let settled_for_fresh_genesis = !partial
            && stops.is_empty()
            && pending_arms == 0
            && retirements.iter().all(|entry| entry.finalized().is_some())
            && job_checkpoint_settled_for_fresh_genesis(&confirmed.payload, &cancel_command_ids);
        Ok((
            Some(RecoveredJobV1 {
                operation_id,
                head: current.head,
                managed_workspace: confirmed.payload.runner().broker_context().managed,
                cancel_command_ids,
                stops,
                chain: confirmed.chain,
                command_receipts: confirmed.command_receipts,
                outbox_receipts: confirmed.outbox_receipts,
                cancel_boundaries: confirmed.cancel_boundaries,
                pending_arms,
                settled_for_fresh_genesis,
                retirements,
                metadata: Some(Box::new(StopMetadata {
                    intent,
                    binding: bindings.binding,
                    launch_binding: bindings.docker_launch_profile,
                    checkpoint: confirmed.payload,
                    legacy_managed_seen: confirmed.legacy_managed_seen,
                    last_cancel_operations: confirmed.last_cancel_operations,
                })),
            }),
            None,
            partial,
            updated_prefix,
        ))
    }
}

/// Conservative proof that a verified accepted job checkpoint with zero
/// unretired/pending Arms has reached a durable terminal or settled pre-start
/// state so a fresh Full3 guardian may open new admissions on cold restart
/// without abandoning any live runtime or mid-flight operation.
fn job_checkpoint_settled_for_fresh_genesis(
    checkpoint: &LoadedCheckpoint,
    cancel_command_ids: &[Uuid],
) -> bool {
    use crate::broker::lifecycle::LocalFailurePhaseV1;

    if checkpoint.runner().broker_context().managed {
        return false;
    }
    if checkpoint.supervised().is_some_and(|sup| {
        sup.supervision()
            .operations()
            .iter()
            .any(|op| !op.has_response())
    }) {
        return false;
    }
    let worker = checkpoint.runner().broker_context().worker;
    if let Some(worker) = worker {
        if worker.allocation_inconsistent {
            return false;
        }
        match worker.state {
            WorkerStateV1::Terminal | WorkerStateV1::Cancelled => return !worker.quota_held,
            WorkerStateV1::Created
            | WorkerStateV1::StartIssued
            | WorkerStateV1::Running
            | WorkerStateV1::Stopping
            | WorkerStateV1::InDoubt => return false,
            WorkerStateV1::Reserved | WorkerStateV1::Preparing => {
                if worker.attempt.container_id.is_some() {
                    return false;
                }
            }
        }
    }
    // No worker ever started (worker absent or Reserved/Preparing without
    // container_id): require explicit durable settlement (cancel, pre-start
    // failure without post-start activity, or policy denial).
    let has_worker_activity = checkpoint.supervised().is_some_and(|sup| {
        sup.supervision().operations().iter().any(|op| match op {
            SupervisionOperationV1::Arm { request, .. } => {
                matches!(&request.subject, ArmSubjectV1::Worker)
            }
            SupervisionOperationV1::WorkerClaim { .. }
            | SupervisionOperationV1::WorkerMutation { .. } => true,
            _ => false,
        })
    });
    if has_worker_activity {
        return false;
    }
    if !cancel_command_ids.is_empty() {
        return true;
    }
    let has_prestart_failure = checkpoint.lifecycle().is_some_and(|lc| {
        let any_failure = lc
            .commands()
            .iter()
            .any(|cmd| matches!(cmd.request(), LocalCommandRequestV1::FailureObserved { .. }));
        let any_post_start_failure = lc.commands().iter().any(|cmd| {
            matches!(
                cmd.request(),
                LocalCommandRequestV1::FailureObserved {
                    phase: LocalFailurePhaseV1::Worker
                        | LocalFailurePhaseV1::FinalScan
                        | LocalFailurePhaseV1::Export
                        | LocalFailurePhaseV1::Cleanup,
                    ..
                }
            )
        });
        any_failure && !any_post_start_failure
    });
    if has_prestart_failure {
        return true;
    }
    checkpoint.supervised().is_some_and(|sup| {
        sup.supervision().operations().iter().any(|op| {
            matches!(
                op,
                SupervisionOperationV1::Decision {
                    response: Some(answer),
                    ..
                } if answer.decision().outcome == crate::model::Outcome::Deny
            )
        })
    })
}

/// Metadata-only counterpart of the checks in load_binding. It cannot qualify a
/// credential's contents and never calls a credential parser or opens its blob.
fn validate_binding_metadata(
    intent: &ExecutionIntentV1,
    binding: &BindingManifestV1,
) -> JournalResult<()> {
    let options = intent.initial_options().run_options();
    if binding.kind() == BindingKindV1::None {
        return if options.secret_env_file.is_none() && intent.provider_credential().is_none() {
            Ok(())
        } else {
            Err(JournalError::Corrupt)
        };
    }
    if binding.binding_id().is_none_or(|id| id.is_nil()) || binding.stored_bytes() == 0 {
        return Err(JournalError::Corrupt);
    }
    for value in [
        binding.source_sha(),
        binding.stored_sha(),
        binding.handoff_sha(),
    ] {
        valid_hash(value.ok_or(JournalError::Corrupt)?).map_err(|_| JournalError::Corrupt)?;
    }
    match binding.kind() {
        BindingKindV1::None => Err(JournalError::Corrupt),
        BindingKindV1::Manual => {
            if intent.provider_credential().is_some()
                || options.secret_env_file.is_none()
                || binding.file_name() != Some("manual-env-v1.bin")
                || binding.stored_bytes() > 64 * 1024
                || binding.stored_sha() != binding.handoff_sha()
                || binding.names().is_empty()
            {
                return Err(JournalError::Corrupt);
            }
            let mut names = HashSet::new();
            for name in binding.names() {
                if name.is_empty()
                    || name.len() > 128
                    || !names.insert(name)
                    || !name.bytes().all(|byte| {
                        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                    })
                    || name.as_bytes()[0].is_ascii_digit()
                    || [
                        "JEV_API_KEY",
                        "JEV_API_KEY_FILE",
                        "PATH",
                        "HOME",
                        "LD_PRELOAD",
                        "LD_LIBRARY_PATH",
                        "NODE_OPTIONS",
                        "PYTHONPATH",
                        "BASH_ENV",
                        "ENV",
                    ]
                    .contains(&name.as_str())
                {
                    return Err(JournalError::Corrupt);
                }
            }
            Ok(())
        }
        BindingKindV1::Provider => {
            let reference = intent.provider_credential().ok_or(JournalError::Corrupt)?;
            let resolution = intent
                .request_data()
                .provider_resolution
                .as_ref()
                .ok_or(JournalError::Corrupt)?;
            if options.secret_env_file.is_some()
                || binding.binding_id() != Some(reference.binding_id())
                || binding.file_name() != Some(reference.file_name())
                || binding.stored_sha() != Some(reference.digest())
                || binding.source_sha() != Some(reference.digest())
                || binding.stored_bytes() > 512 * 1024
                || binding.names() != [crate::provider::BOOTSTRAP_ENV]
                || binding.names() != resolution.credential_names
            {
                return Err(JournalError::Corrupt);
            }
            Ok(())
        }
    }
}
