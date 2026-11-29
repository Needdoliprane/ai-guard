//! Closed refusal codes of audit retention. A refusal never leaves a partial
//! effect on the live store; the detail names what was kept (for example an
//! archive written before a refused commit).
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct RetentionFailure {
    pub code: &'static str,
    pub message: String,
    pub detail: Map<String, Value>,
}

impl RetentionFailure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Map::new(),
        }
    }

    pub(crate) fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(key.to_owned(), value.into());
        self
    }
}

impl std::fmt::Display for RetentionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RetentionFailure {}

/// Codes of the operator contract (`docs/setup/audit-retention`).
pub mod code {
    pub const CAPABILITY_MISSING: &str = "retention_capability_missing";
    pub const CAPABILITY_PRESENT: &str = "retention_capability_present";
    pub const FORMAT_UNSUPPORTED: &str = "retention_requires_format";
    /// A native V1 store (format 15 or 16) carries the capability from its
    /// creation and `install` never alters it. Only format 15 is reachable
    /// through its owned sources; format 16 is not (owned startup refused).
    pub const NATIVE_STORE: &str = "retention_native_store";
    /// Opening the owned sources records a startup incarnation; the operator
    /// attests that the gateway, dashboard and brokers are stopped.
    pub const CONTROL_STOP_REQUIRED: &str = "control_stop_attestation_required";
    /// The head read under one epoch differs under the next one.
    pub const LIVE_HEAD_MOVED: &str = "live_head_moved";
    /// The owner locks are held by a running gateway or another command.
    pub const OWNED_SOURCES_BUSY: &str = "owned_sources_busy";
    /// The owned sources hold no tenant Store for the selected tenant.
    pub const OWNED_TENANT_MISSING: &str = "owned_tenant_source_missing";
    /// R12 verified backup of a native Store (`audit-backup`).
    pub const BACKUP_REQUIRES_FORMAT: &str = "backup_requires_native_format";
    pub const BACKUP_DESTINATION_NOT_NEW: &str = "backup_destination_not_new";
    pub const BACKUP_DESTINATION_UNAVAILABLE: &str = "backup_destination_unavailable";
    pub const BACKUP_DESTINATION_RESERVED: &str = "backup_destination_reserved";
    pub const BACKUP_WRITE_FAILED: &str = "backup_write_failed";
    pub const BACKUP_HEAD_DRIFT: &str = "backup_head_drift";
    pub const BACKUP_INVALID: &str = "backup_invalid";
    pub const BACKUP_UNAVAILABLE: &str = "backup_unavailable";
    pub const BACKUP_MANIFEST_INVALID: &str = "backup_manifest_invalid";
    pub const BACKUP_MANIFEST_MISMATCH: &str = "backup_manifest_mismatch";
    pub const BACKUP_DIGEST_MISMATCH: &str = "backup_digest_mismatch";
    pub const BACKUP_TENANT_MISMATCH: &str = "backup_tenant_mismatch";
    pub const BACKUP_SOURCE_MISMATCH: &str = "backup_source_mismatch";
    pub const POLICY_INVALID: &str = "policy_invalid";
    pub const PLAN_MISMATCH: &str = "plan_mismatch";
    pub const NOTHING_TO_RECLAIM: &str = "nothing_to_reclaim";
    pub const RANGE_INVALID: &str = "range_invalid";
    pub const AUDIT_CHAIN_INVALID: &str = "audit_chain_invalid";
    pub const DESTINATION_NOT_NEW: &str = "archive_destination_not_new";
    pub const DESTINATION_UNAVAILABLE: &str = "archive_destination_unavailable";
    pub const DESTINATION_RESERVED: &str = "archive_destination_reserved";
    pub const ARCHIVE_WRITE_FAILED: &str = "archive_write_failed";
    pub const ARCHIVE_UNVERIFIED: &str = "archive_unverified";
    pub const COMMIT_UNCONFIRMED: &str = "retention_commit_unconfirmed";
    pub const RECLAIM_REFERENCED_EVENT: &str = "reclaim_referenced_event";
    pub const SNAPSHOT_TOO_LARGE: &str = "snapshot_too_large";
    pub const ARCHIVE_MISSING: &str = "archive_missing";
    pub const ARCHIVE_UNAVAILABLE: &str = "archive_unavailable";
    pub const ARCHIVE_MANIFEST_INVALID: &str = "archive_manifest_invalid";
    pub const ARCHIVE_MANIFEST_MISMATCH: &str = "archive_manifest_mismatch";
    pub const ARCHIVE_DIGEST_MISMATCH: &str = "archive_digest_mismatch";
    pub const ARCHIVE_CHAIN_INVALID: &str = "archive_chain_invalid";
    pub const RETAINED_EVENT_DIVERGES: &str = "retained_event_diverges";
    pub const UNACCOUNTED_LOSS: &str = "unaccounted_loss";
    pub const DUPLICATE_EVENT_ID: &str = "duplicate_event_id";
    pub const SNAPSHOT_MISMATCH: &str = "snapshot_mismatch";
    pub const EXPORT_DIVERGES: &str = "export_diverges";
    pub const EVENT_PREDATES_ARCHIVE: &str = "event_predates_archive";
    pub const CHECKPOINT_LOG_UNAVAILABLE: &str = "checkpoint_log_unavailable";
    /// G06/R2 read-only selection of a closed worker (first slice).
    pub const SEAL_WORKER_NOT_FOUND: &str = "seal_worker_not_found";
    pub const SEAL_CLOSURE_INCOMPLETE: &str = "seal_closure_incomplete";
    pub const SEAL_BROKER_HEAD_INCOMPLETE: &str = "seal_broker_head_incomplete";
    pub const SEAL_HEAD_DRIFT: &str = "seal_head_drift";
}

/// The refusal carried by typed context or the underlying error chain.
pub fn refusal(error: &anyhow::Error) -> Option<&RetentionFailure> {
    error.downcast_ref::<RetentionFailure>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<RetentionFailure>())
    })
}
