//! Human STOP of a native session (coordination decisions H1/T7 of
//! 29 November 2026). Pure data and validation: nothing here authenticates,
//! opens a Store or reaches a broker.
//!
//! A session has at most one STOP. Its audit event identifier is bound to the
//! session, so a later request, under any operation identifier, returns the
//! committed receipt to a still-authorized caller and the first initiator
//! stays recorded. The authorized caller is the session grant's owner (its
//! initiator), or a holder of `stop_session` with a `metadata` share on that
//! grant, in the same tenant and organization.
//!
//! The STOP's effect channel is its audit event: without it nothing is
//! requested. The designated broker reads it through the bounded StopInbox
//! member and records its own durable cancellation before delivering it to
//! the guardian; a launch that was never reserved stays closed.
use super::{hash, invalid, uuid};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Audit kind of the one STOP of a session.
pub const STOP_EVENT_KIND: &str = "control.session_stop.requested";
/// Identifier domain binding the STOP event to its session.
pub const STOP_ID_DOMAIN: &[u8] = b"ai-guard:session-stop:v1";
/// Largest StopInbox page.
pub const MAX_STOP_INBOX_PAGE: u32 = 32;

/// `POST /api/v1/human/owned/sessions/{session_id}/stop` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionStopRequestV1 {
    pub version: u32,
    pub operation_id: Uuid,
}

impl SessionStopRequestV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(self.version == 1 && !self.operation_id.is_nil())
    }
}

/// The right under which the committed STOP was requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStopBasisV1 {
    /// The session grant's owner, its nominative initiator.
    Owner,
    /// A `stop_session` holder with a `metadata` share on the grant.
    StopSession,
}

/// Committed STOP of a session. A replay returns the first STOP's values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionStopReceiptV1 {
    pub version: u32,
    /// Operation of the committed (first) STOP.
    pub operation_id: Uuid,
    /// The STOP's own audit event identifier, bound to the session.
    pub stop_id: String,
    pub session_id: Uuid,
    pub launch_operation_id: Uuid,
    pub basis: SessionStopBasisV1,
    pub audit_seq: i64,
    pub audit_hash: String,
    /// True when this call returned an already committed STOP.
    pub replayed: bool,
}

impl SessionStopReceiptV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(
            self.version == 1
                && !self.operation_id.is_nil()
                && !self.session_id.is_nil()
                && !self.launch_operation_id.is_nil()
                && self.audit_seq > 0,
        )?;
        uuid(&self.stop_id)?;
        hash(&self.audit_hash)
    }
}

/// Bounded read of the STOPs of launches designated to the authenticated
/// broker, after a STOP audit sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedStopInboxRequestV1 {
    pub version: u32,
    pub after_seq: Option<i64>,
    pub limit: u32,
}

impl OwnedStopInboxRequestV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        invalid(
            self.version == 1
                && (1..=MAX_STOP_INBOX_PAGE).contains(&self.limit)
                && self.after_seq.is_none_or(|seq| seq > 0),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedStopInboxEntryV1 {
    pub stop_operation_id: Uuid,
    pub stop_id: String,
    pub launch_operation_id: Uuid,
    pub session_id: Uuid,
    pub stop_audit_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedStopInboxPageV1 {
    pub version: u32,
    pub entries: Vec<OwnedStopInboxEntryV1>,
    /// Cursor for the next page; absent when this page reached the head.
    pub next_after_seq: Option<i64>,
}

/// The STOP event identifier of one session.
pub fn stop_event_id(session_id: Uuid) -> String {
    crate::model::bound_event_id(STOP_ID_DOMAIN, session_id)
}

#[cfg(test)]
#[path = "session_stop_tests.rs"]
mod tests;
