//! Wire contract of one owned provider-activity batch, for the
//! `ProviderActivity` member of the owned broker-execution profile
//! (`workers/{id}/provider-activity`).
//!
//! The authenticated owned broker posts masked events that its private spool
//! already holds, each with its spool position. The route names the worker
//! and the body its attempt, only as selectors: the control plane accepts a
//! batch when that attempt's execution authority belongs to the broker's
//! current grant. The tenant comes from the credential and the session from
//! the worker's durable admission; every event id must be the spool identity
//! of that session and position. Provider records stay `declared`; the
//! collector's own channel facts keep the provenance it gave them, within a
//! closed shape. Nothing here proves that a tool ran, that a file changed or
//! that a sub-agent exists, and nothing grants a permission.
use crate::model::Event;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

pub const OWNED_PROVIDER_ACTIVITY_VERSION_V1: u32 = 1;
/// Same bounds as the batch the forwarder builds.
pub const MAX_OWNED_PROVIDER_ACTIVITY_EVENTS: usize = 64;
/// The shared control transport bound of one request body.
pub const MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES: usize = 16 * 1024;

/// Kinds a live Claude Code or Codex adapter emits.
const PROVIDER_KINDS: [&str; 10] = [
    "session.declared",
    "agent.declared",
    "delegation.declared",
    "message.declared",
    "reasoning.declared",
    "plan.declared",
    "file.declared",
    "tool.requested",
    "tool.result",
    "usage.reported",
];
/// Live adapters feeding the broker collector, and their native coverage.
const PROVIDER_SOURCES: [&str; 2] = ["claude-adapter", "codex-adapter"];
const PROVIDER_COVERAGE: &str = "native";
/// The broker collector's facts about its own channels, budgets and losses.
const COLLECTOR_SOURCE: &str = "runner";
/// Data keys of each collector fact, beside its `activity` stamp.
const CHANNEL_KEYS: [&str; 3] = ["channel", "state", "reason"];
const LOSS_KEYS: [&str; 7] = [
    "channel",
    "count",
    "bytes",
    "reason",
    "reporter",
    "max_events",
    "max_bytes",
];
const COVERAGE_KEYS: [&str; 16] = [
    "version",
    "client",
    "interactive",
    "client_version_label",
    "stdout",
    "hook",
    "hook_channel",
    "spooled_events",
    "spooled_bytes",
    "delivered_events",
    "budget",
    "budget_exhausted",
    "audit_unavailable",
    "stalled",
    "complete",
    "reason",
];
/// The trusted stamp the collector adds to every event.
const ACTIVITY_KEYS: [&str; 9] = [
    "version",
    "channel",
    "record_seq",
    "client",
    "interactive",
    "client_version_label",
    "worker_id",
    "attempt_id",
    "received_at",
];
/// Added by the control plane before persistence; never accepted from a body.
pub const DELIVERY_KEY: &str = "delivery";

/// One spooled event and its position in the session spool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProviderActivityEventV1 {
    pub seq: u64,
    pub event: Event,
}

/// One bounded batch, in spool order.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProviderActivityRequestV1 {
    pub version: u32,
    pub attempt_id: String,
    pub events: Vec<OwnedProviderActivityEventV1>,
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| !id.is_nil() && id.hyphenated().to_string() == value)
}

fn keys_within(data: &Map<String, Value>, allowed: &[&str]) -> bool {
    data.keys()
        .all(|key| key == "activity" || allowed.contains(&key.as_str()))
}

impl OwnedProviderActivityRequestV1 {
    /// Pure validation for the worker named by the route. The Store then
    /// checks the attempt, its authority, the session, the event identities
    /// and the correlation fields against durable state.
    pub fn validate(&self, worker_id: &str) -> Result<()> {
        ensure!(
            self.version == OWNED_PROVIDER_ACTIVITY_VERSION_V1
                && canonical_uuid(worker_id)
                && canonical_uuid(&self.attempt_id)
                && (1..=MAX_OWNED_PROVIDER_ACTIVITY_EVENTS).contains(&self.events.len()),
            "invalid owned provider activity batch"
        );
        let mut ids = BTreeSet::new();
        let mut previous = 0;
        for entry in &self.events {
            // Strictly increasing spool positions and unique identities.
            ensure!(
                entry.seq > previous && ids.insert(entry.event.id.as_str()),
                "owned provider activity positions are not strictly increasing"
            );
            previous = entry.seq;
            self.validate_event(worker_id, &entry.event)?;
        }
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES,
            "owned provider activity batch exceeds its bound"
        );
        Ok(())
    }

    fn validate_event(&self, worker_id: &str, event: &Event) -> Result<()> {
        event.validate()?;
        let data = event.data.as_object();
        let shape = match (event.kind.as_str(), data) {
            (kind, Some(_)) if PROVIDER_KINDS.contains(&kind) => {
                PROVIDER_SOURCES.contains(&event.source.as_str())
                    && event.provenance == "declared"
                    && event.coverage == PROVIDER_COVERAGE
                    // Only a declared tool result carries a result object.
                    && (event.result.is_none()
                        || kind == "tool.result"
                            && event.result.as_ref().is_some_and(Value::is_object))
            }
            ("activity.channel", Some(data)) => {
                self.collector(event, &["observed"]) && keys_within(data, &CHANNEL_KEYS)
            }
            ("activity.loss", Some(data)) => {
                // A loss reported by the worker helper stays declared.
                self.collector(event, &["observed", "declared"]) && keys_within(data, &LOSS_KEYS)
            }
            ("activity.coverage", Some(data)) => {
                self.collector_with_coverage(event, &["observed", "partial"])
                    && keys_within(data, &COVERAGE_KEYS)
            }
            _ => false,
        };
        ensure!(shape, "provider activity event is outside its closed shape");
        // No event names a decision, an executable command or a parent agent;
        // the session is always present and compared by the Store.
        ensure!(
            event.decision.is_none()
                && event.command.is_none()
                && event.parent_agent_id.is_none()
                && event
                    .session_id
                    .as_deref()
                    .is_some_and(|session| !session.is_empty())
                && data.is_some_and(|data| !data.contains_key(DELIVERY_KEY)),
            "provider activity event names a reserved field"
        );
        // The collector stamps every event with its trusted attempt.
        let activity = event
            .data
            .get("activity")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow::anyhow!("provider activity stamp is absent"))?;
        ensure!(
            activity
                .keys()
                .all(|key| ACTIVITY_KEYS.contains(&key.as_str()))
                && activity.get("worker_id").and_then(Value::as_str) == Some(worker_id)
                && activity.get("attempt_id").and_then(Value::as_str)
                    == Some(self.attempt_id.as_str()),
            "provider activity stamp names another attempt"
        );
        Ok(())
    }

    fn collector(&self, event: &Event, provenance: &[&str]) -> bool {
        event.source == COLLECTOR_SOURCE
            && provenance.contains(&event.provenance.as_str())
            && event.coverage == "observed"
            && event.result.is_none()
    }

    fn collector_with_coverage(&self, event: &Event, coverage: &[&str]) -> bool {
        event.source == COLLECTOR_SOURCE
            && event.provenance == "observed"
            && coverage.contains(&event.coverage.as_str())
            && event.result.is_none()
    }
}

/// Stored row of one submitted event, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProviderActivityStoredV1 {
    pub seq: u64,
    pub id: String,
    pub audit_seq: i64,
}

/// Positive outcome, built only after every event is durable in the tenant's
/// audit (or already was, with identical content, for an exact replay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProviderActivityResultV1 {
    pub version: u32,
    pub worker_id: String,
    pub attempt_id: String,
    /// From the worker's durable admission, not from the request.
    pub session_id: String,
    /// The authenticated broker recorded on each stored event.
    pub broker_id: String,
    pub stored: Vec<OwnedProviderActivityStoredV1>,
}

impl OwnedProviderActivityResultV1 {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == OWNED_PROVIDER_ACTIVITY_VERSION_V1
                && canonical_uuid(&self.worker_id)
                && canonical_uuid(&self.attempt_id)
                && canonical_uuid(&self.session_id)
                && canonical_uuid(&self.broker_id)
                && (1..=MAX_OWNED_PROVIDER_ACTIVITY_EVENTS).contains(&self.stored.len())
                && self.stored.iter().all(|row| row.audit_seq > 0),
            "invalid owned provider activity result"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES,
            "owned provider activity result exceeds its bound"
        );
        Ok(())
    }

    /// The publisher's acknowledgement: the same worker and attempt, the
    /// session of every submitted event, and one stored row per submitted
    /// position and identity, in order.
    pub fn acknowledges(&self, worker_id: &str, request: &OwnedProviderActivityRequestV1) -> bool {
        self.validate().is_ok()
            && self.worker_id == worker_id
            && self.attempt_id == request.attempt_id
            && self.stored.len() == request.events.len()
            && self
                .stored
                .iter()
                .zip(&request.events)
                .all(|(row, entry)| row.seq == entry.seq && row.id == entry.event.id)
            && request
                .events
                .iter()
                .all(|entry| entry.event.session_id.as_deref() == Some(self.session_id.as_str()))
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
