//! Descriptive replay for the runner-recovery branch of a flow record.
//! The declared reporter must match a binding at the report sequence. The
//! ticket, quiescence and original channel still require independent evidence.
use super::{AuthorityReceiptV1, MAX_HISTORY, SuffixFailure};
use crate::audit::{review_binding, row_event, workload};
use crate::control::egress_flow::{
    DigestV1, EVENT_BYTES, EventRefV1, FEATURE_CONTRACT, FlowKeyV1, IdV1, PhaseInputV1,
    PhaseRequestV1, QuiescenceDescriptionV1, ReductionTargetV1, UtcTimeV1, ValidateV1,
};
use crate::model::Event;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(all(test, unix))]
mod tests;

fn require(matches: bool) -> anyhow::Result<()> {
    anyhow::ensure!(matches, SuffixFailure::FlowHistoryMismatch);
    Ok(())
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryKind {
    RunnerRecovery,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runner {
    reporter: RecoveryKind,
    credential_id: IdV1,
    binding_id: IdV1,
    binding_revision: u64,
    binding_digest: DigestV1,
    recovery_ticket: IdV1,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "reporter", rename_all = "snake_case", deny_unknown_fields)]
enum BrokerReporter {
    Broker {
        credential_id: IdV1,
        binding_revision: u64,
        grant_revision: u64,
    },
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Route {
    Reduction,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Allowed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reduction {
    version: u32,
    key: FlowKeyV1,
    request: PhaseRequestV1,
    input_hash: DigestV1,
    reporter: Runner,
    route: Route,
    disposition: Disposition,
    observed_at: UtcTimeV1,
    not_after: UtcTimeV1,
    granted_duration_ms: u64,
    native_delivery: (),
}

struct Source {
    tenant: String,
    id: Uuid,
    namespace: Uuid,
}

impl Source {
    fn from_genesis(db: &Connection, genesis: &AuthorityReceiptV1) -> anyhow::Result<Self> {
        let (tenant, source, namespace): (String,String,String) = db.query_row(
            "SELECT json_extract(payload,'$.data.tenant_id'),json_extract(payload,'$.data.source_id'),
                json_extract(payload,'$.data.namespace') FROM events
             WHERE seq=?1 AND hash=?2 AND kind='control.egress_flow.genesis'",
            params![genesis.seq,genesis.hash], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        )?;
        Ok(Self {
            tenant,
            id: Uuid::parse_str(&source)?,
            namespace: Uuid::parse_str(&namespace)?,
        })
    }
}

/// Incremental for one tenant and ordered reports. The excluded event at
/// `before` remains eligible for the next report's prefix.
struct Bindings<'a> {
    source: &'a Source,
    projection: review_binding::Projection,
    through: i64,
    count: usize,
}

impl<'a> Bindings<'a> {
    fn new(source: &'a Source) -> Self {
        Self {
            source,
            projection: review_binding::Projection::default(),
            through: 0,
            count: 0,
        }
    }
    fn advance(&mut self, db: &Connection, before: i64) -> anyhow::Result<()> {
        require(before > self.through)?;
        let mut query = db.prepare(
            "SELECT seq,received_at,prev_hash,hash,payload,id,kind FROM events
             WHERE seq>?1 AND seq<?2 AND (lower(kind) GLOB 'control.review_binding.*'
                 OR lower(kind)='control.review_binding') ORDER BY seq",
        )?;
        let mut rows = query.query(params![self.through, before])?;
        while let Some(row) = rows.next()? {
            self.count += 1;
            anyhow::ensure!(self.count <= 100_000, SuffixFailure::IncompleteHistory);
            let raw = row.get_ref(4)?.as_str()?;
            require(raw.len() <= 131_072)?;
            let stored = row_event(row)?;
            require(raw == serde_json::to_string(&stored.event)?)?;
            require(
                matches!(
                    stored.event.kind.as_str(),
                    "control.review_binding.provisioned" | "control.review_binding.revoked"
                ) && row.get_ref(5)?.as_str()? == stored.event.id
                    && row.get_ref(6)?.as_str()? == stored.event.kind,
            )?;
            self.projection.observe_for_source(
                &stored,
                &self.source.tenant,
                self.source.id,
                self.source.namespace,
            )?;
        }
        self.through = before - 1;
        Ok(())
    }

    fn check(&self, reporter: &Runner) -> anyhow::Result<()> {
        let snapshot = self
            .projection
            .snapshot_at_prefix(reporter.binding_id.as_str())
            .ok_or(SuffixFailure::FlowHistoryMismatch)?;
        require(
            snapshot.binding.active
                && snapshot.policy.active
                && snapshot.binding.tenant_id == self.source.tenant
                && snapshot.binding.control_namespace_uuid == self.source.namespace.to_string()
                && snapshot.binding.credential_id == reporter.credential_id.as_str()
                && snapshot.binding.revision == reporter.binding_revision
                && snapshot.binding_digest == reporter.binding_digest.as_str(),
        )
    }
}

impl Reduction {
    fn check(&self, event: &Event, source: &Source) -> anyhow::Result<()> {
        event.validate()?;
        self.key.validate()?;
        self.request.validate()?;
        let origin = &self.key.context.source;
        require(
            self.version == 1
                && matches!(
                    self.request.input,
                    PhaseInputV1::ResolutionResult { .. }
                        | PhaseInputV1::ConnectionObservation { .. }
                        | PhaseInputV1::Close { .. }
                )
                && self.request.expected_phase_revision > 0
                && self.request.flow == self.key.flow
                && self.request.context_digest == self.key.context.digest()?
                && self.input_hash == self.request.input_hash()?
                && self.observed_at == self.not_after
                && self.granted_duration_ms == 0
                && origin.tenant_id == source.tenant
                && origin.source_id.as_str() == source.id.to_string()
                && origin.control_namespace_uuid.as_str() == source.namespace.to_string()
                && origin.selected_storage_profile_id == "local_posix_flock_v1"
                && origin.feature_contract_version == FEATURE_CONTRACT
                && event.kind == self.request.input.kind()
                && event.id == self.request.phase_operation_id.as_str()
                && event.timestamp == self.observed_at.as_str()
                && event.session_id.as_deref()
                    == Some(self.key.context.binding.session_id.as_str())
                && event.source == "gateway"
                && event.coverage == "native"
                && event.provenance == "observed"
                && event.agent_id.is_none()
                && event.parent_agent_id.is_none()
                && event.project_id.is_none()
                && event.sandbox_id.is_none()
                && event.correlation_id.is_none()
                && event.trace_id.is_none()
                && event.command.is_none()
                && event.result.is_none()
                && event.decision.is_none()
                && event.data == serde_json::to_value(self)?,
        )?;
        if let PhaseInputV1::Close { evidence, .. } = &self.request.input {
            let QuiescenceDescriptionV1::RecoveredQuiescence { ticket_id, .. } = evidence else {
                return Err(SuffixFailure::FlowHistoryMismatch.into());
            };
            require(ticket_id == &self.reporter.recovery_ticket)?;
        }
        Ok(())
    }

    fn check_references(
        &self,
        db: &Connection,
        genesis_seq: i64,
        before: i64,
    ) -> anyhow::Result<()> {
        let referenced = |reference: &EventRefV1, kind: &str| -> anyhow::Result<PhaseRequestV1> {
            let seq = i64::try_from(reference.seq)?;
            require(genesis_seq < seq && seq < before)?;
            let raw: Option<String> = db
                .query_row(
                    "SELECT payload FROM events WHERE seq=?1 AND id=?2 AND hash=?3 AND kind=?4
                 AND length(CAST(payload AS BLOB))<=?5",
                    params![
                        seq,
                        reference.event_id.as_str(),
                        reference.hash.as_str(),
                        kind,
                        EVENT_BYTES as i64
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            let event: Event =
                serde_json::from_str(raw.as_deref().ok_or(SuffixFailure::FlowHistoryMismatch)?)?;
            let key: FlowKeyV1 = serde_json::from_value(event.data["key"].clone())?;
            let request: PhaseRequestV1 = serde_json::from_value(event.data["request"].clone())?;
            require(
                key == self.key
                    && request.expected_phase_revision < self.request.expected_phase_revision
                    && request.flow == self.key.flow
                    && request.context_digest == self.request.context_digest
                    && request.input_hash()?.as_str()
                        == event.data["input_hash"]
                            .as_str()
                            .ok_or(SuffixFailure::FlowHistoryMismatch)?
                    && event.kind == request.input.kind()
                    && event.kind == kind
                    && event.id == reference.event_id.as_str()
                    && event.id == request.phase_operation_id.as_str()
                    && event.session_id.as_deref()
                        == Some(self.key.context.binding.session_id.as_str()),
            )?;
            Ok(request)
        };
        match &self.request.input {
            PhaseInputV1::ResolutionResult { admission, .. }
            | PhaseInputV1::Close {
                target: ReductionTargetV1::ResolutionAdmitted { admission },
                ..
            } => referenced(admission, "control.egress_flow.admitted").map(drop),
            PhaseInputV1::Close {
                target:
                    ReductionTargetV1::ResolutionResult {
                        admission,
                        resolution_result,
                    },
                ..
            } => {
                require(admission.seq < resolution_result.seq)?;
                referenced(admission, "control.egress_flow.admitted")?;
                let result =
                    referenced(resolution_result, "control.egress_flow.resolution_result")?;
                require(
                    matches!(result.input, PhaseInputV1::ResolutionResult { admission: actual, .. } if &actual == admission),
                )
            }
            PhaseInputV1::Close {
                target: ReductionTargetV1::ConnectionDecision { decision },
                ..
            } => referenced(decision, "control.egress_flow.connection_decision").map(drop),
            PhaseInputV1::ConnectionObservation { claim, .. }
            | PhaseInputV1::Close {
                target: ReductionTargetV1::ConnectClaim { claim },
                ..
            } => referenced(claim, "control.egress_flow.connect_claimed").map(drop),
            _ => Err(SuffixFailure::FlowHistoryMismatch.into()),
        }
    }
}

pub(super) fn verify(tx: &Transaction<'_>, genesis: &AuthorityReceiptV1) -> anyhow::Result<()> {
    let source = Source::from_genesis(tx, genesis)?;
    let mut bindings = Bindings::new(&source);
    let mut query = tx.prepare(
        "SELECT seq,received_at,prev_hash,hash,payload,id,kind FROM events
         WHERE seq>?1 AND lower(kind) GLOB 'control.egress_flow.*' ORDER BY seq",
    )?;
    let mut rows = query.query([genesis.seq])?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        count += 1;
        anyhow::ensure!(count <= MAX_HISTORY, SuffixFailure::IncompleteHistory);
        let raw = row.get_ref(4)?.as_str()?;
        require(raw.len() <= EVENT_BYTES)?;
        let stored = row_event(row)?;
        require(
            raw == serde_json::to_string(&stored.event)?
                && row.get_ref(5)?.as_str()? == stored.event.id
                && row.get_ref(6)?.as_str()? == stored.event.kind,
        )?;
        let reporter = &stored.event.data["reporter"];
        match reporter.get("reporter").and_then(serde_json::Value::as_str) {
            Some("broker") => {
                let broker: BrokerReporter = serde_json::from_value(reporter.clone())?;
                let BrokerReporter::Broker {
                    binding_revision,
                    grant_revision,
                    ..
                } = &broker;
                let revisions = 1..=i64::MAX as u64;
                require(
                    revisions.contains(binding_revision)
                        && revisions.contains(grant_revision)
                        && &serde_json::to_value(&broker)? == reporter,
                )?;
                // Broker, channel and clock histories remain mandatory for this branch.
                continue;
            }
            Some("runner_recovery") => {}
            _ => return Err(SuffixFailure::FlowHistoryMismatch.into()),
        }
        let reduction: Reduction = serde_json::from_value(stored.event.data.clone())?;
        reduction.check(&stored.event, &source)?;
        let observed = reduction.observed_at.datetime()?;
        require(observed <= crate::broker_registry::parse_time(&stored.received_at)?)?;
        workload::validate_control_time_floor(tx, observed, Some(stored.seq))?;
        bindings.advance(tx, stored.seq)?;
        bindings.check(&reduction.reporter)?;
        reduction.check_references(tx, genesis.seq, stored.seq)?;
    }
    Ok(())
}
