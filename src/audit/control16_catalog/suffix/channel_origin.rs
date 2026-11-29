//! Descriptive evidence for emission at a channel phase. A reduction can
//! outlive the configuration, grant or runtime of the original emission.
use super::*;
use crate::audit::supervision_admission;
use crate::control::egress_channel::{
    CHANNEL_EVENT_BYTES, ChannelClaimRequestV1, ChannelObservationRequestV1,
    EgressBootstrapContextV1,
};
use crate::control::egress_flow::{DigestV1, EventRefV1, UtcTimeV1, commitment};

#[cfg(all(test, unix))]
#[path = "channel_origin/tests.rs"]
mod tests;
#[cfg(all(test, unix))]
pub(in crate::audit) use tests::assert_owned_configuration_prefix;

/// Only this module constructs the prefix, after matching the phase to its
/// stored request in the same native transaction that verified the E1 ledger.
pub(in crate::audit) struct EmissionPolicyPrefix<'view, 'db> {
    tx: &'view Transaction<'db>,
    context: &'view EgressBootstrapContextV1,
    at: chrono::DateTime<chrono::Utc>,
    before: i64,
}
impl<'db> EmissionPolicyPrefix<'_, 'db> {
    pub(in crate::audit) fn transaction(&self) -> &Transaction<'db> {
        self.tx
    }
    pub(in crate::audit) fn context(&self) -> &EgressBootstrapContextV1 {
        self.context
    }
    pub(in crate::audit) fn boundary(&self) -> (chrono::DateTime<chrono::Utc>, i64) {
        (self.at, self.before)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum EmittingChange {
    Claim {
        request: Box<ChannelClaimRequestV1>,
    },
    Observe {
        request: Box<ChannelObservationRequestV1>,
    },
}

fn verify_policy_request(
    event: &Event,
    context: &EgressBootstrapContextV1,
    phase: &EventRefV1,
) -> anyhow::Result<()> {
    let change: EmittingChange = serde_json::from_value(event.data["change"].clone())?;
    invalid(serde_json::to_value(&change)? == event.data["change"])?;
    let hash = match change {
        EmittingChange::Claim { request } => {
            invalid(
                event.kind == "control.egress_channel.claimed"
                    && request.operation_id == phase.event_id
                    && request.context == *context,
            )?;
            request.input_hash()?
        }
        EmittingChange::Observe { request } => {
            invalid(
                event.kind == "control.egress_channel.observed"
                    && request.operation_id == phase.event_id
                    && request.context_digest == context.digest()?
                    && request.claim.event_id == request.claim_operation_id
                    && request.claim.seq < phase.seq,
            )?;
            request.input_hash()?
        }
    };
    invalid(event.data["input_hash"].as_str() == Some(hash.as_str()))
}

impl Native16WorkerHistory<'_, '_> {
    /// E1 replacements active at this recorded channel emission, in tenant,
    /// session order. Channel attribution and native delivery need their own
    /// replay. A reduction can follow a policy change or expiry.
    pub(in crate::audit) fn emission_policy_receipts_at(
        &self,
        context: &EgressBootstrapContextV1,
        phase: &EventRefV1,
    ) -> anyhow::Result<(egress::EgressPolicyReceiptV1, egress::EgressPolicyReceiptV1)> {
        context.validate()?;
        phase.validate()?;
        let seq = i64::try_from(phase.seq)?;
        self.require_source_before(&context.source, seq)?;
        let stored = self
            .tx
            .query_row(
                "SELECT seq,received_at,prev_hash,hash,payload FROM events
                 WHERE seq=?1 AND id=?2 AND hash=?3 AND length(CAST(payload AS BLOB))<=?4",
                params![
                    seq,
                    phase.event_id.as_str(),
                    phase.hash.as_str(),
                    i64::try_from(CHANNEL_EVENT_BYTES)?
                ],
                row_event,
            )
            .optional()?
            .context("missing referenced channel emission")?;
        fresh_tenant::verify_native_event_bytes(self.tx, &stored)?;
        let event = &stored.event;
        let data = &event.data;
        event.validate()?;
        invalid(
            event.id == phase.event_id.as_str()
                && event.session_id.as_deref() == Some(context.session_id.as_str())
                && event.source == "gateway"
                && event.provenance == "observed"
                && event.coverage == "native"
                && event.agent_id.is_none()
                && event.parent_agent_id.is_none()
                && event.project_id.is_none()
                && event.sandbox_id.is_none()
                && event.correlation_id.is_none()
                && event.trace_id.is_none()
                && event.command.is_none()
                && event.decision.is_none()
                && event.result.is_none()
                && data["version"].as_u64() == Some(1)
                && data["route"].as_str() == Some("emission")
                && data["context"] == serde_json::to_value(context)?
                && data["observed_at"].as_str() == Some(event.timestamp.as_str()),
        )?;
        verify_policy_request(event, context, phase)?;
        let at = UtcTimeV1::parse(&event.timestamp)?.datetime()?;
        invalid(at <= crate::broker_registry::parse_time(&stored.received_at)?)?;
        workload::validate_control_time_floor(self.tx, at, Some(seq))?;
        egress::emission_policy_receipts_at(EmissionPolicyPrefix {
            tx: self.tx,
            context,
            at,
            before: seq,
        })
    }

    /// Receipt of the last retained Review incarnation preceding this phase.
    /// Its public configuration digest and the private resolver profile have
    /// separate commitments.
    pub(in crate::audit) fn emission_configuration_at(
        &self,
        source: &SourceFactsV1,
        before_seq: i64,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        self.require_source_before(source, before_seq)?;
        configuration_before(
            self.tx,
            self.genesis_seq,
            before_seq,
            &source.configuration_digest,
        )
    }

    /// Join the worker, its historical Arm, the exact start claim and the
    /// recorded Running observation. The broker grant, resolver, policy heads
    /// and channel attachment each need separate evidence.
    pub(in crate::audit) fn emission_worker_arm_at(
        &self,
        context: &EgressBootstrapContextV1,
        before_seq: i64,
    ) -> anyhow::Result<AuthorityReceiptV1> {
        context.validate()?;
        let worker = self
            .worker_at(&context.source, &context.worker_id, before_seq)?
            .context("missing worker at channel phase")?;
        invalid(
            worker.attempt.attempt_id == context.attempt_id.as_str()
                && worker.launch.session_id == context.session_id.as_str()
                && worker.launch.authority_id == context.broker.authority_id
                && worker.launch.network == NetworkV1::None
                && worker
                    .launch
                    .egress
                    .as_ref()
                    .is_some_and(|value| value.profile == EgressProfileV1::BrokerProxyV1)
                && context.execution_generation == 1
                && worker.state == WorkerStateV1::Running
                && worker.quota_held
                && !worker.allocation_inconsistent,
        )?;
        let start_id = worker
            .attempt
            .start_operation_id
            .as_deref()
            .context("missing worker start claim")?;
        let (claim_event, claim_record) =
            self.supervision_record_before(start_id, &context.session_id, before_seq)?;
        let supervision::Input::WorkerClaim(claim) = claim_record.input else {
            anyhow::bail!("worker start does not reference an armed claim");
        };
        let (arm_event, arm) =
            self.worker_arm_before(&context.arm_id, &context.session_id, claim_event.seq)?;
        let receipt = supervision::arm_receipt(&arm, self.namespace.as_str(), &arm_event)?;
        claim.validate_for_arm(&arm)?;
        invalid(
            serde_json::to_value(&receipt)? == serde_json::to_value(&claim.arm_receipt)?
                && claim.worker_id == worker.worker_id
                && claim.attempt_id == worker.attempt.attempt_id
                && worker.attempt.start_emitter_id.as_deref() == Some(claim.emitter_id.as_str())
                && arm.intent_hash == context.intent_hash.as_str()
                && arm.authority_binding_hash == context.broker.authority_binding_digest.as_str()
                && arm.inspection.authority_id == context.broker.authority_id
                && worker.attempt.created_inspection.as_ref() == Some(&arm.inspection),
        )?;
        let observation = worker
            .last_observation
            .as_ref()
            .context("missing worker observation at channel phase")?;
        invalid(
            observation.inspection == arm.inspection
                && observation.status == RuntimeStatusV1::Running
                && observation.running == Some(true)
                && observation.finished_at.is_none()
                && observation.restart_count == Some(0)
                && observation.started_at.is_some()
                && observation.started_at == worker.observed_started_at,
        )?;
        let handle = commitment(
            "ai-guard/e2/runtime-handle/v1",
            &(
                &arm.inspection,
                &arm.authority_binding_hash,
                arm.configuration_fingerprint_version,
                &arm.configuration_fingerprint,
                &observation.started_at,
                observation.restart_count,
            ),
        )?;
        invalid(handle == context.runtime_handle_digest)?;
        Ok(AuthorityReceiptV1 {
            seq: arm_event.seq,
            hash: arm_event.hash,
        })
    }

    fn worker_arm_before(
        &self,
        id: &IdV1,
        session: &IdV1,
        before: i64,
    ) -> anyhow::Result<(StoredEvent, Box<ArmV1>)> {
        let (event, record) = self.supervision_record_before(id.as_str(), session, before)?;
        match record.input {
            supervision::Input::Arm(arm) if matches!(&arm.subject, ArmSubjectV1::Worker) => {
                Ok((event, arm))
            }
            _ => anyhow::bail!("channel phase does not reference a worker Arm"),
        }
    }

    fn supervision_record_before(
        &self,
        operation_id: &str,
        session: &IdV1,
        before: i64,
    ) -> anyhow::Result<(StoredEvent, supervision::Record)> {
        // Supervision event IDs and input operation IDs are distinct. The
        // inherited replay checked the complete operation index against input.
        let stored = self
            .tx
            .query_row(
                "SELECT e.seq,e.received_at,e.prev_hash,e.hash,e.payload
                 FROM worker_mutations m JOIN events e ON e.seq=m.event_seq
                 WHERE m.operation_id=?1 AND m.event_seq>?2 AND m.event_seq<?3",
                params![operation_id, self.genesis_seq, before],
                row_event,
            )
            .optional()?
            .context("missing supervision operation before channel phase")?;
        fresh_tenant::verify_native_event_bytes(self.tx, &stored)?;
        let record = supervision_admission::decode(&stored)?;
        invalid(
            record.input.operation_id() == operation_id
                && stored.event.session_id.as_deref() == Some(session.as_str())
                && stored.event.coverage == "observed"
                && stored.event.project_id.is_none()
                && stored.event.sandbox_id.is_none()
                && stored.event.agent_id.is_none()
                && stored.event.parent_agent_id.is_none()
                && stored.event.correlation_id.is_none()
                && stored.event.trace_id.is_none()
                && stored.event.command.is_none()
                && stored.event.decision.is_none()
                && stored.event.result.is_none()
                && serde_json::to_value(&record)? == stored.event.data,
        )?;
        Ok((stored, record))
    }
}

fn configuration_before(
    db: &Connection,
    after: i64,
    before: i64,
    digest: &DigestV1,
) -> anyhow::Result<AuthorityReceiptV1> {
    // The caller verified the Review chain, anchor and projection on this
    // snapshot. A newer nonmatching incarnation supersedes every older match.
    let stored = db
        .query_row(
            "SELECT seq,received_at,prev_hash,hash,payload FROM events
             WHERE kind=?1 AND seq>?2 AND seq<?3 ORDER BY seq DESC LIMIT 1",
            params![review_authority::INCARNATION_KIND, after, before],
            row_event,
        )
        .optional()?
        .context("missing Review configuration before channel phase")?;
    fresh_tenant::verify_native_event_bytes(db, &stored)?;
    review_authority::marker(&stored.event)?;
    invalid(
        stored.event.data["record"]["control_config_public_digest"].as_str()
            == Some(digest.as_str()),
    )?;
    Ok(AuthorityReceiptV1 {
        seq: stored.seq,
        hash: stored.hash,
    })
}
