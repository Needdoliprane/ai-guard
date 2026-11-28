//! Source15 can publish a runner's report about an outstanding worker cleanup.
//! The existing mutation hash identifies the input. The audit hash also covers
//! the authenticated reporter, and the receipt identifies that exact event.
use super::*;
use crate::{
    api::AuthenticatedReviewRunnerCredential,
    audit::{human_modern::discovery_generation, review_authority, review_binding},
    control::review_binding::ReviewBindingSnapshotV1,
    human_authority::{HumanSourcesReadEpoch, OwnedSourceToken},
};
use uuid::Uuid;

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportingBinding {
    source_id: Uuid,
    control_namespace_uuid: Uuid,
    tenant_id: String,
    credential_id: Uuid,
    credential_generation: u64,
    binding_id: String,
    binding_revision: u64,
    binding_digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reporter {
    owner_incarnation: Uuid,
    binding: ReportingBinding,
}

impl Reporter {
    fn authenticated(
        source: &OwnedSourceToken,
        credential: &AuthenticatedReviewRunnerCredential,
        verified: &review_binding::VerifiedRunnerReviewBinding<'_, '_>,
    ) -> Self {
        Self {
            owner_incarnation: source.incarnation(),
            binding: ReportingBinding {
                source_id: source.source_id(),
                control_namespace_uuid: credential.control_namespace_uuid(),
                tenant_id: credential.tenant_id().into(),
                credential_id: credential.credential_id(),
                credential_generation: credential.credential_generation(),
                binding_id: verified.binding().binding_id.clone(),
                binding_revision: verified.binding().revision,
                binding_digest: verified.binding_digest().into(),
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupEventV2 {
    version: u32,
    reporting_runner: Reporter,
    worker_record: ControlRecord,
}

pub(super) fn decode(event: &Event) -> anyhow::Result<(ControlRecord, Option<Reporter>)> {
    match event.data["version"].as_u64() {
        Some(1) => Ok((serde_json::from_value(event.data.clone())?, None)),
        Some(2) => {
            let reported: CleanupEventV2 = serde_json::from_value(event.data.clone())?;
            let record = &reported.worker_record;
            let worker = record.worker.as_ref().context("missing cleanup worker")?;
            anyhow::ensure!(
                record.version == 1
                    && record.action == "cleanup_result"
                    && event.kind == "control.worker.transition"
                    && event.id == record.operation_id
                    && event.source == "gateway"
                    && event.provenance == "observed"
                    && event.coverage == "observed"
                    && event.session_id.as_ref() == Some(&worker.launch.session_id)
                    && event.project_id.is_none()
                    && event.sandbox_id.is_none()
                    && event.agent_id.is_none()
                    && event.parent_agent_id.is_none()
                    && event.correlation_id.is_none()
                    && event.trace_id.is_none()
                    && event.command.is_none()
                    && event.decision.is_none()
                    && event.result.is_none()
                    && serde_json::to_value(&reported)? == event.data,
                "invalid attributed cleanup event"
            );
            Ok((reported.worker_record, Some(reported.reporting_runner)))
        }
        _ => anyhow::bail!("unsupported worker event version"),
    }
}

// The parent validates each complete authority and binding record and its SQL
// projection. Retain only what a later cleanup needs at its journal sequence.
#[derive(Deserialize)]
struct Incarnation {
    owner_incarnation: Uuid,
    closure_id: String,
    closure_revision: u64,
    closure_digest: String,
    control_config_public_digest: String,
}

#[derive(Default)]
pub(super) struct History {
    source15: bool,
    anchor: Option<review_authority::SourceAnchorV1>,
    owner: Option<Incarnation>,
    active: Option<ReviewBindingSnapshotV1>,
}

impl History {
    pub(super) fn source15_genesis(&mut self) {
        self.source15 = true;
    }

    pub(super) fn observe_authority(&mut self, event: &Event) -> anyhow::Result<()> {
        let record = event.data["record"].clone();
        match event.kind.as_str() {
            review_authority::ANCHOR_KIND => self.anchor = Some(serde_json::from_value(record)?),
            review_authority::INCARNATION_KIND => {
                self.owner = Some(serde_json::from_value(record)?)
            }
            _ => anyhow::bail!("unexpected cleanup authority record"),
        }
        Ok(())
    }

    pub(super) fn observe_binding(&mut self, event: &Event) -> anyhow::Result<()> {
        let next: ReviewBindingSnapshotV1 = serde_json::from_value(event.data["snapshot"].clone())?;
        if next.binding.active {
            self.active = Some(next);
        } else if self
            .active
            .as_ref()
            .is_some_and(|old| old.binding.binding_id == next.binding.binding_id)
        {
            self.active = None;
        }
        Ok(())
    }

    pub(super) fn verify_result(
        &self,
        record: &ControlRecord,
        reporter: Option<&Reporter>,
        workers: &BTreeMap<String, WorkerV1>,
    ) -> anyhow::Result<()> {
        if record.action != "cleanup_result" {
            return Ok(());
        }
        // Modern adoption closes the legacy writer. Historical V1 receipts
        // keep their original event and carry no retrospective attribution.
        let Some(reporter) = reporter else {
            anyhow::ensure!(self.anchor.is_none(), "legacy cleanup after owned adoption");
            return Ok(());
        };
        anyhow::ensure!(self.source15, "attributed cleanup before Source15");
        let anchor = self
            .anchor
            .as_ref()
            .context("cleanup lacks source anchor")?;
        let owner = self
            .owner
            .as_ref()
            .context("cleanup lacks authority incarnation")?;
        let current = self
            .active
            .as_ref()
            .context("cleanup lacks active runner binding")?;
        let binding = &current.binding;
        let recorded = &reporter.binding;
        anyhow::ensure!(
            recorded.source_id == anchor.source_id
                && recorded.tenant_id == anchor.tenant_id
                && recorded.control_namespace_uuid == anchor.durable_namespace_id
                && reporter.owner_incarnation == owner.owner_incarnation
                && binding.tenant_id == recorded.tenant_id
                && binding.control_namespace_uuid == recorded.control_namespace_uuid.to_string()
                && binding.closure_id == owner.closure_id
                && binding.closure_revision == owner.closure_revision
                && binding.closure_digest == owner.closure_digest
                && binding.control_config_public_digest == owner.control_config_public_digest
                && binding.binding_id == recorded.binding_id
                && binding.revision == recorded.binding_revision
                && current.binding_digest == recorded.binding_digest
                && binding.credential_id == recorded.credential_id.to_string()
                && binding.credential_generation == recorded.credential_generation
                && current.policy.active,
            "cleanup reporter differs from its authority or binding at publication"
        );
        let previous = record
            .worker
            .as_ref()
            .and_then(|w| workers.get(&w.worker_id))
            .context("cleanup lacks preceding worker")?;
        require_failed_cleanup(previous)
    }
}

fn require_failed_cleanup(worker: &WorkerV1) -> anyhow::Result<()> {
    conflict(
        worker.cleanup_removed == Some(false)
            && worker.cleanup_error.is_some()
            && worker.state == WorkerStateV1::Terminal
            && !worker.quota_held
            && worker.last_observation.as_ref().is_some_and(|obs| {
                matches!(
                    classify_observation(worker, obs),
                    ObservationClass::Terminal(..)
                )
            }),
    )
}

impl Store {
    /// Publish a result already observed by the retained runner. The caller
    /// holds its admitted gateway usage through the blocking transaction.
    #[allow(dead_code)] // The dedicated broker transport is a separate consumer.
    pub(crate) fn publish_worker_cleanup_result_scoped(
        &self,
        epoch: &HumanSourcesReadEpoch,
        source: &OwnedSourceToken,
        credential: &AuthenticatedReviewRunnerCredential,
        generation: HumanDiscoveryGeneration,
        request: &WorkerMutationV1,
    ) -> anyhow::Result<MutationResultV1> {
        let access = HumanSourceAccess::read(epoch, source)?;
        self.with_scoped_nowait(&access, StoreOperationClass::Business, |db| {
            let tx =
                self.begin_checked_with_access(db, Some(&access), StoreOperationClass::Business)?;
            tx.require_business_access()?;
            let format: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if format != 15 {
                return Err(ControlFailure::MigrationRequired.into());
            }
            if discovery_generation(&tx)? != generation {
                return Err(HumanDiscoveryStale.into());
            }
            let verified =
                self.verify_review_binding_in_transaction(&tx, epoch, source, credential)?;
            invalid(matches!(
                request.transition,
                WorkerTransitionV1::CleanupResult { .. }
            ))?;
            let input_hash = worker_transition::validate_input(request, &self.redactor)?;
            let reporter = Reporter::authenticated(source, credential, &verified);

            let (stored, record) =
                if let Some(stored) = load_worker_event(&tx, &request.operation_id)? {
                    let (record, original) = decode(&stored.event)?;
                    // A restarted owner may recover a receipt for the same physical
                    // source and unchanged binding. Its incarnation is never substituted.
                    conflict(
                        original
                            .as_ref()
                            .is_none_or(|old| old.binding == reporter.binding),
                    )?;
                    (stored, record)
                } else {
                    let previous =
                        load_worker(&tx, &request.worker_id)?.ok_or(ControlFailure::Conflict)?;
                    require_failed_cleanup(&previous)?;
                    let record =
                        worker_transition::build_record(previous, request, input_hash.clone())?;
                    let reported = CleanupEventV2 {
                        version: 2,
                        reporting_runner: reporter,
                        worker_record: record,
                    };
                    let mut event = Event::new("control.worker.transition");
                    event.id.clone_from(&request.operation_id);
                    event.data = serde_json::to_value(&reported)?;
                    let stored =
                        self.persist_control_event(&tx, &reported.worker_record, false, event)?;
                    // Verify the new event, its chronological attribution and all
                    // worker projections while rollback is still possible.
                    super::validate(&tx)?;
                    (stored, reported.worker_record)
                };
            // A cleanup receipt never grants emission. On both paths verify
            // the exact body and return the event only after the checked commit.
            let result = worker_transition::replay(request, &input_hash, &record, &stored)?;
            verified.revalidate()?;
            drop(verified);
            self.commit_checked_guarded(tx, |held| {
                epoch.validate_source(source)?;
                credential.revalidate()?;
                if discovery_generation(held)? != generation {
                    return Err(HumanDiscoveryStale.into());
                }
                Ok(())
            })?;
            epoch.validate_source(source)?;
            Ok(result)
        })
    }
}
