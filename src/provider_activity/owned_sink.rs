//! Owned delivery of spooled provider activity through the broker's owned
//! execution channel (`OwnedExecutionClient`), to the `ProviderActivity`
//! member of the owned broker-execution profile
//! (`workers/{id}/provider-activity`).
//!
//! The channel sends through the broker's protected transport (exact origin,
//! `/control` relay path, HTTP/1 only, no proxy, redirect or automatic retry,
//! bounded timeouts and bodies, optional private CA), screens positive
//! answers with the broker dictionary and classifies refusals only through
//! the closed execution profile (`broker_execution_owned_v1`): status, closed
//! code and retry action together, never the remote prose. The sink masks
//! every submitted event with the channel dictionary (owned bearer plus any
//! job secrets) and names only the worker attempt whose spool it drains and
//! each event's spool position. A batch counts as delivered only when the
//! result acknowledges every submitted position and id in order.
//!
//! Refusal classes:
//! - a temporary refusal (`owned_execution_unavailable`,
//!   `owned_execution_response_withheld`, gateway capacity/dispatch) or an
//!   unknown transport outcome (no answer, or an answer the transport refuses
//!   to read) retries the same batch, which an exact replay makes idempotent;
//! - an exhausted or unavailable audit waits for the operator, whichever layer
//!   refuses: the Store's `owned_execution_audit_unavailable` (and other
//!   `wait_for_operator` execution codes) and the gateway's 429
//!   `audit_*_budget_exhausted` (whose shared retry class is a stop) are the
//!   same operator condition, and a slow retry writes nothing while it lasts;
//! - any other closed refusal, an unrecognized answer (including another
//!   profile's envelope), a batch outside the contract or an unacknowledging
//!   200 blocks the run.
use super::{
    forwarder::{ActivitySink, DeliveryClass, DeliveryReason, DeliveryRefusal},
    spool::SpooledEvent,
    wire::{
        MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES, MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES,
        OWNED_PROVIDER_ACTIVITY_VERSION_V1, OwnedProviderActivityEventV1,
        OwnedProviderActivityRequestV1, OwnedProviderActivityResultV1, canonical_uuid,
    },
};
use crate::{
    broker_registry::{
        owned_execution::{
            OwnedBrokerExecutionOperationV1 as Member, OwnedExecutionRemoteFailureV1,
        },
        owned_supervision::{OwnedRemoteFailureV2, OwnedRetryClassV2},
    },
    runner::broker::{OwnedExecutionClient, OwnedExecutionRefusal},
};
use anyhow::{Result, ensure};
use std::sync::Arc;

const _: () = assert!(
    MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES <= Member::ProviderActivity.request_limit()
        && MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES <= Member::ProviderActivity.response_limit()
);

pub(crate) struct OwnedActivitySink {
    client: Arc<OwnedExecutionClient>,
    worker_id: String,
    attempt_id: String,
}

impl std::fmt::Debug for OwnedActivitySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedActivitySink(<private>)")
    }
}

/// Closed reading of a classified owned execution refusal.
fn refusal(failure: OwnedExecutionRemoteFailureV1, status: Option<u16>) -> DeliveryRefusal {
    match failure {
        OwnedExecutionRemoteFailureV1::Execution(code) => {
            let (class, reason) = match code.retry() {
                // An unknown outcome is resolved by the same batch: an exact
                // replay returns the stored rows.
                OwnedRetryClassV2::RetrySameOperation
                | OwnedRetryClassV2::ReconcileSameOperation => {
                    (DeliveryClass::Retry, DeliveryReason::Temporary)
                }
                OwnedRetryClassV2::WaitForOperator => {
                    (DeliveryClass::Wait, DeliveryReason::WaitForOperator)
                }
                OwnedRetryClassV2::Stop => (DeliveryClass::Blocked, DeliveryReason::Stop),
            };
            DeliveryRefusal::new(Some(code.status()), class, reason).with_code(code.code())
        }
        OwnedExecutionRemoteFailureV1::Transport(transport) => match transport {
            OwnedRemoteFailureV2::TransportOutcomeUnknown => match status {
                None => DeliveryRefusal::unavailable(),
                Some(status) => DeliveryRefusal::new(
                    Some(status),
                    DeliveryClass::Retry,
                    DeliveryReason::TransportUnavailable,
                ),
            },
            OwnedRemoteFailureV2::GatewayCapacityBusy => DeliveryRefusal::new(
                status.or(Some(429)),
                DeliveryClass::Retry,
                DeliveryReason::Temporary,
            ),
            OwnedRemoteFailureV2::GatewayNotDispatched => {
                DeliveryRefusal::new(status, DeliveryClass::Retry, DeliveryReason::Temporary)
            }
            // Same operator condition as the Store's audit_unavailable,
            // although its shared retry class is a stop.
            OwnedRemoteFailureV2::AuditBudgetExhausted => DeliveryRefusal::new(
                status.or(Some(429)),
                DeliveryClass::Wait,
                DeliveryReason::WaitForOperator,
            ),
            OwnedRemoteFailureV2::CoverageUnavailable => DeliveryRefusal::new(
                status.or(Some(503)),
                DeliveryClass::Wait,
                DeliveryReason::WaitForOperator,
            ),
            OwnedRemoteFailureV2::GatewayRefused => {
                DeliveryRefusal::new(status, DeliveryClass::Blocked, DeliveryReason::Stop)
            }
            // Presence codes and unclassified transport outcomes are never
            // admitted on the execution profile.
            OwnedRemoteFailureV2::Owned(_) | OwnedRemoteFailureV2::Unrecognized => {
                DeliveryRefusal::new(status, DeliveryClass::Blocked, DeliveryReason::Unrecognized)
            }
        },
        OwnedExecutionRemoteFailureV1::Unrecognized => {
            DeliveryRefusal::new(status, DeliveryClass::Blocked, DeliveryReason::Unrecognized)
        }
    }
}

impl OwnedActivitySink {
    /// `client` is the owned execution channel of the broker profile (whose
    /// dictionary carries the owned bearer and any job secrets). The worker
    /// and attempt are those of the supervised execution; an invalid one
    /// refuses the sink when it opens.
    pub(crate) fn new(
        client: Arc<OwnedExecutionClient>,
        worker_id: &str,
        attempt_id: &str,
    ) -> Result<Self> {
        ensure!(
            canonical_uuid(worker_id) && canonical_uuid(attempt_id),
            "owned activity attempt is invalid"
        );
        Ok(Self {
            client,
            worker_id: worker_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
        })
    }

    /// The exact request for one spooled batch, masked with the channel
    /// dictionary and validated against the owned contract before any
    /// exchange. A batch outside the contract is a deterministic local
    /// refusal.
    fn request(&self, batch: &[SpooledEvent]) -> Result<OwnedProviderActivityRequestV1> {
        let local =
            || DeliveryRefusal::new(None, DeliveryClass::Blocked, DeliveryReason::LocalContract);
        let redactor = self.client.redactor();
        let mut events = Vec::with_capacity(batch.len());
        for spooled in batch {
            let masked =
                redactor.value(&serde_json::to_value(&spooled.event).map_err(|_| local())?);
            events.push(OwnedProviderActivityEventV1 {
                seq: spooled.seq,
                event: serde_json::from_value(masked).map_err(|_| local())?,
            });
        }
        let request = OwnedProviderActivityRequestV1 {
            version: OWNED_PROVIDER_ACTIVITY_VERSION_V1,
            attempt_id: self.attempt_id.clone(),
            events,
        };
        request.validate(&self.worker_id).map_err(|_| local())?;
        Ok(request)
    }

    /// One batch, acknowledged only by a result naming the same worker and
    /// attempt and one stored row per submitted position and id, in order.
    pub(crate) async fn post(
        &self,
        batch: &[SpooledEvent],
    ) -> Result<OwnedProviderActivityResultV1> {
        let request = self.request(batch)?;
        // A 200 that is not valid JSON, leaks a secret, cannot be decoded as
        // the result DTO or does not acknowledge this exact batch cannot be
        // trusted to have stored it: the marker stays and the operator
        // inspects.
        let unacknowledged = || {
            DeliveryRefusal::new(
                Some(200),
                DeliveryClass::Blocked,
                DeliveryReason::Unacknowledged,
            )
        };
        let result: OwnedProviderActivityResultV1 = self
            .client
            .post_worker(Member::ProviderActivity, &self.worker_id, &request)
            .await
            .map_err(
                |error| match error.downcast_ref::<OwnedExecutionRefusal>() {
                    Some(refused) => refusal(refused.failure, refused.status),
                    None => unacknowledged(),
                },
            )?;
        if !result.acknowledges(&self.worker_id, &request) {
            return Err(unacknowledged().into());
        }
        Ok(result)
    }
}

impl ActivitySink for OwnedActivitySink {
    async fn deliver(&self, batch: &[SpooledEvent]) -> Result<()> {
        self.post(batch).await.map(|_| ())
    }
}

#[cfg(test)]
#[path = "owned_sink_tests.rs"]
mod tests;
