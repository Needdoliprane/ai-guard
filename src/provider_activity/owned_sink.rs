//! Owned delivery of spooled provider activity, with the broker's own owned
//! binding, to the `ProviderActivity` member of the owned broker-execution
//! profile (`workers/{id}/provider-activity`).
//!
//! The sink sends through the broker's protected presence transport (exact
//! origin, `/control` relay path, HTTP/1 only, no proxy, redirect or automatic
//! retry, bounded timeouts and bodies, optional private CA) and reads a refusal
//! only through the closed owned classification: status, code and retry
//! action together, never the remote prose. It names only the worker attempt
//! whose spool it drains and each event's spool position. A batch counts as
//! delivered only when the result acknowledges every submitted position and
//! id in order.
//!
//! Refusal classes:
//! - a temporary refusal or an unknown outcome (no answer, or an answer the
//!   transport refuses to read) retries the same batch, which an exact replay
//!   makes idempotent;
//! - an exhausted or unavailable audit waits for the operator, whichever layer
//!   refuses: the Store's `audit_unavailable` and the gateway's 429
//!   `audit_*_budget_exhausted` (whose shared retry class is a stop) are the
//!   same operator condition, and a slow retry writes nothing while it lasts;
//! - any other closed refusal, an unrecognized answer, a batch outside the
//!   contract or an unacknowledging 200 blocks the run.
//!
//! No supervised execution opens this sink yet: the owned execution channel
//! of the broker executor will carry this exchange and its classification.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no owned broker execution context opens this sink yet"
    )
)]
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
    broker::presence::{
        PresenceError,
        http::{Client, Limits},
    },
    broker_registry::owned_supervision::{
        MAX_OWNED_ERROR_BYTES, OwnedRemoteFailureV2, OwnedRetryClassV2, classify_remote_failure,
    },
    control_fs::PrivateFile,
    redaction::Redactor,
};
use anyhow::{Result, ensure};
use reqwest::StatusCode;
use serde_json::Value;

pub(crate) struct OwnedActivitySink {
    client: Client,
    /// Gateway-root path of the member for this worker; the transport adds
    /// the `/control` relay prefix.
    path: String,
    worker_id: String,
    attempt_id: String,
    /// The bearer, so that it can never leave in a submitted event.
    redactor: Redactor,
}

impl std::fmt::Debug for OwnedActivitySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedActivitySink(<private>)")
    }
}

/// Closed reading of a non-200 answer through the owned classification.
fn refusal(status: u16, failure: OwnedRemoteFailureV2) -> DeliveryRefusal {
    let (class, reason) = match (failure, failure.retry()) {
        (OwnedRemoteFailureV2::AuditBudgetExhausted, _)
        | (_, OwnedRetryClassV2::WaitForOperator) => {
            (DeliveryClass::Wait, DeliveryReason::WaitForOperator)
        }
        (OwnedRemoteFailureV2::Unrecognized, _) => {
            (DeliveryClass::Blocked, DeliveryReason::Unrecognized)
        }
        // An unknown outcome is resolved by the same batch: an exact replay
        // returns the stored rows.
        (_, OwnedRetryClassV2::RetrySameOperation | OwnedRetryClassV2::ReconcileSameOperation) => {
            (DeliveryClass::Retry, DeliveryReason::Temporary)
        }
        (_, OwnedRetryClassV2::Stop) => (DeliveryClass::Blocked, DeliveryReason::Stop),
    };
    DeliveryRefusal::new(Some(status), class, reason)
}

/// Reading of an exchange that returned no classifiable answer.
fn transport_refusal(failure: PresenceError) -> DeliveryRefusal {
    match failure {
        // The target is fixed and validated when the sink opens; a refusal
        // to build it is a local defect, never retried.
        PresenceError::InvalidConfig => {
            DeliveryRefusal::new(None, DeliveryClass::Blocked, DeliveryReason::LocalContract)
        }
        // No answer, or one the transport refuses to read (type, size,
        // redirect, headers): the batch may have been stored, so the outcome
        // is unknown and the same batch is replayed.
        _ => DeliveryRefusal::unavailable(),
    }
}

impl OwnedActivitySink {
    /// `gateway` is the owned control origin of the broker's presence profile
    /// and `ca` its optional private CA. The worker and attempt are those of
    /// the supervised execution; an invalid one refuses the sink when it opens.
    pub(crate) fn new(
        gateway: &str,
        ca: Option<&PrivateFile>,
        bearer: &str,
        worker_id: &str,
        attempt_id: &str,
    ) -> Result<Self> {
        ensure!(
            canonical_uuid(worker_id) && canonical_uuid(attempt_id),
            "owned activity attempt is invalid"
        );
        ensure!(
            (32..=512).contains(&bearer.len())
                && bearer.bytes().all(|byte| byte.is_ascii_graphic()),
            "owned activity credential is invalid"
        );
        let client = Client::build(gateway, ca, bearer)
            .map_err(|_| anyhow::anyhow!("owned activity transport is invalid"))?;
        Ok(Self {
            client,
            path: format!("/api/v1/owned/brokers/workers/{worker_id}/provider-activity"),
            worker_id: worker_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            redactor: Redactor::new(vec![bearer.to_owned()]),
        })
    }

    /// The exact request for one spooled batch, masked with the bearer, and
    /// its encoded body, serialized once. A batch outside the owned contract
    /// is a deterministic local refusal.
    fn request(&self, batch: &[SpooledEvent]) -> Result<(OwnedProviderActivityRequestV1, Vec<u8>)> {
        let local =
            || DeliveryRefusal::new(None, DeliveryClass::Blocked, DeliveryReason::LocalContract);
        let mut events = Vec::with_capacity(batch.len());
        for spooled in batch {
            let masked = self
                .redactor
                .value(&serde_json::to_value(&spooled.event).map_err(|_| local())?);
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
        let body = serde_json::to_vec(&request).map_err(|_| local())?;
        request
            .validate_encoded(&self.worker_id, body.len())
            .map_err(|_| local())?;
        Ok((request, body))
    }

    /// One batch, acknowledged only by a result naming the same worker and
    /// attempt and one stored row per submitted position and id, in order.
    pub(crate) async fn post(
        &self,
        batch: &[SpooledEvent],
    ) -> Result<OwnedProviderActivityResultV1> {
        let (request, body) = self.request(batch)?;
        let limits = Limits {
            request: MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES as u64,
            success: MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES as u64,
            error: MAX_OWNED_ERROR_BYTES as u64,
        };
        let (status, bytes) = self
            .client
            .send_bounded(reqwest::Method::POST, &self.path, Some(body), limits)
            .await
            .map_err(transport_refusal)?;
        if status != StatusCode::OK {
            let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let code = status.as_u16();
            return Err(refusal(code, classify_remote_failure(code, &value)).into());
        }
        // A 200 that does not acknowledge this exact batch cannot be trusted
        // to have stored it: the marker stays and the operator inspects.
        let unacknowledged = || {
            DeliveryRefusal::new(
                Some(200),
                DeliveryClass::Blocked,
                DeliveryReason::Unacknowledged,
            )
        };
        let result: OwnedProviderActivityResultV1 =
            serde_json::from_slice(&bytes).map_err(|_| unacknowledged())?;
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
