//! Owned delivery of spooled provider activity, with the broker's own owned
//! binding, to the `ProviderActivity` member of the owned broker-execution
//! profile (`workers/{id}/provider-activity`).
//!
//! The sink names only the worker attempt whose spool it drains, and each
//! event's spool position. The control plane derives the tenant from the
//! credential and the session from that attempt's durable admission; a batch
//! is acknowledged only after it is durable in the tenant audit. Any refusal,
//! transport failure or response that does not acknowledge every submitted
//! position and id in order leaves the spool marker where it was. Temporary
//! refusals are retried by the forwarder; deterministic ones are reported as
//! blocked. No supervised execution opens this sink yet: the owned execution
//! context of the broker executor is a separate lot.
use super::{
    forwarder::{ActivitySink, DeliveryClass, DeliveryRefusal},
    spool::SpooledEvent,
    wire::{
        MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES, MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES,
        OWNED_PROVIDER_ACTIVITY_VERSION_V1, OwnedProviderActivityEventV1,
        OwnedProviderActivityRequestV1, OwnedProviderActivityResultV1,
    },
};
use crate::{broker_registry::owned_supervision::canonical_gateway_origin, redaction::Redactor};
use anyhow::{Context, Result, ensure};
use reqwest::{StatusCode, header};
use serde_json::Value;
use std::time::Duration;

/// Error bodies are short closed envelopes; a larger one is not read.
const MAX_ERROR_BYTES: usize = 4 * 1024;

pub struct OwnedActivitySink {
    url: reqwest::Url,
    authorization: header::HeaderValue,
    http: reqwest::Client,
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

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value)
        .is_ok_and(|id| !id.is_nil() && id.hyphenated().to_string() == value)
}

/// Closed reading of a refusal: the retry action of the owned envelopes, then
/// the control transport's own refusals, never the remote prose.
fn refusal(status: StatusCode, body: &Value) -> DeliveryRefusal {
    let code = status.as_u16();
    let error = body.get("error");
    let field = |name: &str| {
        error
            .and_then(|error| error.get(name))
            .and_then(Value::as_str)
    };
    match field("retry_action") {
        Some("retry_same_operation" | "reconcile_same_operation") => {
            return DeliveryRefusal::new(Some(code), DeliveryClass::Retry, "gateway_retry");
        }
        Some("wait_for_operator") => {
            return DeliveryRefusal::blocked(Some(code), "wait_for_operator");
        }
        Some("contact_operator") => return DeliveryRefusal::blocked(Some(code), "stop"),
        _ => {}
    }
    match (code, field("code")) {
        (429, Some("control_operation_capacity_exhausted"))
        | (408, Some("control_body_timeout"))
        | (400, Some("control_body_incomplete"))
        | (502 | 504, Some("control_transport_failure")) => {
            DeliveryRefusal::new(Some(code), DeliveryClass::Retry, "transport_retry")
        }
        (
            413 | 404 | 405 | 400,
            Some(
                "control_body_too_large"
                | "unknown_control_route"
                | "control_method_not_allowed"
                | "invalid_control_target",
            ),
        ) => DeliveryRefusal::blocked(Some(code), "gateway_refused"),
        (500..=599, _) => DeliveryRefusal::new(Some(code), DeliveryClass::Retry, "unrecognized"),
        _ => DeliveryRefusal::blocked(Some(code), "unrecognized"),
    }
}

impl OwnedActivitySink {
    /// `origin` is the owned control endpoint of the broker: HTTPS, or HTTP
    /// to a loopback IP literal. The worker and attempt are those of the
    /// supervised execution; an invalid one refuses the sink when it opens.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no owned broker execution context opens this sink yet"
        )
    )]
    pub(crate) fn new(
        origin: &str,
        bearer: &str,
        trust: &crate::tls::ClientTrust,
        worker_id: &str,
        attempt_id: &str,
    ) -> Result<Self> {
        let origin = canonical_gateway_origin(origin)
            .map_err(|_| anyhow::anyhow!("owned activity origin is invalid"))?;
        ensure!(
            canonical_uuid(worker_id) && canonical_uuid(attempt_id),
            "owned activity attempt is invalid"
        );
        let url = reqwest::Url::parse(&format!(
            "{origin}/api/v1/owned/brokers/workers/{worker_id}/provider-activity"
        ))?;
        ensure!(
            (32..=512).contains(&bearer.len())
                && bearer.bytes().all(|byte| byte.is_ascii_graphic()),
            "owned activity credential is invalid"
        );
        ensure!(
            trust.digest().is_none() || url.scheme() == "https",
            "explicit gateway CA requires HTTPS"
        );
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {bearer}"))
            .context("owned activity credential is invalid")?;
        authorization.set_sensitive(true);
        let builder = reqwest::Client::builder()
            .https_only(url.scheme() == "https")
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .read_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(0);
        Ok(Self {
            url,
            authorization,
            http: trust.apply_to_client(builder)?.build()?,
            worker_id: worker_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            redactor: Redactor::new(vec![bearer.to_owned()]),
        })
    }

    /// The exact request for one spooled batch. A batch outside the owned
    /// contract is a deterministic local refusal, reported as blocked.
    fn request(&self, batch: &[SpooledEvent]) -> Result<OwnedProviderActivityRequestV1> {
        let local = || DeliveryRefusal::blocked(None, "local_contract");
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
        request.validate(&self.worker_id).map_err(|_| local())?;
        Ok(request)
    }

    /// One batch, acknowledged only by a result naming the same worker and
    /// attempt and one stored row per submitted position and id, in order.
    pub async fn post(&self, batch: &[SpooledEvent]) -> Result<OwnedProviderActivityResultV1> {
        let request = self.request(batch)?;
        let body = serde_json::to_vec(&request)?;
        if body.len() > MAX_OWNED_PROVIDER_ACTIVITY_REQUEST_BYTES {
            return Err(DeliveryRefusal::blocked(None, "local_contract").into());
        }
        let mut response = self
            .http
            .post(self.url.clone())
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| DeliveryRefusal::unavailable())?;
        let status = response.status();
        let limit = if status == StatusCode::OK {
            MAX_OWNED_PROVIDER_ACTIVITY_RESULT_BYTES
        } else {
            MAX_ERROR_BYTES
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| DeliveryRefusal::unavailable())?
        {
            if bytes.len().saturating_add(chunk.len()) > limit {
                return Err(DeliveryRefusal::blocked(Some(status.as_u16()), "unrecognized").into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if status != StatusCode::OK {
            let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            return Err(refusal(status, &value).into());
        }
        // A 200 that does not acknowledge this exact batch cannot be trusted
        // to have stored it: the marker stays and the operator inspects.
        let unacknowledged = || DeliveryRefusal::blocked(Some(200), "unacknowledged");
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
