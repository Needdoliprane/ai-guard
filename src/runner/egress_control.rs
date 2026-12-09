//! Gateway adapter of the broker egress owner, over the runner credential.
//!
//! One attempt per exchange: lost decisions or permits cannot authorize a connect,
//! and any non-success answer refuses the flow.

use super::{
    AuditClient,
    broker::{OwnedExecutionClient, OwnedExecutionRefusal},
};
use crate::{
    broker::egress_owner::channel::{ControlError, ControlFuture, EgressControl},
    broker_registry::owned_execution::OwnedBrokerExecutionOperationV1 as Member,
    control::egress_decision::{
        EgressBindingV1, EgressChannelOpeningReceiptV1, EgressChannelOpeningRequestV1,
        EgressConnectPermitReceiptV1, EgressConnectPermitRequestV1, EgressDecideRequestV1,
        EgressDecisionV1, EgressObserveRequestV1, EgressReceiptV1, EgressRenewRequestV1,
        EgressRenewResponseV1,
    },
    egress::ids::DigestV1,
    guard_v1::kill_switch::KillSwitchCoordinator,
};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct KillSwitchWatch {
    tenant_id: String,
    coordinator: Arc<KillSwitchCoordinator>,
}

impl KillSwitchWatch {
    fn watch(&self, binding: &EgressBindingV1) -> ControlFuture<'_, ()> {
        let tenant_id = self.tenant_id.clone();
        let coordinator = Arc::clone(&self.coordinator);
        let session_id = binding.session_id.clone();
        let worker_id = binding.worker_id.clone();
        let attempt_id = binding.attempt_id.clone();
        Box::pin(async move {
            let mut rx = coordinator.subscribe();
            if coordinator.is_egress_revoked(&tenant_id, &session_id, &worker_id, Some(&attempt_id))
            {
                return Ok(());
            }
            loop {
                match rx.recv().await {
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if coordinator.is_egress_revoked(
                            &tenant_id,
                            &session_id,
                            &worker_id,
                            Some(&attempt_id),
                        ) {
                            return Ok(());
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return Err(ControlError::Unavailable);
                    }
                }
            }
        })
    }
}

pub(crate) struct GatewayEgressControl {
    client: AuditClient,
    kill_switch: Option<KillSwitchWatch>,
}

impl GatewayEgressControl {
    pub(crate) fn new(client: AuditClient) -> Self {
        Self {
            client,
            kill_switch: None,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn with_kill_switch(
        mut self,
        tenant_id: impl Into<String>,
        coordinator: Arc<KillSwitchCoordinator>,
    ) -> Self {
        self.kill_switch = Some(KillSwitchWatch {
            tenant_id: tenant_id.into(),
            coordinator,
        });
        self
    }

    async fn post<B: Serialize + Sync, R>(
        &self,
        path: &str,
        body: &B,
        decode: fn(&[u8]) -> Result<R, ControlError>,
    ) -> Result<R, ControlError> {
        let url = self
            .client
            .base
            .join(path)
            .map_err(|_| ControlError::Refused)?;
        let mut response = self
            .client
            .http
            .post(url)
            .bearer_auth(&self.client.token)
            .json(body)
            .send()
            .await
            .map_err(|_| ControlError::Unavailable)?;
        let status = response.status();
        if status.is_client_error() {
            return Err(ControlError::Refused);
        }
        if !status.is_success() {
            return Err(ControlError::Unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ControlError::Unavailable)?
        {
            if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(ControlError::Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        decode(&bytes)
    }
}

fn decode_json<R: DeserializeOwned>(bytes: &[u8]) -> Result<R, ControlError> {
    serde_json::from_slice(bytes).map_err(|_| ControlError::Unavailable)
}

fn decode_object<R: DeserializeOwned>(bytes: &[u8]) -> Result<R, ControlError> {
    // The gateway returns a JSON object. Serde also accepts a struct as a sequence.
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(ControlError::Unavailable);
    }
    decode_json(bytes)
}

fn decode_observation_ack(bytes: &[u8]) -> Result<(), ControlError> {
    let receipt: EgressReceiptV1 = decode_object(bytes)?;
    if receipt.audit_seq <= 0 || DigestV1::parse(&receipt.audit_hash).is_err() {
        return Err(ControlError::Unavailable);
    }
    Ok(())
}

impl EgressControl for GatewayEgressControl {
    fn open_channel(
        &self,
        request: EgressChannelOpeningRequestV1,
    ) -> ControlFuture<'_, EgressChannelOpeningReceiptV1> {
        Box::pin(async move {
            self.post("api/v1/egress/channel-openings", &request, decode_object)
                .await
        })
    }
    fn decide(&self, request: EgressDecideRequestV1) -> ControlFuture<'_, EgressDecisionV1> {
        Box::pin(async move {
            self.post("api/v1/egress/decisions", &request, decode_json)
                .await
        })
    }
    fn issue_connect_permit(
        &self,
        request: EgressConnectPermitRequestV1,
    ) -> ControlFuture<'_, EgressConnectPermitReceiptV1> {
        Box::pin(async move {
            self.post("api/v1/egress/connect-permits", &request, decode_object)
                .await
        })
    }
    fn observe(&self, request: EgressObserveRequestV1) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            self.post(
                "api/v1/egress/observations",
                &request,
                decode_observation_ack,
            )
            .await
        })
    }
    fn renew(&self, request: EgressRenewRequestV1) -> ControlFuture<'_, EgressRenewResponseV1> {
        Box::pin(async move {
            self.post("api/v1/egress/renewals", &request, decode_json)
                .await
        })
    }
    fn watch_revocation(&self, binding: &EgressBindingV1) -> ControlFuture<'_, ()> {
        match &self.kill_switch {
            Some(watch) => watch.watch(binding),
            None => Box::pin(std::future::pending()),
        }
    }
}

/// Native owned broker adapter for the egress channel over
/// `broker_execution_owned_v1`, carrying only the broker's enrolled binding.
pub(crate) struct OwnedEgressControl {
    client: Arc<OwnedExecutionClient>,
    kill_switch: Option<KillSwitchWatch>,
}

impl OwnedEgressControl {
    pub(crate) fn new(client: Arc<OwnedExecutionClient>) -> Self {
        Self {
            client,
            kill_switch: None,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn with_kill_switch(
        mut self,
        tenant_id: impl Into<String>,
        coordinator: Arc<KillSwitchCoordinator>,
    ) -> Self {
        self.kill_switch = Some(KillSwitchWatch {
            tenant_id: tenant_id.into(),
            coordinator,
        });
        self
    }

    fn map_error(error: anyhow::Error) -> ControlError {
        let Some(refusal) = error.downcast_ref::<OwnedExecutionRefusal>() else {
            return ControlError::Unavailable;
        };
        match refusal.status {
            Some(status) if (400..500).contains(&status) && !matches!(status, 408 | 429) => {
                ControlError::Refused
            }
            _ => ControlError::Unavailable,
        }
    }
}

impl EgressControl for OwnedEgressControl {
    fn open_channel(
        &self,
        request: EgressChannelOpeningRequestV1,
    ) -> ControlFuture<'_, EgressChannelOpeningReceiptV1> {
        Box::pin(async move {
            self.client
                .post_worker(
                    Member::EgressChannelOpen,
                    &request.binding.worker_id,
                    &request,
                )
                .await
                .map_err(Self::map_error)
        })
    }

    fn decide(&self, request: EgressDecideRequestV1) -> ControlFuture<'_, EgressDecisionV1> {
        Box::pin(async move {
            let decision: EgressDecisionV1 = self
                .client
                .post_worker(Member::EgressDecide, &request.binding.worker_id, &request)
                .await
                .map_err(Self::map_error)?;
            if decision.receipt.audit_seq <= 0
                || DigestV1::parse(&decision.receipt.audit_hash).is_err()
            {
                return Err(ControlError::Unavailable);
            }
            Ok(decision)
        })
    }

    fn issue_connect_permit(
        &self,
        request: EgressConnectPermitRequestV1,
    ) -> ControlFuture<'_, EgressConnectPermitReceiptV1> {
        Box::pin(async move {
            self.client
                .post_worker(
                    Member::EgressConnectPermit,
                    &request.binding.worker_id,
                    &request,
                )
                .await
                .map_err(Self::map_error)
        })
    }

    fn observe(&self, request: EgressObserveRequestV1) -> ControlFuture<'_, ()> {
        Box::pin(async move {
            let worker_id = request.observation.binding().worker_id.clone();
            let receipt: EgressReceiptV1 = self
                .client
                .post_worker(Member::EgressObserve, &worker_id, &request)
                .await
                .map_err(Self::map_error)?;
            if receipt.audit_seq <= 0 || DigestV1::parse(&receipt.audit_hash).is_err() {
                return Err(ControlError::Unavailable);
            }
            Ok(())
        })
    }

    fn renew(&self, request: EgressRenewRequestV1) -> ControlFuture<'_, EgressRenewResponseV1> {
        Box::pin(async move {
            self.client
                .post_worker(Member::EgressRenew, &request.binding.worker_id, &request)
                .await
                .map_err(Self::map_error)
        })
    }

    fn watch_revocation(&self, binding: &EgressBindingV1) -> ControlFuture<'_, ()> {
        match &self.kill_switch {
            Some(watch) => watch.watch(binding),
            None => Box::pin(std::future::pending()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_ack_requires_a_canonical_audit_receipt() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let valid = format!(r#" {{"audit_seq":21,"audit_hash":"{hash}"}} "#);
        assert_eq!(decode_observation_ack(valid.as_bytes()), Ok(()));

        for invalid in [
            "null".into(),
            "".into(),
            r#"{"audit_seq":"#.into(),
            r#"{"audit_seq":21}"#.into(),
            format!(r#"{{"audit_hash":"{hash}"}}"#),
            format!(r#"{{"audit_seq":"21","audit_hash":"{hash}"}}"#),
            format!(r#"[21,"{hash}"]"#),
            format!(r#"{{"audit_seq":21,"audit_hash":"{hash}","extra":true}}"#),
            format!(r#"{{"audit_seq":21,"audit_seq":22,"audit_hash":"{hash}"}}"#),
            format!(r#"{{"audit_seq":0,"audit_hash":"{hash}"}}"#),
            format!(r#"{{"audit_seq":-1,"audit_hash":"{hash}"}}"#),
            format!(r#"{{"audit_seq":21,"audit_hash":"{}"}}"#, &hash[..63]),
            format!(
                r#"{{"audit_seq":21,"audit_hash":"{}"}}"#,
                hash.to_uppercase()
            ),
            format!(r#"{{"audit_seq":21,"audit_hash":"{}g"}}"#, &hash[..63]),
        ] {
            assert_eq!(
                decode_observation_ack(invalid.as_bytes()),
                Err(ControlError::Unavailable),
                "{invalid:?}"
            );
        }
    }
}
