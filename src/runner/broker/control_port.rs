//! Control channel of one broker execution. The historical runner transport
//! and the owned broker binding expose the same supervision exchanges, so the
//! batch executor keeps one journal discipline: the exact Pending is durable
//! before each exchange, a lost response is replayed with the same bytes and a
//! divergent acknowledgement is refused.
//!
//! The owned variant authenticates with the broker's own binding on the
//! closed `broker_execution_owned_v1` members only. It carries no runner,
//! viewer, human or worker credential, never chooses another route and never
//! falls back to the runner transport. A non-200 answer is reduced to its
//! closed classification; its remote prose is never kept.
//!
//! The runner variant is the historical transport, unchanged; it is removed
//! with the Legacy runner. No new behaviour targets it.
use crate::{
    broker::checkpoint::{DecisionAnswerV1, SupervisionOperationV1 as Operation},
    broker_registry::{
        owned_execution::{
            MAX_OWNED_EXECUTION_ERROR_BYTES, OwnedBrokerExecutionOperationV1 as Member,
            OwnedExecutionRemoteFailureV1, OwnedExecutionTargetV1, classify_execution_failure,
        },
        owned_supervision::OwnedRemoteFailureV2,
    },
    redaction::Redactor,
    runner::AuditClient,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{fmt, sync::Arc};
use uuid::Uuid;

/// Closed refusal of an owned execution member, kept without remote prose so
/// the executor can tell a retryable outcome from a stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnedExecutionRefusal(pub(crate) OwnedExecutionRemoteFailureV1);

impl fmt::Display for OwnedExecutionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            OwnedExecutionRemoteFailureV1::Execution(code) => {
                write!(f, "owned execution member refused: {}", code.code())
            }
            OwnedExecutionRemoteFailureV1::Transport(_) => {
                f.write_str("owned execution transport refused or lost the exchange")
            }
            OwnedExecutionRemoteFailureV1::Unrecognized => {
                f.write_str("owned execution response is unrecognized")
            }
        }
    }
}
impl std::error::Error for OwnedExecutionRefusal {}

impl OwnedExecutionRefusal {
    fn transport(failure: OwnedRemoteFailureV2) -> anyhow::Error {
        Self(OwnedExecutionRemoteFailureV1::Transport(failure)).into()
    }
}

/// A non-200 answer without a JSON body, as an intermediary returns it: a
/// timeout or a bad gateway leaves the outcome unknown, a capacity answer was
/// not dispatched, and any other status is unrecognized.
fn unframed_refusal(status: u16) -> OwnedExecutionRemoteFailureV1 {
    match status {
        408 | 502 | 504 => {
            OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::TransportOutcomeUnknown)
        }
        429 => OwnedExecutionRemoteFailureV1::Transport(OwnedRemoteFailureV2::GatewayCapacityBusy),
        _ => OwnedExecutionRemoteFailureV1::Unrecognized,
    }
}

/// Bounded protected transport to the control plane with the owned broker
/// bearer. The bearer stays in a sensitive header; it is also part of the
/// redaction dictionary that screens every positive response.
pub(crate) trait OwnedExecutionTransport: Send + Sync {
    /// One exchange of the exact gateway-root path with its bounds. Returns
    /// the status and the bounded body; the caller interprets them.
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        limits: (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>>;
}

/// The broker's protected presence transport, reused as is: exact origin,
/// HTTPS unless a loopback IP, HTTP/1 only, no proxy, redirect or automatic
/// retry, bounded timeouts and an optional private CA.
impl OwnedExecutionTransport for crate::broker::presence::http::Client {
    fn send<'a>(
        &'a self,
        method: reqwest::Method,
        path: &'a str,
        body: Option<Vec<u8>>,
        (request, success, error): (u64, u64, u64),
    ) -> futures_util::future::BoxFuture<'a, Result<(u16, Vec<u8>)>> {
        Box::pin(async move {
            let limits = crate::broker::presence::http::Limits {
                request,
                success,
                error,
            };
            let (status, bytes) = self
                .send_bounded(method, path, body, limits)
                .await
                .map_err(|failure| anyhow!("owned execution transport failed: {failure}"))?;
            Ok((status.as_u16(), bytes))
        })
    }
}

/// The owned broker binding as an execution channel.
pub(crate) struct OwnedExecutionClient {
    transport: Arc<dyn OwnedExecutionTransport>,
    redactor: Redactor,
    /// The enrolled broker authority, the runtime authority of every launch
    /// this binding prepares (decision of 29 November 2026, point 4). An
    /// owned channel never exists without it.
    authority: Uuid,
}

/// The owned decision and supervised reservation members (G05/E3) are not
/// wired yet. Until they are, an owned launch can never pass its Decision,
/// so the broker completes its reservation as a durable rejection before
/// any preparation, and the exchanges below refuse both members.
pub(crate) const OWNED_DECISION_MEMBERS_AVAILABLE: bool = false;

impl fmt::Debug for OwnedExecutionClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwnedExecutionClient(<private>)")
    }
}

impl OwnedExecutionClient {
    /// One owned channel and the enrolled broker authority it carries.
    pub(crate) fn new(
        transport: Arc<dyn OwnedExecutionTransport>,
        redactor: Redactor,
        authority: Uuid,
    ) -> Self {
        Self {
            transport,
            redactor,
            authority,
        }
    }

    /// Exact member exchange: the shared contract fixes the method, the path
    /// and both bounds; a GET never carries a body and a POST always does.
    pub(crate) async fn exchange<T: DeserializeOwned>(
        &self,
        target: OwnedExecutionTargetV1,
        body: Option<Vec<u8>>,
    ) -> Result<T> {
        let member = target.operation();
        let path = target.path();
        ensure!(
            OwnedExecutionTargetV1::classify(member.method(), &path) == Some(target)
                && (member.method() == "POST") == body.is_some(),
            "owned execution exchange differs from its closed member"
        );
        let method = match member.method() {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            _ => return Err(anyhow!("owned execution member method is closed")),
        };
        // A body over its member bound is never sent: a deterministic local
        // fault, not a transport outcome to retry.
        ensure!(
            body.as_ref()
                .is_none_or(|body| body.len() as u64 <= member.request_limit() as u64),
            "owned execution request exceeds its member bound"
        );
        // Without an answer the transport can use (connection lost, timeout, or
        // a response it refuses locally: content type, size, redirect), the
        // request may or may not have taken effect: its outcome is unknown and
        // the exact replay of the same operation is the only next step.
        let (status, bytes) = self
            .transport
            .send(
                method,
                &path,
                body,
                (
                    member.request_limit() as u64,
                    member.response_limit() as u64,
                    MAX_OWNED_EXECUTION_ERROR_BYTES as u64,
                ),
            )
            .await
            .map_err(|_| {
                OwnedExecutionRefusal::transport(OwnedRemoteFailureV2::TransportOutcomeUnknown)
            })?;
        let value: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) if status != 200 => {
                return Err(OwnedExecutionRefusal(unframed_refusal(status)).into());
            }
            Err(_) => return Err(anyhow!("owned execution response is not JSON")),
        };
        if status != 200 {
            return Err(OwnedExecutionRefusal(classify_execution_failure(status, &value)).into());
        }
        ensure!(
            self.redactor.value_unclipped(&value) == value,
            "owned execution response contains protected material"
        );
        // Decode from the original bytes so duplicate fields are refused too.
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("owned execution response is invalid"))
    }

    fn worker(worker_id: &str) -> Result<Uuid> {
        let id = Uuid::parse_str(worker_id).context("invalid worker identity")?;
        ensure!(
            !id.is_nil() && id.hyphenated().to_string() == worker_id,
            "invalid worker identity"
        );
        Ok(id)
    }

    /// The broker dictionary of this channel: the control literals, which
    /// include the owned bearer of its presence, and after `with_secrets` the
    /// job's provider secrets. A consumer masks what it sends with it.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the owned provider activity sink of G07 adopts it in its own slice"
        )
    )]
    pub(crate) fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// One worker-scoped member exchange for a consumer that owns its typed
    /// request and result (provider activity of G07): the route takes the
    /// worker identity of the request only, and a non-worker member is refused
    /// before any exchange. This channel is the canonical transport of the
    /// `ProviderActivity` member: it bounds the request, classifies refusals
    /// with the execution profile and screens answers with the broker
    /// dictionary. G07's sink still posts through the presence client's
    /// `send_bounded` until it adopts this entry.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the owned provider activity sink of G07 adopts it in its own slice"
        )
    )]
    pub(crate) async fn post_worker<T: DeserializeOwned>(
        &self,
        member: Member,
        worker_id: &str,
        request: &impl Serialize,
    ) -> Result<T> {
        self.post(member, worker_id, request).await
    }

    async fn post<T: DeserializeOwned>(
        &self,
        member: Member,
        worker_id: &str,
        request: &impl Serialize,
    ) -> Result<T> {
        let target = OwnedExecutionTargetV1::worker(member, Self::worker(worker_id)?)
            .map_err(|code| anyhow!("invalid owned execution target: {code}"))?;
        self.exchange(target, Some(serde_json::to_vec(request)?))
            .await
    }
}

/// Control channel of one batch execution.
#[derive(Clone)]
pub(crate) enum ExecutionControlV1 {
    /// Historical runner transport, removed with the Legacy runner.
    Runner(AuditClient),
    /// The broker's own owned binding.
    Owned(Arc<OwnedExecutionClient>),
}

impl fmt::Debug for ExecutionControlV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Runner(_) => "ExecutionControlV1::Runner(<private>)",
            Self::Owned(_) => "ExecutionControlV1::Owned(<private>)",
        })
    }
}

impl ExecutionControlV1 {
    /// Dictionary applied before any event or capture leaves the broker.
    pub(crate) fn redactor(&self) -> &Redactor {
        match self {
            Self::Runner(client) => &client.redactor,
            Self::Owned(client) => &client.redactor,
        }
    }

    /// The same channel masking the provider credentials of this job too.
    pub(crate) fn with_secrets(self, secrets: Vec<String>) -> Self {
        match self {
            Self::Runner(client) => Self::Runner(client.with_secrets(secrets)),
            Self::Owned(client) => Self::Owned(Arc::new(OwnedExecutionClient {
                transport: Arc::clone(&client.transport),
                redactor: client.redactor.union(&Redactor::new(secrets)),
                authority: client.authority,
            })),
        }
    }

    /// The owned channel of this execution, for a consumer whose member is
    /// wired on it (provider activity); `None` on the historical runner path.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the owned provider activity sink of G07 adopts it in its own slice"
        )
    )]
    pub(crate) fn owned_client(&self) -> Option<Arc<OwnedExecutionClient>> {
        match self {
            Self::Runner(_) => None,
            Self::Owned(client) => Some(Arc::clone(client)),
        }
    }

    /// The enrolled broker authority of an owned channel, which the launch
    /// preparation uses as its runtime authority; none for the runner.
    pub(crate) fn enrolled_authority(&self) -> Option<Uuid> {
        match self {
            Self::Runner(_) => None,
            Self::Owned(client) => Some(client.authority),
        }
    }

    /// The historical transport for consumers whose own owned member is not
    /// wired yet (egress channel, provider activity, relays). The owned
    /// channel answers `None`, and those consumers refuse fail-closed.
    pub(crate) fn runner(&self) -> Option<&AuditClient> {
        match self {
            Self::Runner(client) => Some(client),
            Self::Owned(_) => None,
        }
    }

    /// One supervision exchange with the exact pending input. The caller has
    /// already persisted the Pending and checked its own preconditions.
    pub(crate) async fn exchange(&self, input: Operation) -> Result<Operation> {
        match self {
            Self::Runner(client) => runner_exchange(client, input).await,
            Self::Owned(client) => owned_exchange(client, input).await,
        }
    }

    /// Control-plane audit event of the historical transport. The owned
    /// execution events member carries its own bounded kinds per worker.
    pub(crate) async fn post_control_event(&self, event: Value) -> Result<i64> {
        match self {
            Self::Runner(client) => client.post_control_event(event).await,
            Self::Owned(_) => Err(anyhow!(
                "owned execution events require their worker-bound member"
            )),
        }
    }

    /// General event ingestion of the historical transport only.
    pub(crate) async fn post_event(&self, event: Value) -> Result<i64> {
        match self {
            Self::Runner(client) => client.post_event(event).await,
            Self::Owned(_) => Err(anyhow!(
                "owned execution events require their worker-bound member"
            )),
        }
    }
}

async fn runner_exchange(client: &AuditClient, input: Operation) -> Result<Operation> {
    Ok(match input {
        Operation::Decision { request, .. } => {
            let answer = client.decide(&request).await?;
            let response = DecisionAnswerV1::new(
                serde_json::from_value(answer["decision"].clone())?,
                serde_json::from_value(answer["receipt"].clone())?,
            )?;
            Operation::Decision {
                request,
                response: Some(response),
            }
        }
        Operation::Admission { request, .. } => {
            let response = client.admit_supervised(&request).await?;
            Operation::Admission {
                request,
                response: Some(response),
            }
        }
        Operation::WorkerMutation { request, .. } => {
            let response = client
                .post_control(
                    &format!("api/v1/workers/{}/transitions", request.worker_id),
                    &request,
                )
                .await?;
            Operation::WorkerMutation {
                request,
                response: Some(response),
            }
        }
        Operation::Arm {
            parent,
            owned,
            request,
            ..
        } => {
            let response = client
                .post_control(
                    &format!("api/v1/workers/{}/arms", request.worker_id),
                    &request,
                )
                .await?;
            Operation::Arm {
                parent,
                owned,
                request,
                response: Some(response),
            }
        }
        Operation::WorkerClaim { request, .. } => {
            let response = client
                .post_control(
                    &format!("api/v1/workers/{}/armed-start-claims", request.worker_id),
                    &request,
                )
                .await?;
            Operation::WorkerClaim {
                request,
                response: Some(response),
            }
        }
        Operation::HelperClaim { request, .. } => {
            let response = client
                .post_control(
                    &format!(
                        "api/v1/workers/{}/helper-start-claims",
                        request.arm_receipt.worker_id
                    ),
                    &request,
                )
                .await?;
            Operation::HelperClaim {
                request,
                response: Some(response),
            }
        }
        Operation::HelperObservation { request, .. } => {
            let response = client
                .post_control(
                    &format!(
                        "api/v1/workers/{}/helper-observations",
                        request.arm_receipt.worker_id
                    ),
                    &request,
                )
                .await?;
            Operation::HelperObservation {
                request,
                response: Some(response),
            }
        }
        Operation::HelperCleanup { request, .. } => {
            let response = client
                .post_control(
                    &format!(
                        "api/v1/workers/{}/helper-cleanup",
                        request.arm_receipt.worker_id
                    ),
                    &request,
                )
                .await?;
            Operation::HelperCleanup {
                request,
                response: Some(response),
            }
        }
        Operation::Export { request, .. } => {
            let response = client
                .post_control(
                    &format!("api/v1/workers/{}/export-requests", request.worker_id),
                    &request,
                )
                .await?;
            Operation::Export {
                request,
                response: Some(response),
            }
        }
    })
}

/// The same exchanges on the owned execution members. The worker and arm
/// identifiers of the route come from the exact typed request; the decision
/// and the supervised reservation are refused until their members are wired.
async fn owned_exchange(client: &OwnedExecutionClient, input: Operation) -> Result<Operation> {
    Ok(match input {
        // OWNED_DECISION_MEMBERS_AVAILABLE stays false until these are wired.
        Operation::Decision { .. } | Operation::Admission { .. } => {
            return Err(anyhow!(
                "the owned decision and reservation members are not available to this broker"
            ));
        }
        Operation::WorkerMutation { request, .. } => {
            let response = client
                .post(Member::WorkerTransition, &request.worker_id, &request)
                .await?;
            Operation::WorkerMutation {
                request,
                response: Some(response),
            }
        }
        Operation::Arm {
            parent,
            owned,
            request,
            ..
        } => {
            let response = client
                .post(Member::Arm, &request.worker_id, &request)
                .await?;
            Operation::Arm {
                parent,
                owned,
                request,
                response: Some(response),
            }
        }
        Operation::WorkerClaim { request, .. } => {
            let response = client
                .post(Member::WorkerClaim, &request.worker_id, &request)
                .await?;
            Operation::WorkerClaim {
                request,
                response: Some(response),
            }
        }
        Operation::HelperClaim { request, .. } => {
            let response = client
                .post(
                    Member::HelperClaim,
                    &request.arm_receipt.worker_id,
                    &request,
                )
                .await?;
            Operation::HelperClaim {
                request,
                response: Some(response),
            }
        }
        Operation::HelperObservation { request, .. } => {
            let response = client
                .post(
                    Member::HelperObservation,
                    &request.arm_receipt.worker_id,
                    &request,
                )
                .await?;
            Operation::HelperObservation {
                request,
                response: Some(response),
            }
        }
        Operation::HelperCleanup { request, .. } => {
            let response = client
                .post(
                    Member::HelperCleanup,
                    &request.arm_receipt.worker_id,
                    &request,
                )
                .await?;
            Operation::HelperCleanup {
                request,
                response: Some(response),
            }
        }
        Operation::Export { request, .. } => {
            let response = client
                .post(Member::ExportRequest, &request.worker_id, &request)
                .await?;
            Operation::Export {
                request,
                response: Some(response),
            }
        }
    })
}

#[cfg(test)]
#[path = "control_port_tests.rs"]
mod tests;
