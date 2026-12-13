//! Native Kubernetes `coordination.k8s.io/v1` `Lease` leader election for
//! active-passive controllers (e.g. `warm-pool-controller` in `replicas: 2`).
//!
//! Uses strict optimistic concurrency (`metadata.resourceVersion` CAS on `PUT`,
//! `409 Conflict` fail-closed to standby) so two replicas never reconcile the
//! same namespace concurrently while failover completes within `lease_duration_secs`
//! (default 15 s, or immediately on graceful `SIGTERM` release).

use super::{KubernetesError, KubernetesRuntime, MissionRequestPurpose, valid_dns_label};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

pub const DEFAULT_LEASE_DURATION_SECS: u64 = 15;
pub const DEFAULT_LEASE_RENEW_SECS: u64 = 5;
pub const MIN_LEASE_DURATION_SECS: u64 = 1;
pub const MAX_LEASE_DURATION_SECS: u64 = 120;
const MAX_HOLDER_IDENTITY_LEN: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaseElectionConfigV1 {
    pub lease_name: String,
    pub holder_identity: String,
    pub lease_duration_secs: u64,
    pub lease_renew_secs: u64,
}

impl LeaseElectionConfigV1 {
    pub(crate) fn new(
        lease_name: String,
        holder_identity: String,
        lease_duration_secs: u64,
        lease_renew_secs: u64,
    ) -> Result<Self, KubernetesError> {
        if !valid_dns_label(&lease_name)
            || !valid_holder_identity(&holder_identity)
            || !(MIN_LEASE_DURATION_SECS..=MAX_LEASE_DURATION_SECS).contains(&lease_duration_secs)
            || lease_renew_secs == 0
            || lease_renew_secs >= lease_duration_secs
        {
            return Err(KubernetesError::InvalidAuthority);
        }
        Ok(Self {
            lease_name,
            holder_identity,
            lease_duration_secs,
            lease_renew_secs,
        })
    }

    /// Standby poll interval bounded to `min(2s, lease_renew_secs)` so failover
    /// reacts promptly once the Lease expires or is released on `SIGTERM`.
    pub(crate) fn standby_poll_secs(&self) -> u64 {
        self.lease_renew_secs.clamp(1, 2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeaseObservationV1 {
    pub is_leader: bool,
    pub holder_identity: Option<String>,
    pub lease_transitions: u64,
    pub resource_version: Option<String>,
}

fn valid_holder_identity(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_HOLDER_IDENTITY_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn format_micro_time(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_lease_time(value: Option<&Value>) -> Option<DateTime<Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn lease_collection_path(namespace: &str) -> String {
    format!("/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases")
}

fn lease_item_path(namespace: &str, name: &str) -> String {
    format!("/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases/{name}")
}

struct ParsedLease {
    holder: Option<String>,
    acquire_time: Option<DateTime<Utc>>,
    renew_time: Option<DateTime<Utc>>,
    duration_secs: u64,
    transitions: u64,
    resource_version: String,
}

fn validate_lease_object(
    obj: &Value,
    expected_namespace: &str,
    expected_name: &str,
) -> Result<ParsedLease, KubernetesError> {
    if obj["apiVersion"] != "coordination.k8s.io/v1"
        || obj["kind"] != "Lease"
        || obj["metadata"]["name"].as_str() != Some(expected_name)
        || obj["metadata"]["namespace"].as_str() != Some(expected_namespace)
    {
        return Err(KubernetesError::InvalidResponse);
    }
    let resource_version = obj["metadata"]["resourceVersion"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(KubernetesError::InvalidResponse)?
        .to_owned();
    let holder = obj["spec"]["holderIdentity"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let acquire_time = parse_lease_time(obj.pointer("/spec/acquireTime"));
    let renew_time = parse_lease_time(obj.pointer("/spec/renewTime"));
    let duration_secs = obj["spec"]["leaseDurationSeconds"]
        .as_u64()
        .unwrap_or(DEFAULT_LEASE_DURATION_SECS);
    let transitions = obj["spec"]["leaseTransitions"].as_u64().unwrap_or(0);
    Ok(ParsedLease {
        holder,
        acquire_time,
        renew_time,
        duration_secs,
        transitions,
        resource_version,
    })
}

impl KubernetesRuntime {
    /// Attempt to acquire or renew the configured `coordination.k8s.io/v1` `Lease`
    /// using optimistic concurrency (`resourceVersion` CAS).
    ///
    /// Returns `is_leader: true` strictly when the API server confirms a `200`/`201`
    /// write owned by `config.holder_identity`. Any `409 Conflict` or active peer
    /// holder returns `is_leader: false` fail-closed.
    pub(crate) async fn try_acquire_or_renew_lease(
        &self,
        config: &LeaseElectionConfigV1,
        now: DateTime<Utc>,
    ) -> Result<LeaseObservationV1, KubernetesError> {
        let ns = &self.binding.namespace;
        let item_path = lease_item_path(ns, &config.lease_name);
        let (status, existing) = self
            .transport
            .get_json(&item_path, MissionRequestPurpose::Observation)
            .await?;

        let now_str = format_micro_time(now);

        if status == 404 {
            let body = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": config.lease_name,
                    "namespace": ns,
                },
                "spec": {
                    "holderIdentity": config.holder_identity,
                    "leaseDurationSeconds": config.lease_duration_secs,
                    "acquireTime": now_str,
                    "renewTime": now_str,
                    "leaseTransitions": 0,
                }
            });
            let (post_status, created) = self
                .transport
                .post_json(&lease_collection_path(ns), &body)
                .await?;
            if post_status == 409 {
                return Ok(LeaseObservationV1 {
                    is_leader: false,
                    holder_identity: None,
                    lease_transitions: 0,
                    resource_version: None,
                });
            }
            let parsed = validate_lease_object(&created, ns, &config.lease_name)?;
            let is_leader = parsed.holder.as_deref() == Some(config.holder_identity.as_str());
            return Ok(LeaseObservationV1 {
                is_leader,
                holder_identity: parsed.holder,
                lease_transitions: parsed.transitions,
                resource_version: Some(parsed.resource_version),
            });
        }

        if status != 200 {
            return Err(KubernetesError::ApiRejected(status));
        }

        let current = validate_lease_object(&existing, ns, &config.lease_name)?;

        let held_by_self = current.holder.as_deref() == Some(config.holder_identity.as_str());
        let expired = match (
            current.holder.as_deref(),
            current.renew_time.or(current.acquire_time),
        ) {
            (None, _) => true,
            (Some(_), None) => true,
            (Some(_), Some(last_renew)) => {
                let elapsed_ms = now.signed_duration_since(last_renew).num_milliseconds();
                elapsed_ms >= (current.duration_secs as i64).saturating_mul(1000)
            }
        };

        if !held_by_self && !expired {
            return Ok(LeaseObservationV1 {
                is_leader: false,
                holder_identity: current.holder,
                lease_transitions: current.transitions,
                resource_version: Some(current.resource_version),
            });
        }

        let (next_acquire, next_transitions) = if held_by_self {
            (
                current
                    .acquire_time
                    .map(format_micro_time)
                    .unwrap_or_else(|| now_str.clone()),
                current.transitions,
            )
        } else {
            (now_str.clone(), current.transitions.saturating_add(1))
        };

        let updated_body = json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {
                "name": config.lease_name,
                "namespace": ns,
                "resourceVersion": current.resource_version,
            },
            "spec": {
                "holderIdentity": config.holder_identity,
                "leaseDurationSeconds": config.lease_duration_secs,
                "acquireTime": next_acquire,
                "renewTime": now_str,
                "leaseTransitions": next_transitions,
            }
        });

        let (put_status, updated) = self.transport.put_json(&item_path, &updated_body).await?;
        if matches!(put_status, 404 | 409) {
            return Ok(LeaseObservationV1 {
                is_leader: false,
                holder_identity: current.holder,
                lease_transitions: current.transitions,
                resource_version: Some(current.resource_version),
            });
        }
        let next = validate_lease_object(&updated, ns, &config.lease_name)?;
        let is_leader = next.holder.as_deref() == Some(config.holder_identity.as_str());
        Ok(LeaseObservationV1 {
            is_leader,
            holder_identity: next.holder,
            lease_transitions: next.transitions,
            resource_version: Some(next.resource_version),
        })
    }

    /// Best-effort graceful step-down on `SIGTERM`/`SIGINT`: clears `holderIdentity`
    /// using optimistic concurrency (`resourceVersion`) only if still owned by this
    /// replica, allowing a standby replica to acquire leadership on its very next poll.
    pub(crate) async fn release_lease_best_effort(&self, config: &LeaseElectionConfigV1) {
        let ns = &self.binding.namespace;
        let item_path = lease_item_path(ns, &config.lease_name);
        let Ok((200, existing)) = self
            .transport
            .get_json(&item_path, MissionRequestPurpose::Observation)
            .await
        else {
            return;
        };
        let Ok(current) = validate_lease_object(&existing, ns, &config.lease_name) else {
            return;
        };
        if current.holder.as_deref() != Some(config.holder_identity.as_str()) {
            return;
        }
        let release_body = json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {
                "name": config.lease_name,
                "namespace": ns,
                "resourceVersion": current.resource_version,
            },
            "spec": {
                "holderIdentity": Value::Null,
                "leaseDurationSeconds": current.duration_secs,
                "acquireTime": current.acquire_time.map(format_micro_time),
                "renewTime": format_micro_time(Utc::now()),
                "leaseTransitions": current.transitions,
            }
        });
        let _ = self.transport.put_json(&item_path, &release_body).await;
    }
}
