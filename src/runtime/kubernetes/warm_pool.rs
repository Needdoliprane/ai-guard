//! Namespace-scoped warm-pool effects. This does not admit Pods to the Mode 2 manager.
use super::{
    KubernetesError, KubernetesRuntime, MissionRequestPurpose, lease::LeaseAuthorityV1,
    valid_dns_label,
};
use crate::aifm::warm_pool::PodUidV1;
use crate::aifm::warm_pool_controller::{ReconcileReportV1, WarmPoolControllerConfigV1};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WarmPoolReconciliationError {
    Inspection(KubernetesError),
    NetworkPolicyNotQualified,
    EffectUncertain,
    /// ASTRA-121: Lease authority expired, conflicted, or was lost prior to mutation.
    LeaseLost,
    /// ASTRA-121: Graceful shutdown was requested while a reconciliation read was in progress.
    ShutdownRequested,
}

impl From<KubernetesError> for WarmPoolReconciliationError {
    fn from(error: KubernetesError) -> Self {
        Self::Inspection(error)
    }
}

impl KubernetesRuntime {
    /// ASTRA-125: Observe all warm-pool Pod UIDs currently occupying slots in `config.namespace`
    /// (including Pending, Running, and Terminating Pods), failing closed on partial lists
    /// (`metadata.continue != ""`) or duplicate UIDs.
    pub(crate) async fn observe_warm_pool_pod_uids(
        &self,
        config: &WarmPoolControllerConfigV1,
    ) -> Result<BTreeSet<PodUidV1>, WarmPoolReconciliationError> {
        if config.namespace != self.binding.namespace {
            return Err(KubernetesError::InvalidAuthority.into());
        }
        let path = format!("/api/v1/namespaces/{}/pods", config.namespace);
        let (status, listed) = self
            .transport
            .get_json(&path, MissionRequestPurpose::Observation)
            .await?;
        if status != 200 {
            return Err(KubernetesError::ApiRejected(status).into());
        }
        let pods = list_items(&listed, "v1", "PodList")?;
        let mut occupied = BTreeSet::new();
        for pod in pods {
            if pod
                .pointer("/metadata/labels/app.kubernetes.io~1component")
                .and_then(Value::as_str)
                != Some("warm-pool-virgin")
                || pod
                    .pointer("/metadata/labels/app.kubernetes.io~1part-of")
                    .and_then(Value::as_str)
                    != Some("ai-guard")
            {
                continue;
            }
            if pod["metadata"]["namespace"].as_str() != Some(config.namespace.as_str()) {
                return Err(KubernetesError::InvalidResponse.into());
            }
            let raw_uid = pod["metadata"]["uid"]
                .as_str()
                .ok_or(KubernetesError::InvalidResponse)?;
            let parsed_uid =
                PodUidV1::parse(raw_uid).map_err(|_| KubernetesError::InvalidResponse)?;
            if !occupied.insert(parsed_uid) {
                return Err(KubernetesError::InvalidResponse.into());
            }
        }
        Ok(occupied)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn reconcile_warm_pool_with_lease<ClockFn, AbortFn, ProgressFn>(
        &self,
        config: &WarmPoolControllerConfigV1,
        check_only: bool,
        now_ms: i64,
        mut lease: Option<&mut LeaseAuthorityV1>,
        mut clock: ClockFn,
        mut should_abort: AbortFn,
        mut mark_progress: ProgressFn,
    ) -> Result<ReconcileReportV1, WarmPoolReconciliationError>
    where
        ClockFn: FnMut() -> (DateTime<Utc>, i64),
        AbortFn: FnMut() -> bool,
        ProgressFn: FnMut(),
    {
        if config.namespace != self.binding.namespace || now_ms <= 0 {
            return Err(KubernetesError::InvalidAuthority.into());
        }
        let namespace = self.verify_authority().await?;
        if namespace
            .metadata
            .labels
            .get("pod-security.kubernetes.io/enforce")
            .map(String::as_str)
            != Some("restricted")
        {
            return Err(KubernetesError::InvalidAuthority.into());
        }
        let template = config
            .render_virgin_pod_manifest("ai-guard-wp-template")
            .map_err(|_| KubernetesError::InvalidAuthority)?;
        let (_, policies) = self
            .transport
            .get_json(
                &format!(
                    "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
                    config.namespace
                ),
                MissionRequestPurpose::Observation,
            )
            .await?;
        verify_network_policies(config, &template["metadata"]["labels"], &policies)?;
        let path = format!("/api/v1/namespaces/{}/pods", config.namespace);
        let (_, listed) = self
            .transport
            .get_json(&path, MissionRequestPurpose::Observation)
            .await?;
        let pods = list_items(&listed, "v1", "PodList")?;
        mark_progress();
        let mut occupied = 0;
        let mut seen = BTreeSet::new();
        let mut report = ReconcileReportV1 {
            version: 1,
            runtime_class_qualified: true,
            network_policy_verified: true,
            expired_evicted: 0,
            pending_destroyed: 0,
            virgin_created: 0,
            virgin_pods_ready: 0,
        };
        for pod in pods {
            if pod
                .pointer("/metadata/labels/app.kubernetes.io~1component")
                .and_then(Value::as_str)
                != Some("warm-pool-virgin")
                || pod
                    .pointer("/metadata/labels/app.kubernetes.io~1part-of")
                    .and_then(Value::as_str)
                    != Some("ai-guard")
            {
                continue;
            }
            if !seen.insert(
                pod["metadata"]["uid"]
                    .as_str()
                    .ok_or(KubernetesError::InvalidResponse)?,
            ) {
                return Err(KubernetesError::InvalidResponse.into());
            }
            occupied += 1;
            // Assigned, foreign, modified or deleting Pods are never adopted or deleted.
            if !virgin_pod(config, &template, pod) {
                continue;
            }
            let created = pod
                .pointer("/metadata/creationTimestamp")
                .and_then(Value::as_str)
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.timestamp_millis())
                .filter(|created| *created > 0 && *created <= now_ms)
                .ok_or(KubernetesError::InvalidResponse)?;
            let expired = now_ms.saturating_sub(created) >= config.virgin_pod_ttl_ms as i64;
            let terminal = matches!(
                pod.pointer("/status/phase").and_then(Value::as_str),
                Some("Failed" | "Succeeded")
            );
            if expired || terminal {
                if !check_only {
                    let confirmed = self
                        .delete_warm_pool_pod(
                            &path,
                            pod,
                            lease.as_deref_mut(),
                            &mut clock,
                            &mut should_abort,
                        )
                        .await?;
                    mark_progress();
                    if !confirmed {
                        continue;
                    }
                    occupied -= 1;
                    if expired {
                        report.expired_evicted += 1;
                    } else {
                        report.pending_destroyed += 1;
                    }
                }
            } else {
                report.virgin_pods_ready += usize::from(pod_ready(pod));
            }
        }
        if !check_only {
            // Pending Pods occupy slots but cannot satisfy the readiness floor.
            let deficit = config
                .min_ready
                .saturating_sub(report.virgin_pods_ready)
                .min(config.max_ready.saturating_sub(occupied));
            for _ in 0..deficit {
                self.verify_authority().await?;
                if should_abort() {
                    return Err(WarmPoolReconciliationError::ShutdownRequested);
                }
                if let Some(auth) = lease.as_deref_mut() {
                    self.ensure_lease_authority_with_clock(auth, &mut clock)
                        .await
                        .map_err(|_| WarmPoolReconciliationError::LeaseLost)?;
                }
                let name = format!("ai-guard-wp-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let manifest = config
                    .render_virgin_pod_manifest(&name)
                    .map_err(|_| KubernetesError::InvalidAuthority)?;
                let (status, accepted) = self
                    .transport
                    .post_json(&path, &manifest)
                    .await
                    .map_err(|_| WarmPoolReconciliationError::EffectUncertain)?;
                if status != 201
                    || !virgin_pod(config, &template, &accepted)
                    || accepted["metadata"]["name"] != name
                {
                    return Err(WarmPoolReconciliationError::EffectUncertain);
                }
                let (status, observed) = self
                    .transport
                    .get_json(
                        &format!("{path}/{name}"),
                        MissionRequestPurpose::Observation,
                    )
                    .await
                    .map_err(|_| WarmPoolReconciliationError::EffectUncertain)?;
                if status != 200
                    || !virgin_pod(config, &template, &observed)
                    || observed["metadata"]["uid"] != accepted["metadata"]["uid"]
                {
                    return Err(WarmPoolReconciliationError::EffectUncertain);
                }
                mark_progress();
                report.virgin_created += 1;
                report.virgin_pods_ready += usize::from(pod_ready(&observed));
            }
        }
        Ok(report)
    }

    async fn delete_warm_pool_pod<ClockFn, AbortFn>(
        &self,
        path: &str,
        pod: &Value,
        lease: Option<&mut LeaseAuthorityV1>,
        clock: &mut ClockFn,
        should_abort: &mut AbortFn,
    ) -> Result<bool, WarmPoolReconciliationError>
    where
        ClockFn: FnMut() -> (DateTime<Utc>, i64),
        AbortFn: FnMut() -> bool,
    {
        self.verify_authority().await?;
        if should_abort() {
            return Err(WarmPoolReconciliationError::ShutdownRequested);
        }
        if let Some(auth) = lease {
            self.ensure_lease_authority_with_clock(auth, clock)
                .await
                .map_err(|_| WarmPoolReconciliationError::LeaseLost)?;
        }
        let name = pod["metadata"]["name"]
            .as_str()
            .ok_or(KubernetesError::InvalidResponse)?;
        let path = format!("{path}/{name}");
        let status = self.transport.delete_json_with_body(&path, &json!({
            "apiVersion": "v1", "kind": "DeleteOptions",
            "preconditions": {"uid": pod["metadata"]["uid"], "resourceVersion": pod["metadata"]["resourceVersion"]}
        })).await.map_err(|_| WarmPoolReconciliationError::EffectUncertain)?;
        if !matches!(status, 200 | 202 | 404) {
            return Err(WarmPoolReconciliationError::EffectUncertain);
        }
        let (status, observed) = self
            .transport
            .get_json(&path, MissionRequestPurpose::Observation)
            .await
            .map_err(|_| WarmPoolReconciliationError::EffectUncertain)?;
        deletion_confirmed(status, pod, &observed)
    }
}

pub(super) fn deletion_confirmed(
    status: u16,
    pod: &Value,
    observed: &Value,
) -> Result<bool, WarmPoolReconciliationError> {
    if status == 404 {
        return Ok(true);
    }
    if status == 200
        && observed["apiVersion"] == "v1"
        && observed["kind"] == "Pod"
        && ["uid", "namespace", "name"]
            .iter()
            .all(|key| observed["metadata"][*key] == pod["metadata"][*key])
        && observed["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|value| chrono::DateTime::parse_from_rfc3339(value).is_ok())
    {
        return Ok(false);
    }
    Err(WarmPoolReconciliationError::EffectUncertain)
}

#[test]
fn terminating_pod_keeps_its_slot_until_absence_is_confirmed() {
    let pod = json!({"apiVersion":"v1","kind":"Pod",
        "metadata":{"uid":"first","namespace":"pool","name":"pod"}});
    let mut observed = pod.clone();
    assert!(deletion_confirmed(200, &pod, &observed).is_err());
    observed["metadata"]["deletionTimestamp"] = json!("invalid");
    assert!(deletion_confirmed(200, &pod, &observed).is_err());
    observed["metadata"]["deletionTimestamp"] = json!("2026-12-11T21:17:00Z");
    assert_eq!(deletion_confirmed(200, &pod, &observed), Ok(false));
    observed["metadata"]["uid"] = json!("replacement");
    assert!(deletion_confirmed(200, &pod, &observed).is_err());
    assert_eq!(deletion_confirmed(404, &pod, &Value::Null), Ok(true));
}

fn list_items<'a>(
    value: &'a Value,
    api: &str,
    kind: &str,
) -> Result<&'a Vec<Value>, KubernetesError> {
    if value["apiVersion"] != api
        || value["kind"] != kind
        || value
            .pointer("/metadata/continue")
            .is_some_and(|value| value.as_str() != Some(""))
    {
        return Err(KubernetesError::InvalidResponse);
    }
    value["items"]
        .as_array()
        .ok_or(KubernetesError::InvalidResponse)
}

fn virgin_pod(config: &WarmPoolControllerConfigV1, template: &Value, pod: &Value) -> bool {
    pod["apiVersion"] == "v1"
        && pod["kind"] == "Pod"
        && pod["metadata"]["namespace"] == config.namespace
        && pod["metadata"]["name"]
            .as_str()
            .is_some_and(|name| valid_dns_label(name) && name.starts_with("ai-guard-wp-"))
        && pod["metadata"]["uid"]
            .as_str()
            .is_some_and(|uid| PodUidV1::parse(uid).is_ok())
        && pod["metadata"]["resourceVersion"]
            .as_str()
            .is_some_and(|version| !version.is_empty())
        && pod["metadata"]["deletionTimestamp"].is_null()
        && pod["metadata"]["labels"] == template["metadata"]["labels"]
        && ["annotations", "ownerReferences"]
            .iter()
            .all(|key| empty(&pod["metadata"][key]))
        && [
            "volumes",
            "initContainers",
            "ephemeralContainers",
            "imagePullSecrets",
        ]
        .iter()
        .all(|key| empty(&pod["spec"][key]))
        && [
            "env",
            "envFrom",
            "volumeMounts",
            "volumeDevices",
            "args",
            "lifecycle",
            "startupProbe",
            "livenessProbe",
            "readinessProbe",
        ]
        .iter()
        .all(|key| empty(&pod["spec"]["containers"][0][key]))
        && empty(&pod["spec"]["containers"][0]["securityContext"]["capabilities"]["add"])
        && pod["spec"]["containers"][0]["securityContext"]["privileged"] != true
        && contains_template(&template["spec"], &pod["spec"])
}

fn empty(value: &Value) -> bool {
    value.is_null()
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(serde_json::Map::is_empty)
}

fn contains_template(expected: &Value, observed: &Value) -> bool {
    match expected {
        Value::Object(fields) => fields.iter().all(|(key, value)| {
            (value == false
                && observed[key].is_null()
                && matches!(
                    key.as_str(),
                    "hostNetwork" | "hostPID" | "hostIPC" | "shareProcessNamespace" | "tty"
                ))
                || contains_template(value, &observed[key])
        }),
        Value::Array(values) => observed.as_array().is_some_and(|actual| {
            values.len() == actual.len()
                && values
                    .iter()
                    .zip(actual)
                    .all(|(expected, actual)| contains_template(expected, actual))
        }),
        _ => expected == observed,
    }
}

fn pod_ready(pod: &Value) -> bool {
    pod["status"]["phase"] == "Running"
        && pod["status"]["conditions"]
            .as_array()
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|condition| condition["type"] == "Ready" && condition["status"] == "True")
            })
}

fn verify_network_policies(
    config: &WarmPoolControllerConfigV1,
    labels: &Value,
    policies: &Value,
) -> Result<(), WarmPoolReconciliationError> {
    let mut baseline = false;
    for policy in list_items(policies, "networking.k8s.io/v1", "NetworkPolicyList")? {
        if policy["metadata"]["namespace"] != config.namespace {
            return Err(KubernetesError::InvalidResponse.into());
        }
        // Only a namespace-wide deny-all is accepted; narrower/complex policies
        // cannot establish this controller's zero-egress prerequisite.
        let selector = &policy["spec"]["podSelector"];
        let matches = selector.as_object().is_some_and(|selector| {
            empty(&policy["spec"]["podSelector"]["matchExpressions"])
                && selector.get("matchLabels").is_none_or(|entries| {
                    entries.as_object().is_some_and(|entries| {
                        entries.iter().all(|(key, value)| labels[key] == *value)
                    })
                })
        });
        let types = &policy["spec"]["policyTypes"];
        let egress = types
            .as_array()
            .is_some_and(|types| types.iter().any(|value| value == "Egress"))
            || (empty(types) && !policy["spec"]["egress"].is_null());
        if !egress {
            continue;
        }
        if !empty(&selector["matchExpressions"]) || !selector.is_object() {
            return Err(WarmPoolReconciliationError::NetworkPolicyNotQualified);
        }
        if !matches {
            continue;
        }
        if !empty(&policy["spec"]["egress"]) {
            return Err(WarmPoolReconciliationError::NetworkPolicyNotQualified);
        }
        baseline |= policy["metadata"]["name"] == config.network_policy_name
            && policy["metadata"]["deletionTimestamp"].is_null()
            && empty(&selector["matchLabels"]);
    }
    if baseline {
        Ok(())
    } else {
        Err(WarmPoolReconciliationError::NetworkPolicyNotQualified)
    }
}

#[cfg(test)]
#[path = "warm_pool_tests.rs"]
mod tests;
