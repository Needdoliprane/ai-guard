//! Cluster-side Mode 2 Warm-Pool reconciler / controller (`AIFM-032`).
//!
//! Maintains a bounded pool of **virgin**, kernel-isolated (`gVisor` / `Kata`)
//! worker Pods in a dedicated namespace:
//! - Enforces `min_ready <= target_ready <= max_ready <= MAX_WARM_POOL_SIZE`.
//! - Fails closed (`RuntimeClassNotQualified`) if the cluster does not expose
//!   an allowlisted `gVisor` (`runsc`/`gvisor`) or `Kata` (`kata*`)
//!   `RuntimeClass` — NEVER falls back to unconfined `runc`.
//! - Enforces PSS `restricted` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`,
//!   `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`),
//!   `automountServiceAccountToken: false`, immutable `@sha256:...` image ref,
//!   zero env vars, zero volumes, zero tenant labels/annotations, and zero pre-mounted secrets.
//! - Evicts expired virgin Pods past `virgin_pod_ttl_ms` and drains/destroys
//!   revoked/terminated Pods cleanly before replenishing.
use super::warm_pool::{
    MAX_VIRGIN_POD_TTL_MS, MAX_WARM_POOL_SIZE, MIN_VIRGIN_POD_TTL_MS, PodResourceAllocationV1,
    PodUidV1, QualifiedRuntimeClassV1, VirginNetworkModeV1, VirginPodCandidateV1, WarmPoolError,
    WarmPoolManager, verify_kernel_isolation_runtime_class,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const WARM_POOL_CONTROLLER_SCHEMA_V1: &str = "ai-guard.warm-pool-controller-config.v1";

/// Declarative cluster-side configuration for the Mode 2 Warm-Pool controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolControllerConfigV1 {
    pub schema: String,
    pub namespace: String,
    pub runtime_class_name: String,
    pub expected_runtime_handler: String,
    pub network_policy_name: String,
    /// Immutable worker image pinned by digest (`repo@sha256:<64hex>`).
    pub image_ref: String,
    pub min_ready: usize,
    pub max_ready: usize,
    pub virgin_pod_ttl_ms: u64,
    pub reconcile_interval_secs: u64,
}

impl WarmPoolControllerConfigV1 {
    pub fn validate(&self) -> Result<QualifiedRuntimeClassV1, WarmPoolError> {
        if self.schema != WARM_POOL_CONTROLLER_SCHEMA_V1 {
            return Err(WarmPoolError::InvalidConfig(
                "schema must be ai-guard.warm-pool-controller-config.v1",
            ));
        }
        if !crate::runtime::kubernetes::valid_dns_label(&self.namespace)
            || matches!(
                self.namespace.as_str(),
                "default" | "kube-system" | "kube-public" | "kube-node-lease"
            )
        {
            return Err(WarmPoolError::InvalidConfig(
                "warm-pool controller namespace must be a dedicated non-system DNS label",
            ));
        }
        if !crate::runtime::kubernetes::valid_dns_label(&self.network_policy_name) {
            return Err(WarmPoolError::InvalidConfig(
                "network_policy_name must be a valid DNS label",
            ));
        }
        if !super::warm_pool::valid_immutable_image_ref(&self.image_ref) {
            return Err(WarmPoolError::InvalidConfig(
                "image_ref must be pinned by immutable @sha256 digest",
            ));
        }
        if self.min_ready > self.max_ready
            || self.max_ready == 0
            || self.max_ready > MAX_WARM_POOL_SIZE
        {
            return Err(WarmPoolError::InvalidConfig(
                "invalid min_ready / max_ready warm-pool bounds",
            ));
        }
        if !(MIN_VIRGIN_POD_TTL_MS..=MAX_VIRGIN_POD_TTL_MS).contains(&self.virgin_pod_ttl_ms) {
            return Err(WarmPoolError::InvalidConfig(
                "virgin_pod_ttl_ms out of allowed bounds",
            ));
        }
        if !(1..=3600).contains(&self.reconcile_interval_secs) {
            return Err(WarmPoolError::InvalidConfig(
                "reconcile_interval_secs must be between 1 and 3600",
            ));
        }
        verify_kernel_isolation_runtime_class(
            &self.runtime_class_name,
            &self.expected_runtime_handler,
            false,
        )
    }

    /// Renders a strictly hardened, PSS `restricted`, Zero-Secret virgin Pod
    /// manifest pinned to the qualified `RuntimeClass` (`runsc` / `kata*`).
    pub fn render_virgin_pod_manifest(&self, pod_name: &str) -> Result<Value, WarmPoolError> {
        let rc = self.validate()?;
        Ok(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": pod_name,
                "namespace": self.namespace,
                "labels": {
                    "app.kubernetes.io/part-of": "ai-guard",
                    "app.kubernetes.io/component": "warm-pool-virgin",
                    "ai-guard.ovpt.io/pool-state": "virgin"
                }
            },
            "spec": {
                "runtimeClassName": rc.name(),
                "automountServiceAccountToken": false,
                "enableServiceLinks": false,
                "restartPolicy": "Never",
                "hostNetwork": false,
                "hostPID": false,
                "hostIPC": false,
                "shareProcessNamespace": false,
                "securityContext": {
                    "runAsNonRoot": true,
                    "runAsUser": 1000,
                    "runAsGroup": 1000,
                    "fsGroup": 1000,
                    "seccompProfile": {
                        "type": "RuntimeDefault"
                    }
                },
                "containers": [{
                    "name": "worker",
                    "image": self.image_ref,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/usr/local/bin/ai-guard-provider", "kubernetes-session-v3"],
                    "stdin": true,
                    "stdinOnce": true,
                    "tty": false,
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "readOnlyRootFilesystem": true,
                        "capabilities": {
                            "drop": ["ALL"]
                        }
                    },
                    "resources": {
                        "requests": {
                            "cpu": "250m",
                            "memory": "256Mi",
                            "ephemeral-storage": "16Mi"
                        },
                        "limits": {
                            "cpu": "1",
                            "memory": "512Mi",
                            "ephemeral-storage": "16Mi"
                        }
                    }
                }]
            }
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReportV1 {
    pub version: u32,
    pub runtime_class_qualified: bool,
    pub network_policy_verified: bool,
    pub expired_evicted: usize,
    pub pending_destroyed: usize,
    pub virgin_created: usize,
    pub virgin_pods_ready: usize,
}

/// The manager registers Pod identities without observing Kubernetes Ready conditions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerReconcileReportV1 {
    pub version: u32,
    pub runtime_class_qualified: bool,
    pub network_policy_verified: bool,
    pub expired_evicted: usize,
    pub pending_destroyed: usize,
    pub virgin_created: usize,
    pub virgin_pods_registered: usize,
    pub virgin_pods_ready: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct ObservedClusterPodV1 {
    pub pod_uid: PodUidV1,
    pub pod_name: String,
}

/// Single-pass cluster-side reconciliation step against a durable `WarmPoolManager`:
/// 1. Validates config + fails closed on `RuntimeClass` (`gVisor`/`Kata`) & deny-all `NetworkPolicy`.
/// 2. Evicts expired virgin Pods past `virgin_pod_ttl_ms` and triggers cluster deletion.
/// 3. Destroys any Pods in `pending_destruction` (e.g. kill-switched or completed) and confirms destruction.
/// 4. Replenishes the manager queue up to `min_ready`, capped by `max_ready.saturating_sub(occupied)`
///    where `occupied` deduplicates SQLite allocations and observed cluster Pods (`ASTRA-125`).
pub fn reconcile_warm_pool_once<CreateFn, DeleteFn>(
    config: &WarmPoolControllerConfigV1,
    manager: &WarmPoolManager,
    runtime_class_present: bool,
    network_policy_verified: bool,
    now_ms: i64,
    create_pod: CreateFn,
    delete_pod: DeleteFn,
) -> Result<ManagerReconcileReportV1, WarmPoolError>
where
    CreateFn: FnMut(&str, &Value) -> Result<ObservedClusterPodV1, WarmPoolError>,
    DeleteFn: FnMut(&PodUidV1) -> Result<bool, WarmPoolError>,
{
    reconcile_warm_pool_once_with_inventory(
        config,
        manager,
        runtime_class_present,
        network_policy_verified,
        now_ms,
        None,
        create_pod,
        delete_pod,
    )
}

/// ASTRA-125: Durable warm-pool reconciliation bounded by deduplicated cluster + SQLite
/// occupancy so reopening `--state-dir` never exceeds `max_ready` while preserving an
/// empty unverified `virgin_queue` on restart (`M56`).
#[allow(clippy::too_many_arguments)]
pub fn reconcile_warm_pool_once_with_inventory<CreateFn, DeleteFn>(
    config: &WarmPoolControllerConfigV1,
    manager: &WarmPoolManager,
    runtime_class_present: bool,
    network_policy_verified: bool,
    now_ms: i64,
    observed_cluster_pod_uids: Option<&std::collections::BTreeSet<PodUidV1>>,
    mut create_pod: CreateFn,
    mut delete_pod: DeleteFn,
) -> Result<ManagerReconcileReportV1, WarmPoolError>
where
    CreateFn: FnMut(&str, &Value) -> Result<ObservedClusterPodV1, WarmPoolError>,
    DeleteFn: FnMut(&PodUidV1) -> Result<bool, WarmPoolError>,
{
    let qualified_rc = config.validate()?;
    if !runtime_class_present {
        return Err(WarmPoolError::RuntimeClassNotQualified(
            "cluster does not expose the configured gVisor/Kata RuntimeClass",
        ));
    }
    if !network_policy_verified {
        return Err(WarmPoolError::InvalidConfig(
            "default-deny egress NetworkPolicy is not verified in warm-pool namespace",
        ));
    }

    // 1. Evict expired virgin Pods and destroy them on the cluster.
    let expired = manager.recycle_expired_virgin_pods(now_ms)?;
    let mut expired_evicted = 0_usize;
    let mut confirmed_deleted = std::collections::BTreeSet::new();
    for pod_uid in &expired {
        if delete_pod(pod_uid)? {
            manager.confirm_pod_destroyed(pod_uid, now_ms)?;
            confirmed_deleted.insert(pod_uid.clone());
            expired_evicted += 1;
        }
    }

    // 2. Drain any pending-destruction Pods (e.g. kill-switched or terminated).
    let pending = manager.pending_destruction_pods()?;
    let mut pending_destroyed = 0_usize;
    for pod_uid in pending.iter().filter(|uid| !expired.contains(uid)) {
        if delete_pod(pod_uid)? {
            manager.confirm_pod_destroyed(pod_uid, now_ms)?;
            confirmed_deleted.insert(pod_uid.clone());
            pending_destroyed += 1;
        }
    }

    // 3. Replenish virgin Pods up to min_ready, bounded by `max_ready - occupied`
    //    where `occupied` is the deduplicated union of SQLite active/pending Pods and
    //    observed cluster warm-pool Pods (excluding Pods confirmed absent in steps 1-2).
    let mut occupied_uids = manager.active_or_pending_pod_uids()?;
    if let Some(cluster_uids) = observed_cluster_pod_uids {
        for uid in cluster_uids {
            if !confirmed_deleted.contains(uid) {
                occupied_uids.insert(uid.clone());
            }
        }
    }
    let current_virgin = manager.virgin_pool_len()?;
    let deficit = config
        .min_ready
        .saturating_sub(current_virgin)
        .min(config.max_ready.saturating_sub(occupied_uids.len()));
    let mut virgin_created = 0_usize;
    for _ in 0..deficit {
        let suffix = &Uuid::new_v4().simple().to_string()[..12];
        let pod_name = format!("ai-guard-wp-{suffix}");
        let manifest = config.render_virgin_pod_manifest(&pod_name)?;
        let observed = create_pod(&pod_name, &manifest)?;
        let candidate = VirginPodCandidateV1 {
            pod_uid: observed.pod_uid,
            pod_name: observed.pod_name,
            namespace: config.namespace.clone(),
            image_ref: config.image_ref.clone(),
            runtime_class_name: qualified_rc.name().to_owned(),
            runtime_class_handler: qualified_rc.handler().to_owned(),
            runtime_class_deleting: false,
            read_only_root_filesystem: true,
            allow_privilege_escalation: false,
            run_as_non_root: true,
            network_mode: VirginNetworkModeV1::None,
            mounted_volumes: Vec::new(),
            env_vars: BTreeMap::new(),
            secret_refs: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
            resources: PodResourceAllocationV1 {
                cpu_millicores: 1_000,
                memory_mib: 512,
            },
        };
        manager.admit_virgin_pod(candidate, now_ms)?;
        virgin_created += 1;
    }

    Ok(ManagerReconcileReportV1 {
        version: 1,
        runtime_class_qualified: true,
        network_policy_verified: true,
        expired_evicted,
        pending_destroyed,
        virgin_created,
        virgin_pods_registered: manager.virgin_pool_len()?,
        virgin_pods_ready: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aifm::warm_pool::WarmPoolConfigV1;

    fn sample_config(handler: &str) -> WarmPoolControllerConfigV1 {
        WarmPoolControllerConfigV1 {
            schema: WARM_POOL_CONTROLLER_SCHEMA_V1.into(),
            namespace: "ai-guard-warm-pool".into(),
            runtime_class_name: "gvisor".into(),
            expected_runtime_handler: handler.into(),
            network_policy_name: "ai-guard-default-deny".into(),
            image_ref: format!(
                "docker.io/dolicorp/ai-guard-worker@sha256:{}",
                "a".repeat(64)
            ),
            min_ready: 2,
            max_ready: 4,
            virgin_pod_ttl_ms: 60_000,
            reconcile_interval_secs: 10,
        }
    }

    fn enabled_manager() -> WarmPoolManager {
        let cfg = WarmPoolConfigV1 {
            enabled: true,
            max_virgin_pods: 4,
            virgin_pod_ttl_ms: 60_000,
            ..Default::default()
        };
        WarmPoolManager::new(cfg).unwrap()
    }

    #[test]
    fn controller_refuses_runc_and_missing_runtime_class_fail_closed() {
        let bad = sample_config("runc");
        assert!(matches!(
            bad.validate(),
            Err(WarmPoolError::RuntimeClassNotQualified(_))
        ));

        let good = sample_config("runsc");
        let manager = enabled_manager();
        let err = reconcile_warm_pool_once(
            &good,
            &manager,
            false,
            true,
            1_000,
            |_, _| unreachable!("must not create pod when RuntimeClass is absent"),
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(matches!(err, WarmPoolError::RuntimeClassNotQualified(_)));
    }

    #[test]
    fn controller_replenishes_evicts_expired_and_enforces_zero_secret_manifest() {
        let cfg = sample_config("runsc");
        let manager = enabled_manager();
        let mut created_manifests = Vec::new();
        let mut deleted = Vec::new();

        // Pass 1: replenishes from 0 -> 2 virgin pods with PSS restricted + Zero-Secret manifests.
        let r1 = reconcile_warm_pool_once(
            &cfg,
            &manager,
            true,
            true,
            10_000,
            |name, manifest| {
                created_manifests.push(manifest.clone());
                assert_eq!(manifest["spec"]["runtimeClassName"], "gvisor");
                assert_eq!(manifest["spec"]["automountServiceAccountToken"], false);
                assert!(manifest["spec"]["containers"][0].get("env").is_none());
                assert!(manifest["spec"].get("volumes").is_none());
                Ok(ObservedClusterPodV1 {
                    pod_uid: PodUidV1::new(Uuid::new_v4()).unwrap(),
                    pod_name: name.to_owned(),
                })
            },
            |uid| {
                deleted.push(uid.clone());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(r1.virgin_created, 2);
        assert_eq!(r1.virgin_pods_registered, 2);
        assert_eq!(r1.virgin_pods_ready, None);
        assert!(deleted.is_empty());

        // Pass 2: after TTL (10_000 + 60_001), evicts both expired pods and replenishes 2 fresh ones.
        let r2 = reconcile_warm_pool_once(
            &cfg,
            &manager,
            true,
            true,
            70_001,
            |name, _| {
                Ok(ObservedClusterPodV1 {
                    pod_uid: PodUidV1::new(Uuid::new_v4()).unwrap(),
                    pod_name: name.to_owned(),
                })
            },
            |uid| {
                deleted.push(uid.clone());
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(r2.expired_evicted, 2);
        assert_eq!(r2.virgin_created, 2);
        assert_eq!(r2.virgin_pods_registered, 2);
        assert_eq!(r2.virgin_pods_ready, None);
        assert_eq!(deleted.len(), 2);
    }
}
