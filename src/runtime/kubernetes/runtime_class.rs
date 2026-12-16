//! Kubernetes RuntimeClass (`node.k8s.io/v1`) and egress NetworkPolicy
//! (`networking.k8s.io/v1`) qualification checks for `j05` and `worker-v2*`.
use super::MissionRequestPurpose;
use super::{KubernetesError, job::KubernetesJobError, transport::Transport, valid_dns_label};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Closed allowlist of qualified kernel-isolation `RuntimeClass` handlers
/// (`gVisor` and `Kata Containers`), aligned with `src/aifm/warm_pool.rs`.
pub fn is_qualified_kernel_isolation_handler(handler: &str) -> bool {
    matches!(
        handler,
        "runsc"
            | "gvisor"
            | "kata"
            | "kata-qemu"
            | "kata-clh"
            | "kata-fc"
            | "kata-dragonball"
            | "kata-stratovirt"
            | "kata-remote"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeClassObservation {
    pub name: String,
    pub handler: String,
}

/// Distinguishes genuine sandbox qualification failures (`404 NotFound`,
/// mismatched handler, deleting object, or missing deny-all egress
/// `NetworkPolicy`) from transient K8s API/transport/busy/5xx/timeout failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeClassCheckFailure {
    NotQualified(String),
    TransientUnavailable(KubernetesError),
}

impl From<RuntimeClassCheckFailure> for KubernetesJobError {
    fn from(value: RuntimeClassCheckFailure) -> Self {
        match value {
            RuntimeClassCheckFailure::NotQualified(reason) => Self::SandboxNotQualified(reason),
            RuntimeClassCheckFailure::TransientUnavailable(error) => Self::Transport(error),
        }
    }
}

/// Verify that the cluster exposes the exact `node.k8s.io/v1` `RuntimeClass`
/// with the expected handler (for example `"runsc"` for gVisor) and without a
/// pending deletion timestamp. Missing, mismatched, or deleting RuntimeClass
/// resources fail closed with `NotQualified`; transport/busy/5xx/timeout
/// failures return `TransientUnavailable`.
pub(crate) async fn verify_runtime_class(
    transport: &Transport,
    name: &str,
    expected_handler: &str,
) -> Result<RuntimeClassObservation, RuntimeClassCheckFailure> {
    if !valid_dns_label(name)
        || expected_handler.is_empty()
        || expected_handler.len() > 128
        || expected_handler
            .bytes()
            .any(|byte| !byte.is_ascii_graphic())
    {
        return Err(RuntimeClassCheckFailure::NotQualified(
            "invalid RuntimeClass name or handler".into(),
        ));
    }
    let path = format!("/apis/node.k8s.io/v1/runtimeclasses/{name}");
    let (status, value) = transport
        .get_json(&path, MissionRequestPurpose::Mutation)
        .await
        .map_err(RuntimeClassCheckFailure::TransientUnavailable)?;
    if status == 404 {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "RuntimeClass {name} is absent"
        )));
    }
    parse_runtime_class_response(name, expected_handler, &value)
}

pub(crate) fn parse_runtime_class_response(
    name: &str,
    expected_handler: &str,
    value: &Value,
) -> Result<RuntimeClassObservation, RuntimeClassCheckFailure> {
    let api_version = value.get("apiVersion").and_then(Value::as_str);
    let kind = value.get("kind").and_then(Value::as_str);
    let metadata_name = value.pointer("/metadata/name").and_then(Value::as_str);
    let deletion_timestamp = value.pointer("/metadata/deletionTimestamp");
    let handler = value.get("handler").and_then(Value::as_str);
    if api_version != Some("node.k8s.io/v1")
        || kind != Some("RuntimeClass")
        || metadata_name != Some(name)
        || deletion_timestamp.is_some_and(|ts| !ts.is_null())
        || handler != Some(expected_handler)
    {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "RuntimeClass {name} does not match expected handler {expected_handler}"
        )));
    }
    Ok(RuntimeClassObservation {
        name: name.to_owned(),
        handler: expected_handler.to_owned(),
    })
}

/// Verify that `namespace` contains at least one active `networking.k8s.io/v1`
/// `NetworkPolicy` whose `policyTypes` include `"Egress"`, whose `egress` rule
/// list is empty/omitted (deny-all egress), and whose `podSelector` selects
/// `j05` (or all pods in the namespace).
pub(crate) async fn verify_deny_all_egress_network_policy(
    transport: &Transport,
    namespace: &str,
) -> Result<(), RuntimeClassCheckFailure> {
    if !valid_dns_label(namespace) {
        return Err(RuntimeClassCheckFailure::NotQualified(
            "invalid namespace for NetworkPolicy check".into(),
        ));
    }
    let path = format!("/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies");
    let (status, value) = transport
        .get_json(&path, MissionRequestPurpose::Mutation)
        .await
        .map_err(RuntimeClassCheckFailure::TransientUnavailable)?;
    if status == 404 {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "NetworkPolicy API or namespace {namespace} is absent"
        )));
    }
    parse_deny_all_egress_network_policy(namespace, &value)
}

pub(crate) fn parse_deny_all_egress_network_policy(
    namespace: &str,
    value: &Value,
) -> Result<(), RuntimeClassCheckFailure> {
    if value.get("apiVersion").and_then(Value::as_str) != Some("networking.k8s.io/v1")
        || value.get("kind").and_then(Value::as_str) != Some("NetworkPolicyList")
    {
        return Err(RuntimeClassCheckFailure::TransientUnavailable(
            KubernetesError::InvalidResponse,
        ));
    }
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return Err(RuntimeClassCheckFailure::TransientUnavailable(
            KubernetesError::InvalidResponse,
        ));
    };
    // CDX-GUARD-007: Kubernetes NetworkPolicies are additive. Verify BOTH that at least
    // one active policy explicitly denies egress for `j05` pods AND that NO other active
    // Egress policy in the namespace that may match `j05` pods opens any egress rule.
    let mut has_deny_all_policy = false;
    for item in items {
        if item.pointer("/metadata/namespace").and_then(Value::as_str) != Some(namespace) {
            continue;
        }
        if item
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|ts| !ts.is_null())
        {
            continue;
        }
        let policy_types = item.pointer("/spec/policyTypes").and_then(Value::as_array);
        let explicit_egress_type = policy_types
            .is_some_and(|types| types.iter().any(|entry| entry.as_str() == Some("Egress")));
        let policy_types_omitted = policy_types.is_none_or(Vec::is_empty);
        let has_egress_field = item.pointer("/spec/egress").is_some_and(|v| !v.is_null());
        let applies_to_egress = explicit_egress_type || (policy_types_omitted && has_egress_field);
        if !applies_to_egress {
            continue;
        }
        let egress_empty = match item.pointer("/spec/egress") {
            None | Some(Value::Null) => true,
            Some(Value::Array(rules)) => rules.is_empty(),
            _ => false,
        };
        let selector = item.pointer("/spec/podSelector");
        let covers_j05 = pod_selector_covers_j05(selector);
        let may_match_j05 = covers_j05 || pod_selector_may_match_j05(selector);
        if may_match_j05 && !egress_empty {
            return Err(RuntimeClassCheckFailure::NotQualified(format!(
                "namespace {namespace} has an additive NetworkPolicy allowing egress on j05 pods"
            )));
        }
        if explicit_egress_type && covers_j05 && egress_empty {
            has_deny_all_policy = true;
        }
    }
    if !has_deny_all_policy {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "namespace {namespace} lacks a deny-all egress NetworkPolicy selecting j05 pods"
        )));
    }
    Ok(())
}

fn j05_pod_label(key: &str) -> WorkerV2PodLabel<'static> {
    match key {
        "app.kubernetes.io/managed-by" => WorkerV2PodLabel::Exact("ai-guard"),
        "ai-guard.ovpt.io/profile" => WorkerV2PodLabel::Exact("j05"),
        "ai-guard.ovpt.io/execution-mode" => WorkerV2PodLabel::OneOf(&["initial", "resume"]),
        "job-name"
        | "batch.kubernetes.io/job-name"
        | "controller-uid"
        | "batch.kubernetes.io/controller-uid"
        | "ai-guard.ovpt.io/mission-id" => WorkerV2PodLabel::DynamicPresent,
        "ai-guard.ovpt.io/resumed-from-operation-id" | "ovpt.io/data-workspace-id" => {
            WorkerV2PodLabel::DynamicOptional
        }
        _ => WorkerV2PodLabel::Absent,
    }
}

fn pod_selector_may_match_j05(selector: Option<&Value>) -> bool {
    let Some(obj) = selector.and_then(Value::as_object) else {
        return true;
    };
    if let Some(raw_labels) = obj.get("matchLabels")
        && !raw_labels.is_null()
    {
        let Some(labels) = raw_labels.as_object() else {
            return true;
        };
        for (key, val) in labels {
            let Some(val_str) = val.as_str() else {
                return true;
            };
            match j05_pod_label(key) {
                WorkerV2PodLabel::Exact(expected) if val_str != expected => return false,
                WorkerV2PodLabel::OneOf(opts) if !opts.contains(&val_str) => return false,
                WorkerV2PodLabel::Absent => return false,
                WorkerV2PodLabel::Exact(_)
                | WorkerV2PodLabel::OneOf(_)
                | WorkerV2PodLabel::DynamicPresent
                | WorkerV2PodLabel::DynamicOptional => {}
            }
        }
    }
    if let Some(raw_exprs) = obj.get("matchExpressions")
        && !raw_exprs.is_null()
    {
        let Some(exprs) = raw_exprs.as_array() else {
            return true;
        };
        for expr in exprs {
            let Some(expr_obj) = expr.as_object() else {
                return true;
            };
            let Some(key) = expr_obj.get("key").and_then(Value::as_str) else {
                return true;
            };
            let Some(operator) = expr_obj.get("operator").and_then(Value::as_str) else {
                return true;
            };
            let values: Option<Vec<&str>> = match expr_obj.get("values") {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(arr)) => arr.iter().map(Value::as_str).collect(),
                _ => None,
            };
            let Some(values) = values else {
                return true;
            };
            let label_kind = j05_pod_label(key);
            match operator {
                "In" => match label_kind {
                    WorkerV2PodLabel::Exact(expected) if !values.contains(&expected) => {
                        return false;
                    }
                    WorkerV2PodLabel::OneOf(opts)
                        if !opts.iter().any(|opt| values.contains(opt)) =>
                    {
                        return false;
                    }
                    WorkerV2PodLabel::DynamicPresent | WorkerV2PodLabel::DynamicOptional
                        if values.is_empty() =>
                    {
                        return false;
                    }
                    WorkerV2PodLabel::Absent => return false,
                    _ => {}
                },
                "NotIn" => match label_kind {
                    WorkerV2PodLabel::Exact(expected) if values.contains(&expected) => {
                        return false;
                    }
                    WorkerV2PodLabel::OneOf(opts)
                        if opts.iter().all(|opt| values.contains(opt)) =>
                    {
                        return false;
                    }
                    _ => {}
                },
                "Exists" => {
                    if matches!(label_kind, WorkerV2PodLabel::Absent) {
                        return false;
                    }
                }
                "DoesNotExist" => {
                    if matches!(
                        label_kind,
                        WorkerV2PodLabel::Exact(_)
                            | WorkerV2PodLabel::OneOf(_)
                            | WorkerV2PodLabel::DynamicPresent
                    ) {
                        return false;
                    }
                }
                _ => return true,
            }
        }
    }
    true
}

fn pod_selector_covers_j05(selector: Option<&Value>) -> bool {
    let Some(obj) = selector.and_then(Value::as_object) else {
        return false;
    };
    let has_expressions = obj
        .get("matchExpressions")
        .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
    if has_expressions {
        return false;
    }
    match obj.get("matchLabels") {
        None | Some(Value::Null) => true,
        Some(Value::Object(labels)) if labels.is_empty() => true,
        Some(Value::Object(labels)) => labels.iter().all(|(key, val)| {
            matches!(
                (key.as_str(), val.as_str()),
                ("ai-guard.ovpt.io/profile", Some("j05"))
                    | ("app.kubernetes.io/managed-by", Some("ai-guard"))
            )
        }),
        _ => false,
    }
}

/// Verify that `namespace` enforces default-deny egress for a `worker-v2*`
/// profile (either a baseline deny-all `NetworkPolicy` or a closed allowlist
/// policy with explicit `to` peers and `ports` such as the pinned AIFM C12
/// mTLS endpoint), and that NO active `NetworkPolicy` covering `worker-v2*`
/// pods opens wildcard egress (`egress: [{}]`, missing `to`/`ports`,
/// `0.0.0.0/0`, `::/0`, an `ipBlock` wider than `/24` (IPv4) or `/64` (IPv6),
/// or unconstrained `namespaceSelector: {}`) and NO policy covering `worker-v2*`
/// pods allows a public `ipBlock` (OPUS-031).
pub(crate) async fn verify_worker_v2_egress_network_policy(
    transport: &Transport,
    namespace: &str,
    profile_name: &str,
    egress_mode: &str,
) -> Result<(), RuntimeClassCheckFailure> {
    if !valid_dns_label(namespace) {
        return Err(RuntimeClassCheckFailure::NotQualified(
            "invalid namespace for worker-v2 NetworkPolicy check".into(),
        ));
    }
    let path = format!("/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies");
    let (status, value) = transport
        .get_json(&path, MissionRequestPurpose::Mutation)
        .await
        .map_err(RuntimeClassCheckFailure::TransientUnavailable)?;
    if status == 404 {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "NetworkPolicy API or namespace {namespace} is absent"
        )));
    }
    parse_worker_v2_egress_network_policy(namespace, profile_name, egress_mode, &value)
}

pub(crate) fn parse_worker_v2_egress_network_policy(
    namespace: &str,
    profile_name: &str,
    egress_mode: &str,
    value: &Value,
) -> Result<(), RuntimeClassCheckFailure> {
    if value.get("apiVersion").and_then(Value::as_str) != Some("networking.k8s.io/v1")
        || value.get("kind").and_then(Value::as_str) != Some("NetworkPolicyList")
    {
        return Err(RuntimeClassCheckFailure::TransientUnavailable(
            KubernetesError::InvalidResponse,
        ));
    }
    let Some(items) = value.get("items").and_then(Value::as_array) else {
        return Err(RuntimeClassCheckFailure::TransientUnavailable(
            KubernetesError::InvalidResponse,
        ));
    };

    let mut has_qualified_egress_policy = false;
    for item in items {
        if item.pointer("/metadata/namespace").and_then(Value::as_str) != Some(namespace) {
            continue;
        }
        if item
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|ts| !ts.is_null())
        {
            continue;
        }
        let policy_types = item.pointer("/spec/policyTypes").and_then(Value::as_array);
        let explicit_egress_type = policy_types
            .is_some_and(|types| types.iter().any(|entry| entry.as_str() == Some("Egress")));
        let policy_types_omitted = policy_types.is_none_or(Vec::is_empty);
        let has_egress_field = item.pointer("/spec/egress").is_some_and(|v| !v.is_null());
        // In Kubernetes networking.k8s.io/v1, omitting `policyTypes` while supplying
        // `spec.egress` still applies the policy as an Egress NetworkPolicy.
        let applies_to_egress = explicit_egress_type || (policy_types_omitted && has_egress_field);
        if !applies_to_egress {
            continue;
        }
        let selector = item.pointer("/spec/podSelector");
        let covers_profile = pod_selector_covers_worker_v2(selector, profile_name, egress_mode);
        let may_match_profile =
            covers_profile || pod_selector_may_match_worker_v2(selector, profile_name, egress_mode);
        let wildcard = network_policy_has_wildcard_egress(item.pointer("/spec/egress"));
        if may_match_profile && wildcard {
            return Err(RuntimeClassCheckFailure::NotQualified(format!(
                "namespace {namespace} has an overly permissive wildcard egress NetworkPolicy covering {profile_name}"
            )));
        }
        // OPUS-031: a worker-v2* Pod reaches only private cluster addresses (C12, mediator).
        // A public ipBlock would bypass permits, revocation, kill-switch and anti-SSRF.
        if may_match_profile && network_policy_has_public_ip_block(item.pointer("/spec/egress")) {
            return Err(RuntimeClassCheckFailure::NotQualified(format!(
                "namespace {namespace} lets {profile_name} pods reach a public ipBlock directly"
            )));
        }
        if explicit_egress_type && covers_profile {
            has_qualified_egress_policy = true;
        }
    }

    if !has_qualified_egress_policy {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "namespace {namespace} lacks a default-deny or closed-egress NetworkPolicy covering {profile_name} pods"
        )));
    }
    Ok(())
}

/// OPUS-031: true when the CIDR lies entirely inside RFC 1918 or ULA (`fc00::/7`).
fn cidr_is_private_cluster_range(raw: &str) -> bool {
    const PRIVATE: [(IpAddr, u8); 4] = [
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    ];
    parse_cidr_strict(raw).is_some_and(|(addr, len)| {
        PRIVATE
            .iter()
            .any(|&(net, plen)| len >= plen && cidrs_overlap((addr, len), (net, plen)))
    })
}

pub(crate) fn network_policy_has_public_ip_block(egress: Option<&Value>) -> bool {
    let rules = egress
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    rules.iter().any(|rule| {
        let peers = rule
            .get("to")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        peers.iter().any(|peer| {
            peer.pointer("/ipBlock/cidr")
                .and_then(Value::as_str)
                .is_some_and(|cidr| !cidr_is_private_cluster_range(cidr))
        })
    })
}

enum WorkerV2PodLabel<'a> {
    Exact(&'a str),
    OneOf(&'static [&'static str]),
    DynamicPresent,
    DynamicOptional,
    Absent,
}

fn worker_v2_pod_label<'a>(
    key: &str,
    profile_name: &'a str,
    egress_mode: &'a str,
) -> WorkerV2PodLabel<'a> {
    match key {
        "app.kubernetes.io/managed-by" => WorkerV2PodLabel::Exact("ai-guard"),
        "ai-guard.ovpt.io/profile" => WorkerV2PodLabel::Exact(profile_name),
        "ai-guard.ovpt.io/egress-mode" => WorkerV2PodLabel::Exact(egress_mode),
        "ai-guard.ovpt.io/execution-mode" => WorkerV2PodLabel::OneOf(&["initial", "resume"]),
        // Include built-in labels automatically injected onto every `batch/v1` Job Pod
        // by the Kubernetes Job controller so wildcard policies targeting them fail closed.
        "job-name"
        | "batch.kubernetes.io/job-name"
        | "controller-uid"
        | "batch.kubernetes.io/controller-uid"
        | "ai-guard.ovpt.io/mission-id" => WorkerV2PodLabel::DynamicPresent,
        "ai-guard.ovpt.io/resumed-from-operation-id" | "ovpt.io/data-workspace-id" => {
            WorkerV2PodLabel::DynamicOptional
        }
        _ => WorkerV2PodLabel::Absent,
    }
}

fn pod_selector_covers_worker_v2(
    selector: Option<&Value>,
    profile_name: &str,
    egress_mode: &str,
) -> bool {
    let Some(obj) = selector.and_then(Value::as_object) else {
        return false;
    };
    let has_expressions = obj
        .get("matchExpressions")
        .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
    if has_expressions {
        return false;
    }
    match obj.get("matchLabels") {
        None | Some(Value::Null) => true,
        Some(Value::Object(labels)) if labels.is_empty() => true,
        Some(Value::Object(labels)) => {
            labels
                .iter()
                .all(|(key, val)| match (key.as_str(), val.as_str()) {
                    ("app.kubernetes.io/managed-by", Some("ai-guard")) => true,
                    ("ai-guard.ovpt.io/profile", Some(p)) => p == profile_name,
                    ("ai-guard.ovpt.io/egress-mode", Some(m)) => m == egress_mode,
                    _ => false,
                })
        }
        _ => false,
    }
}

/// Conservative Kubernetes `LabelSelector` satisfiability check against all labels
/// a rendered `worker-v2*` Pod can carry (static labels, dynamic per-Job labels,
/// and absent labels matched by `DoesNotExist`/`NotIn`). Fails closed (`true`) on
/// malformed selectors or unknown operators.
fn pod_selector_may_match_worker_v2(
    selector: Option<&Value>,
    profile_name: &str,
    egress_mode: &str,
) -> bool {
    let Some(obj) = selector.and_then(Value::as_object) else {
        return true;
    };
    if let Some(raw_labels) = obj.get("matchLabels")
        && !raw_labels.is_null()
    {
        let Some(labels) = raw_labels.as_object() else {
            return true;
        };
        for (key, val) in labels {
            let Some(val_str) = val.as_str() else {
                return true;
            };
            match worker_v2_pod_label(key, profile_name, egress_mode) {
                WorkerV2PodLabel::Exact(expected) if val_str != expected => return false,
                WorkerV2PodLabel::OneOf(opts) if !opts.contains(&val_str) => return false,
                WorkerV2PodLabel::Absent => return false,
                WorkerV2PodLabel::Exact(_)
                | WorkerV2PodLabel::OneOf(_)
                | WorkerV2PodLabel::DynamicPresent
                | WorkerV2PodLabel::DynamicOptional => {}
            }
        }
    }
    if let Some(raw_exprs) = obj.get("matchExpressions")
        && !raw_exprs.is_null()
    {
        let Some(exprs) = raw_exprs.as_array() else {
            return true;
        };
        for expr in exprs {
            let Some(expr_obj) = expr.as_object() else {
                return true;
            };
            let Some(key) = expr_obj.get("key").and_then(Value::as_str) else {
                return true;
            };
            let Some(operator) = expr_obj.get("operator").and_then(Value::as_str) else {
                return true;
            };
            let values: Option<Vec<&str>> = match expr_obj.get("values") {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(arr)) => arr.iter().map(Value::as_str).collect(),
                _ => None,
            };
            let Some(values) = values else {
                return true;
            };
            let label_kind = worker_v2_pod_label(key, profile_name, egress_mode);
            match operator {
                "In" => match label_kind {
                    WorkerV2PodLabel::Exact(expected) if !values.contains(&expected) => {
                        return false;
                    }
                    WorkerV2PodLabel::OneOf(opts)
                        if !opts.iter().any(|opt| values.contains(opt)) =>
                    {
                        return false;
                    }
                    WorkerV2PodLabel::DynamicPresent | WorkerV2PodLabel::DynamicOptional
                        if values.is_empty() =>
                    {
                        return false;
                    }
                    WorkerV2PodLabel::Absent => return false,
                    _ => {}
                },
                "NotIn" => match label_kind {
                    WorkerV2PodLabel::Exact(expected) if values.contains(&expected) => {
                        return false;
                    }
                    WorkerV2PodLabel::OneOf(opts)
                        if opts.iter().all(|opt| values.contains(opt)) =>
                    {
                        return false;
                    }
                    // `NotIn` matches pods without the key in Kubernetes!
                    WorkerV2PodLabel::Exact(_)
                    | WorkerV2PodLabel::OneOf(_)
                    | WorkerV2PodLabel::DynamicPresent
                    | WorkerV2PodLabel::DynamicOptional
                    | WorkerV2PodLabel::Absent => {}
                },
                "Exists" => match label_kind {
                    WorkerV2PodLabel::Absent => return false,
                    WorkerV2PodLabel::Exact(_)
                    | WorkerV2PodLabel::OneOf(_)
                    | WorkerV2PodLabel::DynamicPresent
                    | WorkerV2PodLabel::DynamicOptional => {}
                },
                "DoesNotExist" => match label_kind {
                    WorkerV2PodLabel::Exact(_)
                    | WorkerV2PodLabel::OneOf(_)
                    | WorkerV2PodLabel::DynamicPresent => return false,
                    WorkerV2PodLabel::DynamicOptional | WorkerV2PodLabel::Absent => {}
                },
                _ => return true,
            }
        }
    }
    true
}

fn parse_cidr_strict(raw: &str) -> Option<(IpAddr, u8)> {
    let (addr_str, prefix_str) = raw.split_once('/')?;
    if prefix_str.is_empty()
        || !prefix_str.bytes().all(|b| b.is_ascii_digit())
        || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
    {
        return None;
    }
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix_len: u8 = prefix_str.parse().ok()?;
    let max_bits = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix_len <= max_bits).then_some((addr, prefix_len))
}

fn cidrs_overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    match (a, b) {
        ((IpAddr::V4(na), la), (IpAddr::V4(nb), lb)) => {
            let min_len = la.min(lb);
            if min_len == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(u32::from(32 - min_len)).unwrap_or(0);
            (u32::from(na) & mask) == (u32::from(nb) & mask)
        }
        ((IpAddr::V6(na), la), (IpAddr::V6(nb), lb)) => {
            let min_len = la.min(lb);
            if min_len == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(u32::from(128 - min_len)).unwrap_or(0);
            (u128::from(na) & mask) == (u128::from(nb) & mask)
        }
        _ => false,
    }
}

fn cidr_is_wildcard_or_forbidden(raw: &str) -> bool {
    let Some((addr, prefix_len)) = parse_cidr_strict(raw) else {
        return true;
    };
    // A closed allowlist pins endpoints: at most a /24 (IPv4) or a /64 (IPv6),
    // never a private /8, a cluster Service CIDR or a site-wide ULA prefix.
    match addr {
        IpAddr::V4(_) => {
            if prefix_len < 24 {
                return true;
            }
            const FORBIDDEN_V4: [(Ipv4Addr, u8); 6] = [
                (Ipv4Addr::new(0, 0, 0, 0), 8),
                (Ipv4Addr::new(127, 0, 0, 0), 8),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(100, 100, 100, 200), 32),
                (Ipv4Addr::new(224, 0, 0, 0), 4),
                (Ipv4Addr::new(240, 0, 0, 0), 4),
            ];
            FORBIDDEN_V4
                .iter()
                .any(|&(net, len)| cidrs_overlap((addr, prefix_len), (IpAddr::V4(net), len)))
        }
        IpAddr::V6(_) => {
            if prefix_len < 64 {
                return true;
            }
            const FORBIDDEN_V6: [(Ipv6Addr, u8); 7] = [
                (Ipv6Addr::UNSPECIFIED, 96),
                (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
                (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
                (Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
                (Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
            ];
            FORBIDDEN_V6
                .iter()
                .any(|&(net, len)| cidrs_overlap((addr, prefix_len), (IpAddr::V6(net), len)))
        }
    }
}

fn selector_has_positive_constraint(selector: &Value) -> bool {
    let Some(obj) = selector.as_object() else {
        return false;
    };
    let has_labels = match obj.get("matchLabels") {
        None | Some(Value::Null) => false,
        Some(Value::Object(m)) => {
            !m.is_empty()
                && m.values()
                    .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        }
        _ => return false,
    };
    let has_positive_expr = match obj.get("matchExpressions") {
        None | Some(Value::Null) => false,
        Some(Value::Array(arr)) => arr.iter().any(|expr| {
            let Some(eobj) = expr.as_object() else {
                return false;
            };
            let Some(key) = eobj
                .get("key")
                .and_then(Value::as_str)
                .filter(|k| !k.is_empty())
            else {
                return false;
            };
            match eobj.get("operator").and_then(Value::as_str) {
                // Every Kubernetes >=1.21 namespace carries `kubernetes.io/metadata.name`,
                // so `Exists` on that key is a cluster-wide wildcard equivalent to `{}`.
                Some("Exists") => key != "kubernetes.io/metadata.name",
                Some("In") => eobj
                    .get("values")
                    .and_then(Value::as_array)
                    .is_some_and(|vals| {
                        !vals.is_empty() && vals.iter().all(|v| v.as_str().is_some())
                    }),
                _ => false,
            }
        }),
        _ => return false,
    };
    has_labels || has_positive_expr
}

fn network_policy_port_is_wildcard(port: &Value) -> bool {
    const MAX_BOUNDED_PORT_SPAN: u64 = 64;
    let Some(port_obj) = port.as_object() else {
        return true;
    };
    let Some(port_val) = port_obj.get("port") else {
        return true;
    };
    let numeric_port = match port_val {
        Value::Number(n) => match n.as_u64() {
            Some(p) if (1..=65535).contains(&p) => Some(p),
            _ => return true,
        },
        Value::String(s) => {
            if s.is_empty() || s.len() > 15 || s.bytes().any(|b| !b.is_ascii_graphic()) {
                return true;
            }
            None
        }
        _ => return true,
    };
    if let Some(end_port_val) = port_obj.get("endPort")
        && !end_port_val.is_null()
    {
        let Some(start) = numeric_port else {
            return true;
        };
        let Some(end) = end_port_val.as_u64() else {
            return true;
        };
        if end < start || end > 65535 || (end - start) > MAX_BOUNDED_PORT_SPAN {
            return true;
        }
    }
    false
}

pub(crate) fn network_policy_has_wildcard_egress(egress: Option<&Value>) -> bool {
    let rules = match egress {
        None | Some(Value::Null) => return false,
        Some(Value::Array(rules)) => rules,
        _ => return true,
    };
    for rule in rules {
        let Some(rule_obj) = rule.as_object() else {
            return true;
        };
        let Some(to_peers) = rule_obj.get("to").and_then(Value::as_array) else {
            return true;
        };
        if to_peers.is_empty() {
            return true;
        }
        let Some(ports) = rule_obj.get("ports").and_then(Value::as_array) else {
            return true;
        };
        if ports.is_empty() {
            return true;
        }
        if ports.iter().any(network_policy_port_is_wildcard) {
            return true;
        }
        for peer in to_peers {
            let Some(peer_obj) = peer.as_object() else {
                return true;
            };
            if peer_obj.is_empty()
                || peer_obj
                    .keys()
                    .any(|k| !matches!(k.as_str(), "ipBlock" | "namespaceSelector" | "podSelector"))
            {
                return true;
            }
            let has_ip_block = peer_obj.contains_key("ipBlock");
            let ns_present = peer_obj.contains_key("namespaceSelector");
            let pod_present = peer_obj.contains_key("podSelector");
            if has_ip_block && (ns_present || pod_present) {
                return true;
            }
            if let Some(ip_block) = peer_obj.get("ipBlock") {
                let Some(ip_obj) = ip_block.as_object() else {
                    return true;
                };
                if ip_obj
                    .keys()
                    .any(|k| !matches!(k.as_str(), "cidr" | "except"))
                {
                    return true;
                }
                let Some(cidr) = ip_obj.get("cidr").and_then(Value::as_str) else {
                    return true;
                };
                if cidr_is_wildcard_or_forbidden(cidr) {
                    return true;
                }
                if let Some(except_val) = ip_obj.get("except")
                    && !except_val.is_null()
                {
                    let Some(excepts) = except_val.as_array() else {
                        return true;
                    };
                    if excepts
                        .iter()
                        .any(|e| e.as_str().is_none_or(|c| parse_cidr_strict(c).is_none()))
                    {
                        return true;
                    }
                }
            }
            let ns_is_specific = peer_obj
                .get("namespaceSelector")
                .is_some_and(selector_has_positive_constraint);
            let ns_is_wildcard = ns_present && !ns_is_specific;
            let pod_is_specific = peer_obj
                .get("podSelector")
                .is_some_and(selector_has_positive_constraint);
            // Any unconstrained `namespaceSelector` (even paired with a `podSelector`)
            // crosses tenant namespace boundaries in Kubernetes and must fail closed.
            if ns_is_wildcard || (pod_present && !pod_is_specific && !ns_present) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn runtime_class_parser_accepts_exact_runsc_and_rejects_mismatch_or_deleting() {
        let valid = json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": { "name": "gvisor" },
            "handler": "runsc"
        });
        let obs = parse_runtime_class_response("gvisor", "runsc", &valid).unwrap();
        assert_eq!(obs.name, "gvisor");
        assert_eq!(obs.handler, "runsc");

        let wrong_handler = json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": { "name": "gvisor" },
            "handler": "runc"
        });
        assert!(matches!(
            parse_runtime_class_response("gvisor", "runsc", &wrong_handler),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));

        let deleting = json!({
            "apiVersion": "node.k8s.io/v1",
            "kind": "RuntimeClass",
            "metadata": {
                "name": "gvisor",
                "deletionTimestamp": "2026-12-03T06:00:00Z"
            },
            "handler": "runsc"
        });
        assert!(matches!(
            parse_runtime_class_response("gvisor", "runsc", &deleting),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));
    }

    #[test]
    fn network_policy_parser_requires_deny_all_egress_selecting_j05_or_all_pods() {
        let deny_all = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [{
                "metadata": { "name": "j05-deny-egress", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": []
                }
            }]
        });
        assert!(parse_deny_all_egress_network_policy("aifm-recette", &deny_all).is_ok());

        let j05_selector = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [{
                "metadata": { "name": "j05-only", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "j05" } },
                    "policyTypes": ["Egress"]
                }
            }]
        });
        assert!(parse_deny_all_egress_network_policy("aifm-recette", &j05_selector).is_ok());

        // Non-empty egress rule permits egress -> NOT qualified!
        let permissive = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [{
                "metadata": { "name": "allow-egress", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [{ "to": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }] }]
                }
            }]
        });
        assert!(matches!(
            parse_deny_all_egress_network_policy("aifm-recette", &permissive),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));

        // Empty list -> NOT qualified!
        let empty = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": []
        });
        assert!(matches!(
            parse_deny_all_egress_network_policy("aifm-recette", &empty),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));
    }

    #[test]
    fn worker_v2_network_policy_requires_default_deny_or_bounded_c12_and_blocks_wildcards() {
        let bounded_c12 = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [
                {
                    "metadata": { "name": "default-deny-egress", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": {},
                        "policyTypes": ["Egress"],
                        "egress": []
                    }
                },
                {
                    "metadata": { "name": "allow-aifm-c12-mtls", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "worker-v2" } },
                        "policyTypes": ["Egress"],
                        "egress": [{
                            "to": [{
                                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "aifm-system" } },
                                "podSelector": { "matchLabels": { "app": "aifm-c12" } }
                            }],
                            "ports": [{ "protocol": "TCP", "port": 8443 }]
                        }]
                    }
                }
            ]
        });
        assert!(
            parse_worker_v2_egress_network_policy(
                "aifm-recette",
                "worker-v2",
                "c12-only",
                &bounded_c12
            )
            .is_ok()
        );

        // Mode-scoped selector works for matching egress-mode and fails closed for mismatched mode.
        let mode_scoped = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [{
                "metadata": { "name": "c12-only-workers", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchLabels": { "ai-guard.ovpt.io/egress-mode": "c12-only" } },
                    "policyTypes": ["Egress"],
                    "egress": [{
                        "to": [{ "ipBlock": { "cidr": "10.96.12.10/32" } }],
                        "ports": [{ "protocol": "TCP", "port": 8443 }]
                    }]
                }
            }]
        });
        assert!(
            parse_worker_v2_egress_network_policy(
                "aifm-recette",
                "worker-v2-j05",
                "c12-only",
                &mode_scoped
            )
            .is_ok()
        );
        assert!(matches!(
            parse_worker_v2_egress_network_policy(
                "aifm-recette",
                "worker-v2-web",
                "c12-and-web-permits",
                &mode_scoped
            ),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));

        // Additive wildcard policy alongside deny-all MUST fail closed.
        for bad_rule in [
            json!({}),
            json!({ "to": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "0.0.0.0/1" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "128.0.0.0/1" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "169.254.169.254/32" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "169.252.0.0/14" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "169.0.0.0/8" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "127.0.0.1/32" } }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "0.0.0.0/00" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "::/0" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "2000::/3" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "fd00:0ec2::0254/128" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "fd00:ec2::/32" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "::ffff:169.254.169.254/128" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "64:ff9b::/96" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "64:ff9b::a9fe:a9fe/128" } }], "ports": [{ "protocol": "TCP", "port": 80 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "64:ff9b:1::/48" } }], "ports": [{ "protocol": "TCP", "port": 443 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "10.96.12.10/32" } }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "10.96.12.10/32" } }], "ports": [{ "protocol": "TCP", "port": 1, "endPort": 65535 }] }),
            json!({ "to": [{ "ipBlock": { "cidr": "10.96.12.10/32" } }], "ports": [{ "protocol": "TCP", "port": 0 }] }),
            json!({ "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "namespaceSelector": {} }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "namespaceSelector": {}, "podSelector": { "matchLabels": { "app": "aifm-c12" } } }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "namespaceSelector": { "matchExpressions": [{ "key": "kubernetes.io/metadata.name", "operator": "Exists" }] } }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "namespaceSelector": null }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "namespaceSelector": { "matchExpressions": [{ "key": "env", "operator": "DoesNotExist" }] } }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "podSelector": {} }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "podSelector": null }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
            json!({ "to": [{ "unknownPeerField": 1 }], "ports": [{ "protocol": "TCP", "port": 8443 }] }),
        ] {
            let poisoned = json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicyList",
                "items": [
                    {
                        "metadata": { "name": "default-deny-egress", "namespace": "aifm-recette" },
                        "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [] }
                    },
                    {
                        "metadata": { "name": "wildcard-bypass", "namespace": "aifm-recette" },
                        "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [bad_rule] }
                    }
                ]
            });
            assert!(
                matches!(
                    parse_worker_v2_egress_network_policy(
                        "aifm-recette",
                        "worker-v2",
                        "c12-only",
                        &poisoned
                    ),
                    Err(RuntimeClassCheckFailure::NotQualified(_))
                ),
                "wildcard egress rule must be rejected: {bad_rule}"
            );
        }

        // Wildcard policies using negative `matchExpressions` (`DoesNotExist`/`NotIn` on absent
        // labels), dynamic worker-v2 pod labels (`execution-mode`, `mission-id`, `job-name`),
        // or omitted `policyTypes` with `spec.egress` MUST ALSO fail closed.
        for bad_policy in [
            json!({
                "metadata": { "name": "bypass-does-not-exist", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchExpressions": [{ "key": "app", "operator": "DoesNotExist" }] },
                    "policyTypes": ["Egress"],
                    "egress": [{}]
                }
            }),
            json!({
                "metadata": { "name": "bypass-notin", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchExpressions": [{ "key": "tier", "operator": "NotIn", "values": ["isolated"] }] },
                    "policyTypes": ["Egress"],
                    "egress": [{ "to": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }], "ports": [{ "port": 443 }] }]
                }
            }),
            json!({
                "metadata": { "name": "bypass-exec-mode-label", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchLabels": { "ai-guard.ovpt.io/execution-mode": "initial" } },
                    "policyTypes": ["Egress"],
                    "egress": [{}]
                }
            }),
            json!({
                "metadata": { "name": "bypass-omitted-policy-types", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": {},
                    "egress": [{}]
                }
            }),
            json!({
                "metadata": { "name": "bypass-k8s-batch-job-name", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchExpressions": [{ "key": "batch.kubernetes.io/job-name", "operator": "Exists" }] },
                    "policyTypes": ["Egress"],
                    "egress": [{}]
                }
            }),
            json!({
                "metadata": { "name": "bypass-k8s-batch-controller-uid", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchExpressions": [{ "key": "batch.kubernetes.io/controller-uid", "operator": "Exists" }] },
                    "policyTypes": ["Egress"],
                    "egress": [{}]
                }
            }),
            json!({
                "metadata": { "name": "bypass-k8s-legacy-controller-uid", "namespace": "aifm-recette" },
                "spec": {
                    "podSelector": { "matchExpressions": [{ "key": "controller-uid", "operator": "Exists" }] },
                    "policyTypes": ["Egress"],
                    "egress": [{}]
                }
            }),
        ] {
            let poisoned = json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicyList",
                "items": [
                    {
                        "metadata": { "name": "default-deny-egress", "namespace": "aifm-recette" },
                        "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [] }
                    },
                    bad_policy
                ]
            });
            assert!(
                matches!(
                    parse_worker_v2_egress_network_policy(
                        "aifm-recette",
                        "worker-v2",
                        "c12-only",
                        &poisoned
                    ),
                    Err(RuntimeClassCheckFailure::NotQualified(_))
                ),
                "bypass policy must be rejected: {bad_policy}"
            );
        }

        // Positive witnesses: unrelated workload wildcard (`matchLabels: { "app": "metrics" }`)
        // does not match `worker-v2` pods, and narrow IPv6 ULA service CIDR + bounded ports pass.
        let with_unrelated_and_ipv6 = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [
                {
                    "metadata": { "name": "default-deny-egress", "namespace": "aifm-recette" },
                    "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [] }
                },
                {
                    "metadata": { "name": "unrelated-app-egress", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "app": "metrics-scraper" } },
                        "policyTypes": ["Egress"],
                        "egress": [{}]
                    }
                },
                {
                    "metadata": { "name": "allow-c12-ipv6", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "worker-v2" } },
                        "policyTypes": ["Egress"],
                        "egress": [{
                            "to": [{ "ipBlock": { "cidr": "fd12:3456:789a::/64" } }],
                            "ports": [{ "protocol": "TCP", "port": 8443, "endPort": 8444 }]
                        }]
                    }
                }
            ]
        });
        assert!(
            parse_worker_v2_egress_network_policy(
                "aifm-recette",
                "worker-v2",
                "c12-only",
                &with_unrelated_and_ipv6
            )
            .is_ok()
        );
    }

    #[test]
    fn kernel_isolation_handler_allowlist_matches_gvisor_and_kata_only() {
        for ok in [
            "runsc",
            "gvisor",
            "kata",
            "kata-qemu",
            "kata-clh",
            "kata-fc",
            "kata-dragonball",
            "kata-stratovirt",
            "kata-remote",
        ] {
            assert!(is_qualified_kernel_isolation_handler(ok), "{ok}");
        }
        for bad in ["", "runc", "crun", "unconfined", "kata-runc", "RUNSC"] {
            assert!(!is_qualified_kernel_isolation_handler(bad), "{bad}");
        }
    }

    #[test]
    fn cdx_guard_007_j05_refuses_additive_egress_policy() {
        let with_additive_egress = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [
                {
                    "metadata": { "name": "deny-all-j05", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "j05" } },
                        "policyTypes": ["Egress"],
                        "egress": []
                    }
                },
                {
                    "metadata": { "name": "allow-dns-all", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": {},
                        "policyTypes": ["Egress"],
                        "egress": [{
                            "to": [{ "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "kube-system" } } }],
                            "ports": [{ "protocol": "UDP", "port": 53 }]
                        }]
                    }
                }
            ]
        });
        assert!(
            matches!(
                parse_deny_all_egress_network_policy("aifm-recette", &with_additive_egress),
                Err(RuntimeClassCheckFailure::NotQualified(_))
            ),
            "CDX-GUARD-007: additive Egress NetworkPolicy selecting j05 MUST be rejected"
        );

        let unrelated_egress_only = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicyList",
            "items": [
                {
                    "metadata": { "name": "deny-all-j05", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "j05" } },
                        "policyTypes": ["Egress"],
                        "egress": []
                    }
                },
                {
                    "metadata": { "name": "allow-unrelated-app", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "app": "metrics-scraper" } },
                        "policyTypes": ["Egress"],
                        "egress": [{}]
                    }
                }
            ]
        });
        assert!(
            parse_deny_all_egress_network_policy("aifm-recette", &unrelated_egress_only).is_ok()
        );
    }

    #[test]
    fn opus_108_worker_v2_refuses_wide_ip_block_as_closed_egress() {
        let policies = |cidr: &str| {
            json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicyList",
                "items": [{
                    "metadata": { "name": "allow-internal-services", "namespace": "aifm-recette" },
                    "spec": {
                        "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "worker-v2" } },
                        "policyTypes": ["Egress"],
                        "egress": [{
                            "to": [{ "ipBlock": { "cidr": cidr } }],
                            "ports": [{ "protocol": "TCP", "port": 443 }]
                        }]
                    }
                }]
            })
        };
        for wide in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/16",
            "10.96.0.0/12",
            "11.0.0.0/8",
            "fd00::/32",
            "fd12:3456:789a::/48",
        ] {
            assert!(
                matches!(
                    parse_worker_v2_egress_network_policy(
                        "aifm-recette",
                        "worker-v2",
                        "c12-only",
                        &policies(wide)
                    ),
                    Err(RuntimeClassCheckFailure::NotQualified(_))
                ),
                "wide ipBlock {wide} must not qualify as closed worker-v2 egress"
            );
        }
        for pinned in ["10.96.12.10/32", "10.96.12.0/24", "fd12:3456:789a::/64"] {
            assert!(
                parse_worker_v2_egress_network_policy(
                    "aifm-recette",
                    "worker-v2",
                    "c12-only",
                    &policies(pinned)
                )
                .is_ok(),
                "pinned ipBlock {pinned} must stay qualified"
            );
        }
    }

    /// OPUS-004 (annexe, M54) : un wildcard ciblant `ovpt.io/data-workspace-id`, posé sur les
    /// Pods par job.rs, doit être vu comme pouvant couvrir le Pod (fail-closed).
    #[test]
    fn opus_004_data_workspace_label_wildcard_fails_closed() {
        let list = json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicyList",
            "items": [
                { "metadata": { "name": "default-deny-egress", "namespace": "ai-guard" },
                  "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [] } },
                { "metadata": { "name": "dws-open", "namespace": "ai-guard" },
                  "spec": { "podSelector": { "matchLabels": {
                      "ovpt.io/data-workspace-id": "7f1c1f8e-2a51-4a8e-9d55-0c6f1d1e2b3a" } },
                    "policyTypes": ["Egress"], "egress": [{}] } }
            ]
        });
        assert!(matches!(
            parse_worker_v2_egress_network_policy("ai-guard", "worker-v2", "c12-only", &list),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));
        assert!(matches!(
            parse_deny_all_egress_network_policy("ai-guard", &list),
            Err(RuntimeClassCheckFailure::NotQualified(_))
        ));
    }

    /// OPUS-004 : le composant homelab qualifie les 3 profils worker-v2 à côté de la baseline Ops
    /// (copie JSON de ovtp-ops k8s/keycloak/base/app-networkpolicies.yaml:17-75), seulement si
    /// cette baseline exclut `ai-guard.ovpt.io/egress-mode`.
    #[test]
    fn opus_004_homelab_worker_v2_component_qualifies_next_to_ops_baseline() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/deploy/kubernetes/homelab/components/aifm-worker-v2-egress/networkpolicies.yaml"
        ))
        .expect("composant aifm-worker-v2-egress absent");
        let body: String = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        let component: Value = serde_json::from_str(&body).expect("manifeste JSON");
        let baseline = |exclude: bool| {
            let mut exprs =
                vec![json!({ "key": "app", "operator": "NotIn", "values": ["gateway"] })];
            if exclude {
                exprs.push(
                    json!({ "key": "ai-guard.ovpt.io/egress-mode", "operator": "DoesNotExist" }),
                );
            }
            json!({ "metadata": { "name": "ovtp-app-baseline", "namespace": "ai-guard" },
                    "spec": { "podSelector": { "matchExpressions": exprs },
                              "policyTypes": ["Ingress", "Egress"],
                              "egress": [ { "to": [ { "podSelector": {} } ] },
                                          { "to": [ { "ipBlock": { "cidr": "0.0.0.0/0" } } ],
                                            "ports": [ { "protocol": "TCP", "port": 443 } ] } ] } })
        };
        for exclude in [false, true] {
            let mut items = component["items"].as_array().expect("List").clone();
            items.push(baseline(exclude));
            let list = json!({ "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicyList", "items": items });
            for (profile, mode) in [
                ("worker-v2", "c12-only"),
                ("worker-v2-j05", "c12-only"),
                ("worker-v2-web", "c12-and-web-permits"),
            ] {
                let res = parse_worker_v2_egress_network_policy("ai-guard", profile, mode, &list);
                assert_eq!(
                    res.is_ok(),
                    exclude,
                    "{profile} exclusion={exclude}: {res:?}"
                );
            }
        }
    }

    /// OPUS-031 : un Pod worker-v2-web ne doit joindre aucune IP publique en direct,
    /// sinon permits, révocation, kill-switch WorkerEgress et anti-SSRF sont contournés.
    #[test]
    fn opus_031_worker_v2_web_refuses_direct_public_ip_block() {
        let web_policies = |cidr: &str| {
            json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicyList",
                "items": [
                    {
                        "metadata": { "name": "default-deny-egress", "namespace": "aifm-recette" },
                        "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [] }
                    },
                    {
                        "metadata": { "name": "worker-v2-web-direct", "namespace": "aifm-recette" },
                        "spec": {
                            "podSelector": { "matchLabels": { "ai-guard.ovpt.io/egress-mode": "c12-and-web-permits" } },
                            "policyTypes": ["Egress"],
                            "egress": [{
                                "to": [{ "ipBlock": { "cidr": cidr } }],
                                "ports": [{ "protocol": "TCP", "port": 443 }]
                            }]
                        }
                    }
                ]
            })
        };
        for cidr in [
            "93.184.216.0/24",
            "93.184.216.34/32",
            "2606:2800:220:1::/64",
        ] {
            assert!(
                matches!(
                    parse_worker_v2_egress_network_policy(
                        "aifm-recette",
                        "worker-v2-web",
                        "c12-and-web-permits",
                        &web_policies(cidr)
                    ),
                    Err(RuntimeClassCheckFailure::NotQualified(_))
                ),
                "public ipBlock {cidr} must not qualify worker-v2-web egress"
            );
        }
        // Témoin positif : un C12 privé épinglé /32 reste qualifié.
        assert!(
            parse_worker_v2_egress_network_policy(
                "aifm-recette",
                "worker-v2-web",
                "c12-and-web-permits",
                &web_policies("10.96.12.10/32")
            )
            .is_ok()
        );
    }
}
