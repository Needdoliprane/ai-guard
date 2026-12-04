//! Kubernetes RuntimeClass (`node.k8s.io/v1`) and J05 deny-all egress
//! NetworkPolicy (`networking.k8s.io/v1`) qualification checks.
use super::MissionRequestPurpose;
use super::{KubernetesError, job::KubernetesJobError, transport::Transport, valid_dns_label};
use serde_json::Value;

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
    let qualified = items.iter().any(|item| {
        if item.pointer("/metadata/namespace").and_then(Value::as_str) != Some(namespace) {
            return false;
        }
        if item
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|ts| !ts.is_null())
        {
            return false;
        }
        let has_egress_type = item
            .pointer("/spec/policyTypes")
            .and_then(Value::as_array)
            .is_some_and(|types| types.iter().any(|entry| entry.as_str() == Some("Egress")));
        if !has_egress_type {
            return false;
        }
        let egress_empty = match item.pointer("/spec/egress") {
            None | Some(Value::Null) => true,
            Some(Value::Array(rules)) => rules.is_empty(),
            _ => false,
        };
        if !egress_empty {
            return false;
        }
        pod_selector_covers_j05(item.pointer("/spec/podSelector"))
    });
    if !qualified {
        return Err(RuntimeClassCheckFailure::NotQualified(format!(
            "namespace {namespace} lacks a deny-all egress NetworkPolicy selecting j05 pods"
        )));
    }
    Ok(())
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
}
