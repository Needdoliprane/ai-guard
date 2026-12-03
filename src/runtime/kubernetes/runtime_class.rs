//! Kubernetes RuntimeClass qualification check (`node.k8s.io/v1`).
use super::{job::KubernetesJobError, transport::Transport, valid_dns_label};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeClassObservation {
    pub name: String,
    pub handler: String,
}

/// Verify that the cluster exposes the exact `node.k8s.io/v1` `RuntimeClass`
/// with the expected handler (for example `"runsc"` for gVisor) and without a
/// pending deletion timestamp. Missing, mismatched, deleting or unreachable
/// RuntimeClass resources fail closed with `SandboxNotQualified`.
pub(crate) async fn verify_runtime_class(
    transport: &Transport,
    name: &str,
    expected_handler: &str,
) -> Result<RuntimeClassObservation, KubernetesJobError> {
    if !valid_dns_label(name)
        || expected_handler.is_empty()
        || expected_handler.len() > 128
        || expected_handler
            .bytes()
            .any(|byte| !byte.is_ascii_graphic())
    {
        return Err(KubernetesJobError::SandboxNotQualified(
            "invalid RuntimeClass name or handler".into(),
        ));
    }
    let path = format!("/apis/node.k8s.io/v1/runtimeclasses/{name}");
    let (status, value) = transport.get_json(&path).await.map_err(|_| {
        KubernetesJobError::SandboxNotQualified(format!(
            "RuntimeClass {name} could not be verified"
        ))
    })?;
    if status == 404 {
        return Err(KubernetesJobError::SandboxNotQualified(format!(
            "RuntimeClass {name} is absent"
        )));
    }
    parse_runtime_class_response(name, expected_handler, &value)
}

pub(crate) fn parse_runtime_class_response(
    name: &str,
    expected_handler: &str,
    value: &Value,
) -> Result<RuntimeClassObservation, KubernetesJobError> {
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
        return Err(KubernetesJobError::SandboxNotQualified(format!(
            "RuntimeClass {name} does not match expected handler {expected_handler}"
        )));
    }
    Ok(RuntimeClassObservation {
        name: name.to_owned(),
        handler: expected_handler.to_owned(),
    })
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
            Err(KubernetesJobError::SandboxNotQualified(_))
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
            Err(KubernetesJobError::SandboxNotQualified(_))
        ));
    }
}
