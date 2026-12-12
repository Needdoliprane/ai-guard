use super::*;

#[tokio::test]
async fn warm_pool_cli_exposes_explicit_continuous_reconciliation() {
    let directory = support::private_tempdir();
    let mut help = command();
    help.args(["kubernetes", "warm-pool-controller", "--help"]);
    let output = run(help, directory.path()).await;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("--watch"),
        "continuous reconciliation must be explicit"
    );
    assert!(help.contains("--check-only"));

    let mut incomplete = command();
    incomplete.args(["kubernetes", "warm-pool-controller", "--watch"]);
    let output = run(incomplete, directory.path()).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "missing prerequisites must not announce an execution mode"
    );
    let error = String::from_utf8(output.stderr).unwrap();
    for required in ["--config-file", "--authority-file", "--ca-file"] {
        assert!(
            error.contains(required),
            "required explicit input absent from diagnostic"
        );
    }

    let mut incompatible = command();
    incompatible.args([
        "kubernetes",
        "warm-pool-controller",
        "--watch",
        "--check-only",
        "--authority-file",
        "/nonexistent/authority.json",
        "--ca-file",
        "/nonexistent/trust",
        "--token-file",
        "/nonexistent/token",
        "--config-file",
        "/nonexistent/config.json",
    ]);
    let output = run(incompatible, directory.path()).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot be used with"),
        "check-only and continuous mutation must conflict before opening private files"
    );
}

#[derive(Default)]
pub(super) struct Fixture {
    pods: Vec<Value>,
}

impl Fixture {
    pub(super) fn respond(&mut self, request: &str, body: &[u8]) -> Value {
        match request {
            "GET /apis/node.k8s.io/v1/runtimeclasses/gvisor HTTP/1.1" => json!({
                "apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
                "metadata": {"name": "gvisor"}, "handler": "runsc"
            }),
            "GET /apis/networking.k8s.io/v1/namespaces/tenant-a/networkpolicies HTTP/1.1" => {
                json!({
                    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicyList",
                    "items": [{"metadata": {"name": "default-deny", "namespace": "tenant-a"},
                        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": []}}]
                })
            }
            "GET /api/v1/namespaces/tenant-a/pods HTTP/1.1" => json!({
                "apiVersion": "v1", "kind": "PodList", "items": self.pods
            }),
            "POST /api/v1/namespaces/tenant-a/pods HTTP/1.1" => {
                let mut pod: Value = serde_json::from_slice(body).unwrap();
                pod["metadata"]["uid"] = json!(Uuid::new_v4());
                pod["metadata"]["resourceVersion"] = json!("1");
                pod["metadata"]["creationTimestamp"] = json!(chrono::Utc::now());
                pod["status"] = json!({"phase": "Pending"});
                self.pods.push(pod.clone());
                pod
            }
            _ => self
                .pods
                .iter()
                .find(|pod| {
                    request
                        == format!(
                            "GET /api/v1/namespaces/tenant-a/pods/{} HTTP/1.1",
                            pod["metadata"]["name"].as_str().unwrap()
                        )
                })
                .expect("unexpected warm-pool API request")
                .clone(),
        }
    }
}

#[tokio::test]
async fn warm_pool_cli_reconciles_real_pods_and_check_only_has_no_effect() {
    let pki = Pki::new().await;
    let server = Server::new(&pki, false).await;
    server.state.lock().unwrap().warm_pool = Some(Fixture::default());
    let authority = server.authority(&pki);
    let config_file = pki.directory.join("warm-pool.json");
    private_write(
        &config_file,
        &serde_json::to_vec(&json!({
            "schema": "ai-guard.warm-pool-controller-config.v1", "namespace": "tenant-a",
            "runtime_class_name": "gvisor", "expected_runtime_handler": "runsc",
            "network_policy_name": "default-deny",
            "image_ref": format!("worker@sha256:{}", "a".repeat(64)),
            "min_ready": 1, "max_ready": 2, "virgin_pod_ttl_ms": 60000,
            "reconcile_interval_secs": 10
        }))
        .unwrap(),
    );

    for (check_only, created, ready, occupied) in [
        (true, 0, 0, 0),
        (false, 1, 0, 1),
        (false, 1, 0, 2),
        (false, 0, 0, 2),
        (false, 0, 1, 2),
    ] {
        let mut command = command();
        command
            .args(["kubernetes", "warm-pool-controller", "--authority-file"])
            .arg(&authority)
            .arg("--ca-file")
            .arg(&pki.ca)
            .arg("--token-file")
            .arg(&pki.token)
            .arg("--config-file")
            .arg(&config_file);
        if check_only {
            command.arg("--check-only");
        }
        let output = run(command, &pki.directory).await;
        assert!(
            output.status.success(),
            "bounded reconciliation must succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["virgin_created"], created);
        assert_eq!(
            report["virgin_pods_ready"], ready,
            "a created Pending Pod is not observed Ready"
        );
        let mut state = server.state.lock().unwrap();
        let pods = &mut state.warm_pool.as_mut().unwrap().pods;
        assert_eq!(pods.len(), occupied);
        if created == 0 && occupied == 2 {
            pods[0]["status"] =
                json!({"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]});
        }
    }
    let state = server.state.lock().unwrap();
    assert!(state.authentication_valid);
    assert_eq!(
        state
            .requests
            .iter()
            .filter(|request| request.starts_with("POST "))
            .count(),
        2
    );
}
