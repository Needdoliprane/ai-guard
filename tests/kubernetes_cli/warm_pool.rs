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
    lease: Option<Value>,
    lease_rv: u64,
}

impl Fixture {
    pub(super) fn respond(&mut self, request: &str, body: &[u8]) -> (u16, Value) {
        match request {
            "GET /apis/coordination.k8s.io/v1/namespaces/tenant-a/leases/ai-guard-warm-pool-leader HTTP/1.1" => {
                match &self.lease {
                    Some(lease) => (200, lease.clone()),
                    None => (
                        404,
                        json!({"kind": "Status", "status": "Failure", "code": 404}),
                    ),
                }
            }
            "POST /apis/coordination.k8s.io/v1/namespaces/tenant-a/leases HTTP/1.1" => {
                if self.lease.is_some() {
                    return (
                        409,
                        json!({"kind": "Status", "status": "Failure", "code": 409}),
                    );
                }
                let mut lease: Value = serde_json::from_slice(body).unwrap();
                self.lease_rv += 1;
                lease["metadata"]["resourceVersion"] = json!(self.lease_rv.to_string());
                self.lease = Some(lease.clone());
                (201, lease)
            }
            "PUT /apis/coordination.k8s.io/v1/namespaces/tenant-a/leases/ai-guard-warm-pool-leader HTTP/1.1" =>
            {
                let Some(existing) = &self.lease else {
                    return (
                        404,
                        json!({"kind": "Status", "status": "Failure", "code": 404}),
                    );
                };
                let mut updated: Value = serde_json::from_slice(body).unwrap();
                if updated["metadata"]["resourceVersion"] != existing["metadata"]["resourceVersion"]
                {
                    return (
                        409,
                        json!({"kind": "Status", "status": "Failure", "code": 409}),
                    );
                }
                self.lease_rv += 1;
                updated["metadata"]["resourceVersion"] = json!(self.lease_rv.to_string());
                self.lease = Some(updated.clone());
                (200, updated)
            }
            "GET /apis/node.k8s.io/v1/runtimeclasses/gvisor HTTP/1.1" => (
                200,
                json!({
                    "apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
                    "metadata": {"name": "gvisor"}, "handler": "runsc"
                }),
            ),
            "GET /apis/networking.k8s.io/v1/namespaces/tenant-a/networkpolicies HTTP/1.1" => (
                200,
                json!({
                    "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicyList",
                    "items": [{"metadata": {"name": "default-deny", "namespace": "tenant-a"},
                        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": []}}]
                }),
            ),
            "GET /api/v1/namespaces/tenant-a/pods HTTP/1.1" => (
                200,
                json!({
                    "apiVersion": "v1", "kind": "PodList", "items": self.pods
                }),
            ),
            "POST /api/v1/namespaces/tenant-a/pods HTTP/1.1" => {
                let mut pod: Value = serde_json::from_slice(body).unwrap();
                pod["metadata"]["uid"] = json!(Uuid::new_v4());
                pod["metadata"]["resourceVersion"] = json!("1");
                pod["metadata"]["creationTimestamp"] = json!(chrono::Utc::now());
                pod["status"] = json!({"phase": "Pending"});
                self.pods.push(pod.clone());
                (201, pod)
            }
            _ => (
                200,
                self.pods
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
            ),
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

#[tokio::test]
async fn warm_pool_lease_election_prevents_split_brain_and_fails_over_on_leader_loss() {
    let pki = Pki::new().await;
    let server = Server::new(&pki, false).await;
    server.state.lock().unwrap().warm_pool = Some(Fixture::default());
    let authority = server.authority(&pki);
    let config_file = pki.directory.join("warm-pool-ha.json");
    private_write(
        &config_file,
        &serde_json::to_vec(&json!({
            "schema": "ai-guard.warm-pool-controller-config.v1",
            "namespace": "tenant-a",
            "runtime_class_name": "gvisor",
            "expected_runtime_handler": "runsc",
            "network_policy_name": "default-deny",
            "image_ref": format!("worker@sha256:{}", "b".repeat(64)),
            "min_ready": 1,
            "max_ready": 1,
            "virgin_pod_ttl_ms": 60000,
            "reconcile_interval_secs": 1
        }))
        .unwrap(),
    );

    let ready_a = pki.directory.join("leader-a.ready");
    let ready_b = pki.directory.join("standby-b.ready");

    // 1. Start replica A in --watch mode with Lease (duration=2s, renew=1s).
    let mut cmd_a = command();
    cmd_a
        .current_dir(&pki.directory)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args([
            "kubernetes",
            "warm-pool-controller",
            "--watch",
            "--lease-name",
            "ai-guard-warm-pool-leader",
            "--lease-holder",
            "warm-pool-controller-a",
            "--lease-duration-secs",
            "2",
            "--lease-renew-secs",
            "1",
            "--ready-file",
        ])
        .arg(&ready_a)
        .arg("--authority-file")
        .arg(&authority)
        .arg("--ca-file")
        .arg(&pki.ca)
        .arg("--token-file")
        .arg(&pki.token)
        .arg("--config-file")
        .arg(&config_file);
    let mut child_a = cmd_a.spawn().expect("spawn replica A");

    // Wait until replica A acquires the Lease and creates exactly 1 virgin Pod.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ready = {
            let state = server.state.lock().unwrap();
            let wp = state.warm_pool.as_ref().unwrap();
            wp.lease
                .as_ref()
                .and_then(|l| l["spec"]["holderIdentity"].as_str())
                == Some("warm-pool-controller-a")
                && wp.pods.len() == 1
                && ready_a.exists()
        };
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "replica A did not acquire Lease and create 1 virgin Pod in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 2. Run replica B once (standby): MUST NOT create a second Pod and MUST report standby.
    let mut cmd_b_once = command();
    cmd_b_once
        .args([
            "kubernetes",
            "warm-pool-controller",
            "--lease-name",
            "ai-guard-warm-pool-leader",
            "--lease-holder",
            "warm-pool-controller-b",
            "--lease-duration-secs",
            "2",
            "--lease-renew-secs",
            "1",
            "--ready-file",
        ])
        .arg(&ready_b)
        .arg("--authority-file")
        .arg(&authority)
        .arg("--ca-file")
        .arg(&pki.ca)
        .arg("--token-file")
        .arg(&pki.token)
        .arg("--config-file")
        .arg(&config_file);
    let out_b = run(cmd_b_once, &pki.directory).await;
    assert!(
        out_b.status.success(),
        "standby poll must succeed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    let report_b: Value = serde_json::from_slice(&out_b.stdout).unwrap();
    assert_eq!(report_b["role"], "standby");
    assert_eq!(report_b["leader"], "warm-pool-controller-a");
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .warm_pool
            .as_ref()
            .unwrap()
            .pods
            .len(),
        1,
        "standby replica must never create duplicate Pods"
    );

    // 3. Send SIGTERM to replica A -> graceful step-down releases Lease and clears ready file.
    #[cfg(unix)]
    unsafe {
        libc::kill(child_a.id().unwrap() as libc::pid_t, libc::SIGTERM);
    }
    let exit_a = tokio::time::timeout(Duration::from_secs(5), child_a.wait())
        .await
        .expect("replica A exits promptly on SIGTERM")
        .unwrap();
    assert!(exit_a.success(), "replica A must exit 0 on SIGTERM");
    assert!(
        !ready_a.exists(),
        "replica A must clear its readiness marker on SIGTERM"
    );

    // 4. Replica B takes over immediately (holderIdentity cleared on SIGTERM) -> transitions == 1.
    let failover_start = tokio::time::Instant::now();
    let mut cmd_b_takeover = command();
    cmd_b_takeover
        .args([
            "kubernetes",
            "warm-pool-controller",
            "--lease-name",
            "ai-guard-warm-pool-leader",
            "--lease-holder",
            "warm-pool-controller-b",
            "--lease-duration-secs",
            "2",
            "--lease-renew-secs",
            "1",
            "--authority-file",
        ])
        .arg(&authority)
        .arg("--ca-file")
        .arg(&pki.ca)
        .arg("--token-file")
        .arg(&pki.token)
        .arg("--config-file")
        .arg(&config_file);
    let out_takeover = run(cmd_b_takeover, &pki.directory).await;
    assert!(
        out_takeover.status.success(),
        "replica B takeover must succeed: {}",
        String::from_utf8_lossy(&out_takeover.stderr)
    );
    let failover_elapsed = failover_start.elapsed();
    assert!(
        failover_elapsed < Duration::from_secs(15),
        "leader failover exceeded 15s SLA: {failover_elapsed:?}"
    );
    let report_takeover: Value = serde_json::from_slice(&out_takeover.stdout).unwrap();
    assert_eq!(report_takeover["role"], "leader");
    assert_eq!(report_takeover["lease_transitions"], 1);
    assert_eq!(
        report_takeover["virgin_created"], 0,
        "existing warm-pool slot must not be duplicated after failover"
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .warm_pool
            .as_ref()
            .unwrap()
            .pods
            .len(),
        1
    );
}
