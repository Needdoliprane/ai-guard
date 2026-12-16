//! Controlled-clock in-memory TLS witnesses for ASTRA-121 (monotonic lease authority
//! before every Pod POST/DELETE) and ASTRA-125 (`observe_warm_pool_pod_uids` fail-closed
//! inventory checks). Zero real sleeps.

use super::WarmPoolReconciliationError;
use crate::runtime::kubernetes::{
    KubernetesAuthorityV1, KubernetesCredentials, KubernetesRuntime,
    admission::transport_tests::TlsMaterial,
    lease::{LeaseAuthorityV1, LeaseElectionConfigV1},
};
use crate::{
    aifm::warm_pool_controller::{WARM_POOL_CONTROLLER_SCHEMA_V1, WarmPoolControllerConfigV1},
    control_fs::PrivateFile,
    tls::{ServerIdentity, serve},
};
use axum::{Router, body::Body, extract::State, http::Request, response::Response};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
};
use tokio::{net::TcpListener, sync::Notify, task::JoinHandle};
use uuid::Uuid;

const CLUSTER_UID: &str = "11111111-1111-4111-8111-111111111111";
const NAMESPACE_UID: &str = "22222222-2222-4222-8222-222222222222";
const TOKEN_A: &str = "astra-121-replica-a-token-0000000000000000000000";
const TOKEN_B: &str = "astra-121-replica-b-token-0000000000000000000000";

fn base_utc() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 15, 12, 0, 0).unwrap()
}

fn utc_at_ms(mono_ms: i64) -> DateTime<Utc> {
    base_utc() + chrono::Duration::milliseconds(mono_ms)
}

fn sample_controller_config() -> WarmPoolControllerConfigV1 {
    WarmPoolControllerConfigV1 {
        schema: WARM_POOL_CONTROLLER_SCHEMA_V1.into(),
        namespace: "tenant-a".into(),
        runtime_class_name: "gvisor".into(),
        expected_runtime_handler: "runsc".into(),
        network_policy_name: "default-deny".into(),
        image_ref: format!(
            "docker.io/dolicorp/ai-guard-worker@sha256:{}",
            "a".repeat(64)
        ),
        min_ready: 1,
        max_ready: 1,
        virgin_pod_ttl_ms: 60_000,
        reconcile_interval_secs: 10,
    }
}

#[derive(Default)]
struct ClusterFixture {
    pods: Vec<Value>,
    lease: Option<Value>,
    lease_rv: u64,
    posts_a: usize,
    posts_b: usize,
    a_authority_reads: usize,
    force_lease_put_409: bool,
    force_pod_post_500: bool,
    pod_list_continue: Option<String>,
    duplicate_pod_uid: bool,
}

#[derive(Clone)]
struct ServerState {
    fixture: Arc<Mutex<ClusterFixture>>,
    clock_ms: Arc<AtomicI64>,
    /// Optional hook triggered when replica A enters its pre-POST `verify_authority()` reads
    /// (`GET /api/v1/namespaces/kube-system` or `GET /api/v1/namespaces/tenant-a` after listing pods).
    a_listed_pods: Arc<AtomicBool>,
    a_read_delay_ms: Arc<AtomicI64>,
    a_paused_on_second_read: Arc<Notify>,
    resume_a_second_read: Arc<Notify>,
    pause_a_on_second_read: Arc<AtomicBool>,
    flip_shutdown_on_a_read: Arc<Option<Arc<AtomicBool>>>,
}

struct TestCluster {
    runtime_a: KubernetesRuntime,
    runtime_b: KubernetesRuntime,
    state: ServerState,
    task: JoinHandle<()>,
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestCluster {
    async fn start(material: &TlsMaterial, flip_shutdown: Option<Arc<AtomicBool>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let build_rt = |token_name: &str, token_val: &str| {
            let ca = PrivateFile::open(&material.ca, 64 * 1024).unwrap();
            let authority = KubernetesAuthorityV1::new(
                Uuid::from_u128(1),
                &endpoint,
                CLUSTER_UID,
                "tenant-a",
                NAMESPACE_UID,
                ca.digest(),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            let token_path = material.ca.parent().unwrap().join(token_name);
            std::fs::write(&token_path, token_val).unwrap();
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let creds =
                KubernetesCredentials::bearer(ca, PrivateFile::open(&token_path, 8192).unwrap());
            KubernetesRuntime::connect(authority, creds).unwrap()
        };
        let runtime_a = build_rt("astra121-token-a", TOKEN_A);
        let runtime_b = build_rt("astra121-token-b", TOKEN_B);

        let state = ServerState {
            fixture: Arc::new(Mutex::new(ClusterFixture::default())),
            clock_ms: Arc::new(AtomicI64::new(0)),
            a_listed_pods: Arc::new(AtomicBool::new(false)),
            a_read_delay_ms: Arc::new(AtomicI64::new(0)),
            a_paused_on_second_read: Arc::new(Notify::new()),
            resume_a_second_read: Arc::new(Notify::new()),
            pause_a_on_second_read: Arc::new(AtomicBool::new(false)),
            flip_shutdown_on_a_read: Arc::new(flip_shutdown),
        };
        let app = Router::new().fallback(handle_req).with_state(state.clone());
        let identity = ServerIdentity::from_pem(
            &std::fs::read(&material.certificate).unwrap(),
            &std::fs::read(&material.key).unwrap(),
        )
        .unwrap();
        let task = tokio::spawn(async move {
            serve(listener, app, identity, std::future::pending::<()>())
                .await
                .unwrap();
        });
        Self {
            runtime_a,
            runtime_b,
            state,
            task,
        }
    }
}

async fn handle_req(State(state): State<ServerState>, req: Request<Body>) -> Response {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let is_a = auth == format!("Bearer {TOKEN_A}");
    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap();

    // Simulate slow authority reads for replica A AFTER it has already listed the Pod pool.
    if is_a
        && method == "GET"
        && matches!(
            path.as_str(),
            "/api/v1/namespaces/kube-system" | "/api/v1/namespaces/tenant-a"
        )
        && state.a_listed_pods.load(Ordering::SeqCst)
    {
        if let Some(flag) = state.flip_shutdown_on_a_read.as_ref() {
            flag.store(true, Ordering::SeqCst);
        }
        let read_idx = {
            let mut f = state.fixture.lock().unwrap();
            f.a_authority_reads += 1;
            f.a_authority_reads
        };
        let delay = state.a_read_delay_ms.load(Ordering::SeqCst);
        if delay > 0 && read_idx == 1 {
            state.clock_ms.fetch_add(delay, Ordering::SeqCst);
        }
        if read_idx == 2 && state.pause_a_on_second_read.load(Ordering::SeqCst) {
            state.a_paused_on_second_read.notify_one();
            state.resume_a_second_read.notified().await;
            if delay > 0 {
                // Advance simulated clock to 17_000 ms (if not already past it).
                let _ = state.clock_ms.fetch_max(17_000, Ordering::SeqCst);
            }
        } else if delay > 0 && read_idx == 2 {
            state.clock_ms.fetch_add(delay, Ordering::SeqCst);
        }
    }

    let (status, payload) = {
        let mut f = state.fixture.lock().unwrap();
        match (method.as_str(), path.as_str()) {
            ("GET", "/api/v1/namespaces/kube-system") => (
                200,
                json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": "kube-system", "uid": CLUSTER_UID},
                    "status": {"phase": "Active"}
                }),
            ),
            ("GET", "/api/v1/namespaces/tenant-a") => (
                200,
                json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": "tenant-a",
                        "uid": NAMESPACE_UID,
                        "labels": {"pod-security.kubernetes.io/enforce": "restricted"}
                    },
                    "status": {"phase": "Active"}
                }),
            ),
            ("GET", "/apis/networking.k8s.io/v1/namespaces/tenant-a/networkpolicies") => (
                200,
                json!({
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicyList",
                    "items": [{
                        "metadata": {"name": "default-deny", "namespace": "tenant-a"},
                        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": []}
                    }]
                }),
            ),
            ("GET", "/api/v1/namespaces/tenant-a/pods") => {
                if is_a {
                    state.a_listed_pods.store(true, Ordering::SeqCst);
                }
                let mut items = f.pods.clone();
                if f.duplicate_pod_uid && !items.is_empty() {
                    items.push(items[0].clone());
                }
                let mut meta = json!({});
                if let Some(cont) = &f.pod_list_continue {
                    meta["continue"] = json!(cont);
                }
                (
                    200,
                    json!({
                        "apiVersion": "v1",
                        "kind": "PodList",
                        "metadata": meta,
                        "items": items
                    }),
                )
            }
            ("POST", "/api/v1/namespaces/tenant-a/pods") => {
                if is_a {
                    f.posts_a += 1;
                } else {
                    f.posts_b += 1;
                }
                if f.force_pod_post_500 {
                    (500, json!({"kind": "Status", "code": 500}))
                } else {
                    let mut pod: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let now_iso = utc_at_ms(state.clock_ms.load(Ordering::SeqCst)).to_rfc3339();
                    pod["metadata"]["uid"] = json!(Uuid::new_v4().to_string());
                    pod["metadata"]["resourceVersion"] = json!("1");
                    pod["metadata"]["creationTimestamp"] = json!(now_iso);
                    pod["status"] = json!({"phase": "Pending"});
                    f.pods.push(pod.clone());
                    (201, pod)
                }
            }
            ("GET", p) if p.starts_with("/api/v1/namespaces/tenant-a/pods/") => {
                let name = p.rsplit('/').next().unwrap_or("");
                match f
                    .pods
                    .iter()
                    .find(|pod| pod["metadata"]["name"].as_str() == Some(name))
                {
                    Some(pod) => (200, pod.clone()),
                    None => (404, json!({"kind": "Status", "code": 404})),
                }
            }
            ("GET", "/apis/coordination.k8s.io/v1/namespaces/tenant-a/leases/wp-leader") => {
                match &f.lease {
                    Some(lease) => (200, lease.clone()),
                    None => (404, json!({"kind": "Status", "code": 404})),
                }
            }
            ("POST", "/apis/coordination.k8s.io/v1/namespaces/tenant-a/leases") => {
                if f.lease.is_some() {
                    (409, json!({"kind": "Status", "code": 409}))
                } else {
                    let mut lease: Value = serde_json::from_slice(&body_bytes).unwrap();
                    f.lease_rv += 1;
                    lease["metadata"]["resourceVersion"] = json!(f.lease_rv.to_string());
                    f.lease = Some(lease.clone());
                    (201, lease)
                }
            }
            ("PUT", "/apis/coordination.k8s.io/v1/namespaces/tenant-a/leases/wp-leader") => {
                if f.force_lease_put_409 {
                    (409, json!({"kind": "Status", "code": 409}))
                } else if let Some(existing) = &f.lease {
                    let mut updated: Value = serde_json::from_slice(&body_bytes).unwrap();
                    if updated["metadata"]["resourceVersion"]
                        != existing["metadata"]["resourceVersion"]
                    {
                        (409, json!({"kind": "Status", "code": 409}))
                    } else {
                        f.lease_rv += 1;
                        updated["metadata"]["resourceVersion"] = json!(f.lease_rv.to_string());
                        f.lease = Some(updated.clone());
                        (200, updated)
                    }
                } else {
                    (404, json!({"kind": "Status", "code": 404}))
                }
            }
            _ => (404, json!({"kind": "Status", "code": 404})),
        }
    };

    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap()
}

/// Exact ASTRA-121 counter-example with controlled clock (zero real sleeps):
/// - t = 0 s: A acquires 15 s Lease (renew 5 s).
/// - t = 2 s: A lists empty pool (deficit = 1), then enters 2 identity reads of 7.5 s each.
/// - t = 15.1 s: B observes Lease expired, wins CAS, sees empty pool.
/// - t = 16 s: B creates the single expected Pod.
/// - t = 17 s: A's second identity read finishes; monotonic Lease check rejects A BEFORE POST.
/// Assert: posts_a == 0, posts_b == 1, occupied == 1.
#[tokio::test]
async fn astra_121_counterexample_lost_lease_during_slow_identity_reads_emits_zero_second_post() {
    let material = TlsMaterial::create().await;
    let cluster = TestCluster::start(&material, None).await;
    let cfg = sample_controller_config();
    let lease_a_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-a".into(), 15, 5).unwrap();
    let lease_b_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-b".into(), 15, 5).unwrap();

    // t = 0 ms: A acquires Lease.
    cluster.state.clock_ms.store(0, Ordering::SeqCst);
    let obs_a = cluster
        .runtime_a
        .try_acquire_or_renew_lease(&lease_a_cfg, utc_at_ms(0))
        .await
        .unwrap();
    assert!(obs_a.is_leader);
    let mut auth_a = LeaseAuthorityV1::from_observation(lease_a_cfg, &obs_a, 0, 0).unwrap();

    // t = 2_000 ms: A enters reconciliation; its pre-POST identity reads take 7.5 s each,
    // pausing on the 2nd read while B takes over at 15.1 s and creates the single Pod at 16 s.
    cluster.state.clock_ms.store(2_000, Ordering::SeqCst);
    cluster.state.a_read_delay_ms.store(7_500, Ordering::SeqCst);
    cluster
        .state
        .pause_a_on_second_read
        .store(true, Ordering::SeqCst);

    let clock_a = Arc::clone(&cluster.state.clock_ms);
    let cfg_a = cfg.clone();
    let rt_a = &cluster.runtime_a;
    let a_fut = rt_a.reconcile_warm_pool_with_lease(
        &cfg_a,
        false,
        utc_at_ms(2_000).timestamp_millis(),
        Some(&mut auth_a),
        move || {
            let ms = clock_a.load(Ordering::SeqCst);
            (utc_at_ms(ms), ms)
        },
        || false,
        || {},
    );

    let b_and_unblock = async {
        // Wait until A is suspended on its 2nd identity read (after computing deficit = 1).
        cluster.state.a_paused_on_second_read.notified().await;

        // t = 15_100 ms: B observes expiration, wins CAS, and reconciles empty pool -> creates 1 Pod at 16 s.
        cluster.state.clock_ms.store(15_100, Ordering::SeqCst);
        let obs_b = cluster
            .runtime_b
            .try_acquire_or_renew_lease(&lease_b_cfg, utc_at_ms(15_100))
            .await
            .unwrap();
        assert!(obs_b.is_leader);
        assert_eq!(obs_b.lease_transitions, 1);
        let mut auth_b =
            LeaseAuthorityV1::from_observation(lease_b_cfg, &obs_b, 15_100, 15_100).unwrap();

        cluster.state.clock_ms.store(16_000, Ordering::SeqCst);
        let clock_b = Arc::clone(&cluster.state.clock_ms);
        let rep_b = cluster
            .runtime_b
            .reconcile_warm_pool_with_lease(
                &cfg,
                false,
                utc_at_ms(16_000).timestamp_millis(),
                Some(&mut auth_b),
                move || {
                    let ms = clock_b.load(Ordering::SeqCst);
                    (utc_at_ms(ms), ms)
                },
                || false,
                || {},
            )
            .await
            .unwrap();
        assert_eq!(rep_b.virgin_created, 1);

        // Resume A's 2nd read -> finishes at t = 17_000 ms (past A's 15 s monotonic lease!).
        cluster.state.resume_a_second_read.notify_one();
    };

    let (res_a, ()) = tokio::join!(a_fut, b_and_unblock);
    assert_eq!(res_a, Err(WarmPoolReconciliationError::LeaseLost));
    assert!(auth_a.invalidated);

    let f = cluster.state.fixture.lock().unwrap();
    assert_eq!(
        f.posts_a, 0,
        "Replica A MUST emit zero Pod POST after lease loss"
    );
    assert_eq!(f.posts_b, 1, "Replica B MUST emit the single Pod POST");
    assert_eq!(
        f.pods.len(),
        1,
        "Cluster occupancy MUST stay bounded at max_ready = 1"
    );
}

#[tokio::test]
async fn astra_121_proactive_renewal_succeeds_without_double_creation() {
    let material = TlsMaterial::create().await;
    let cluster = TestCluster::start(&material, None).await;
    let cfg = sample_controller_config();
    let lease_a_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-a".into(), 15, 5).unwrap();

    cluster.state.clock_ms.store(0, Ordering::SeqCst);
    let obs_a = cluster
        .runtime_a
        .try_acquire_or_renew_lease(&lease_a_cfg, utc_at_ms(0))
        .await
        .unwrap();
    let mut auth_a = LeaseAuthorityV1::from_observation(lease_a_cfg, &obs_a, 0, 0).unwrap();

    // Advance simulated time into [renew_at=5_000, valid_until=15_000): two 3 s reads -> 6_000 ms.
    cluster.state.a_read_delay_ms.store(3_000, Ordering::SeqCst);
    let clock_a = Arc::clone(&cluster.state.clock_ms);
    let rep = cluster
        .runtime_a
        .reconcile_warm_pool_with_lease(
            &cfg,
            false,
            utc_at_ms(6_000).timestamp_millis(),
            Some(&mut auth_a),
            move || {
                let ms = clock_a.load(Ordering::SeqCst);
                (utc_at_ms(ms), ms)
            },
            || false,
            || {},
        )
        .await
        .unwrap();
    assert_eq!(rep.virgin_created, 1);
    assert!(!auth_a.invalidated);
    assert_eq!(auth_a.valid_until_ms, 21_000);
    let f = cluster.state.fixture.lock().unwrap();
    assert_eq!(f.posts_a, 1);
    assert_eq!(f.posts_b, 0);
    assert_eq!(f.pods.len(), 1);
}

#[tokio::test]
async fn astra_121_renewal_409_conflict_aborts_before_pod_post() {
    let material = TlsMaterial::create().await;
    let cluster = TestCluster::start(&material, None).await;
    let cfg = sample_controller_config();
    let lease_a_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-a".into(), 15, 5).unwrap();

    let obs_a = cluster
        .runtime_a
        .try_acquire_or_renew_lease(&lease_a_cfg, utc_at_ms(0))
        .await
        .unwrap();
    let mut auth_a = LeaseAuthorityV1::from_observation(lease_a_cfg, &obs_a, 0, 0).unwrap();

    cluster.state.a_read_delay_ms.store(3_000, Ordering::SeqCst);
    cluster.state.fixture.lock().unwrap().force_lease_put_409 = true;
    let clock_a = Arc::clone(&cluster.state.clock_ms);
    let res = cluster
        .runtime_a
        .reconcile_warm_pool_with_lease(
            &cfg,
            false,
            utc_at_ms(6_000).timestamp_millis(),
            Some(&mut auth_a),
            move || {
                let ms = clock_a.load(Ordering::SeqCst);
                (utc_at_ms(ms), ms)
            },
            || false,
            || {},
        )
        .await;
    assert_eq!(res, Err(WarmPoolReconciliationError::LeaseLost));
    assert_eq!(cluster.state.fixture.lock().unwrap().posts_a, 0);
}

#[tokio::test]
async fn astra_121_shutdown_requested_during_read_aborts_before_pod_post() {
    let material = TlsMaterial::create().await;
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let cluster = TestCluster::start(&material, Some(Arc::clone(&shutdown_flag))).await;
    let cfg = sample_controller_config();
    let lease_a_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-a".into(), 15, 5).unwrap();

    let obs_a = cluster
        .runtime_a
        .try_acquire_or_renew_lease(&lease_a_cfg, utc_at_ms(0))
        .await
        .unwrap();
    let mut auth_a = LeaseAuthorityV1::from_observation(lease_a_cfg, &obs_a, 0, 0).unwrap();

    let clock_a = Arc::clone(&cluster.state.clock_ms);
    let sf = Arc::clone(&shutdown_flag);
    let res = cluster
        .runtime_a
        .reconcile_warm_pool_with_lease(
            &cfg,
            false,
            utc_at_ms(1_000).timestamp_millis(),
            Some(&mut auth_a),
            move || {
                let ms = clock_a.load(Ordering::SeqCst);
                (utc_at_ms(ms), ms)
            },
            move || sf.load(Ordering::SeqCst),
            || {},
        )
        .await;
    assert_eq!(res, Err(WarmPoolReconciliationError::ShutdownRequested));
    assert_eq!(cluster.state.fixture.lock().unwrap().posts_a, 0);
}

#[tokio::test]
async fn astra_121_uncertain_create_response_returns_effect_uncertain_without_replacement() {
    let material = TlsMaterial::create().await;
    let cluster = TestCluster::start(&material, None).await;
    let mut cfg = sample_controller_config();
    cfg.min_ready = 2;
    cfg.max_ready = 2;
    let lease_a_cfg =
        LeaseElectionConfigV1::new("wp-leader".into(), "replica-a".into(), 15, 5).unwrap();

    let obs_a = cluster
        .runtime_a
        .try_acquire_or_renew_lease(&lease_a_cfg, utc_at_ms(0))
        .await
        .unwrap();
    let mut auth_a = LeaseAuthorityV1::from_observation(lease_a_cfg, &obs_a, 0, 0).unwrap();
    cluster.state.fixture.lock().unwrap().force_pod_post_500 = true;

    let clock_a = Arc::clone(&cluster.state.clock_ms);
    let progress = Arc::new(AtomicUsize::new(0));
    let p_c = Arc::clone(&progress);
    let res = cluster
        .runtime_a
        .reconcile_warm_pool_with_lease(
            &cfg,
            false,
            utc_at_ms(1_000).timestamp_millis(),
            Some(&mut auth_a),
            move || {
                let ms = clock_a.load(Ordering::SeqCst);
                (utc_at_ms(ms), ms)
            },
            || false,
            move || {
                p_c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await;
    assert_eq!(res, Err(WarmPoolReconciliationError::EffectUncertain));
    // Must abort immediately on the first uncertain POST without issuing a 2nd replacement POST.
    assert_eq!(cluster.state.fixture.lock().unwrap().posts_a, 1);
}

#[tokio::test]
async fn astra_125_observe_warm_pool_pod_uids_fails_closed_on_partial_list_and_duplicate_uid() {
    let material = TlsMaterial::create().await;
    let cluster = TestCluster::start(&material, None).await;
    let cfg = sample_controller_config();

    let existing_uid = Uuid::new_v4().to_string();
    cluster.state.fixture.lock().unwrap().pods.push(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "ai-guard-wp-111111111111",
            "namespace": "tenant-a",
            "uid": existing_uid,
            "deletionTimestamp": "2026-12-15T12:00:00Z",
            "labels": {
                "app.kubernetes.io/part-of": "ai-guard",
                "app.kubernetes.io/component": "warm-pool-virgin"
            }
        }
    }));

    // Normal list: terminating warm-pool Pod still occupies a slot.
    let observed = cluster
        .runtime_a
        .observe_warm_pool_pod_uids(&cfg)
        .await
        .unwrap();
    assert_eq!(observed.len(), 1);
    assert!(observed.iter().any(|u| u.as_str() == existing_uid));

    // Partial list (`metadata.continue != ""`) MUST fail closed.
    cluster.state.fixture.lock().unwrap().pod_list_continue = Some("next-page-token".into());
    assert!(
        cluster
            .runtime_a
            .observe_warm_pool_pod_uids(&cfg)
            .await
            .is_err()
    );

    // Duplicate UID MUST fail closed.
    {
        let mut f = cluster.state.fixture.lock().unwrap();
        f.pod_list_continue = None;
        f.duplicate_pod_uid = true;
    }
    assert!(
        cluster
            .runtime_a
            .observe_warm_pool_pod_uids(&cfg)
            .await
            .is_err()
    );
}
