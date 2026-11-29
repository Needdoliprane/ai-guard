//! Test-only fixtures of the Kubernetes session loopback peer, shared by the
//! attach, effect and owned driver tests: the declared Pod observations of
//! one `worker` container, the peer's namespace and `404` answers, and the
//! attach stream helpers (exact `101` headers, the bridge to a worker pipe,
//! the protocol v3 supervisor configuration with `/bin/cat`, the bootstrap
//! capacity and the test watchdog). Declared fixture facts only: they prove
//! no API server, kubelet, container or worker image behaviour.
use crate::runtime::kubernetes::{
    bootstrap::{BootstrapCapacity, RESERVED_BYTES},
    session_test_peer::{
        PeerReply, PeerRequest, PeerStream, read_client_frame, server_message,
        websocket_accept_value,
    },
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::Semaphore,
};

pub(in crate::runtime::kubernetes) const NODE: &str = "node-a";
pub(in crate::runtime::kubernetes) const CONTAINER_ID: &str = "containerd://0123456789abcdef";
pub(in crate::runtime::kubernetes) const IMAGE_ID: &str = "sha256:fedcba9876543210";
pub(in crate::runtime::kubernetes) const STARTED_AT: &str = "2026-11-12T08:01:00Z";

/// Test watchdog: a wrong implementation fails here instead of hanging the
/// suite. It is not a product bound.
pub(in crate::runtime::kubernetes) async fn watched<F: std::future::Future>(
    future: F,
) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("the step did not end within the test watchdog")
}

pub(in crate::runtime::kubernetes) fn bootstrap_pool() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4 * RESERVED_BYTES as usize))
}

pub(in crate::runtime::kubernetes) fn bootstrap_capacity(
    pool: &Arc<Semaphore>,
) -> BootstrapCapacity {
    BootstrapCapacity::new(pool.clone().try_acquire_many_owned(RESERVED_BYTES).unwrap()).unwrap()
}

pub(in crate::runtime::kubernetes) fn attach_target(pod_name: &str) -> String {
    // Written out by hand: the fixture routes only this exact target.
    format!(
        "/api/v1/namespaces/tenant-a/pods/{pod_name}/attach?container=worker&stdin=true&stdout=true&stderr=true&tty=false"
    )
}

/// Released, scheduled on a node, one Running `worker` container.
pub(in crate::runtime::kubernetes) fn running(held: &Value) -> Value {
    let mut pod = held.clone();
    assert!(
        pod["spec"]
            .as_object_mut()
            .unwrap()
            .remove("schedulingGates")
            .is_some()
    );
    pod["metadata"]["resourceVersion"] = json!("46");
    pod["spec"]["nodeName"] = json!(NODE);
    pod["status"] = json!({"phase":"Running","containerStatuses":[{"name":"worker",
        "restartCount":0,"containerID":CONTAINER_ID,"imageID":IMAGE_ID,
        "state":{"running":{"startedAt":STARTED_AT}}}]});
    pod
}

/// The admitted Pod without its scheduling gate, at `resource_version`.
pub(in crate::runtime::kubernetes) fn without_gate(pod: &Value, resource_version: &str) -> Value {
    let mut pod = pod.clone();
    assert!(
        pod["spec"]
            .as_object_mut()
            .unwrap()
            .remove("schedulingGates")
            .is_some()
    );
    pod["metadata"]["resourceVersion"] = json!(resource_version);
    pod
}

/// The `running` Pod whose `worker` container ended with exit code 0.
pub(in crate::runtime::kubernetes) fn terminated(pod: &Value) -> Value {
    let mut pod = running(pod);
    pod["status"]["phase"] = json!("Succeeded");
    pod["status"]["containerStatuses"][0]["state"] = json!({"terminated":{"exitCode":0,
        "reason":"Completed","startedAt":STARTED_AT,"finishedAt":"2026-11-12T08:02:00Z"}});
    pod
}

pub(in crate::runtime::kubernetes) fn namespace_reply(name: &str, uid: &str) -> PeerReply {
    PeerReply::json(
        200,
        &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":name,"uid":uid},
            "status":{"phase":"Active"}}),
    )
}

pub(in crate::runtime::kubernetes) fn not_found() -> PeerReply {
    PeerReply::json(404, &json!({"kind":"Status","code":404}))
}

pub(in crate::runtime::kubernetes) fn exact_headers(
    request: &PeerRequest,
) -> Vec<(String, String)> {
    let key = request.header("sec-websocket-key").unwrap_or_default();
    vec![
        ("Upgrade".into(), "websocket".into()),
        ("Connection".into(), "Upgrade".into()),
        ("Sec-WebSocket-Accept".into(), websocket_accept_value(key)),
        ("Sec-WebSocket-Protocol".into(), "v5.channel.k8s.io".into()),
    ]
}

/// What the fixture stream received. Every frame it read carried the mask
/// bit: `read_client_frame` refuses any other frame.
#[derive(Clone, Default)]
pub(in crate::runtime::kubernetes) struct Seen {
    /// Stdin payload bytes, in order.
    pub(in crate::runtime::kubernetes) stdin: Vec<u8>,
    /// The Ready envelope computed for the Hello, sent or not.
    pub(in crate::runtime::kubernetes) ready: Vec<u8>,
    pub(in crate::runtime::kubernetes) stdin_closes: usize,
    pub(in crate::runtime::kubernetes) stdin_bytes_after_close: usize,
    /// Codes of the close frames received, with or without a reason.
    pub(in crate::runtime::kubernetes) closes: Vec<u16>,
    /// Close frames received without a body.
    pub(in crate::runtime::kubernetes) empty_closes: usize,
    pub(in crate::runtime::kubernetes) pongs: Vec<Vec<u8>>,
    /// Frames that are none of the above, or that are not final.
    pub(in crate::runtime::kubernetes) unexpected: usize,
    /// Pod GETs served by the peer when the stdin close was read.
    pub(in crate::runtime::kubernetes) pod_gets_at_stdin_close: Option<usize>,
    pub(in crate::runtime::kubernetes) ended: bool,
}

/// Bridges one upgraded fixture stream to a worker pipe in both directions.
pub(in crate::runtime::kubernetes) async fn bridge_stream(
    stream: PeerStream,
    worker: DuplexStream,
    seen: Arc<Mutex<Seen>>,
    worker_out: Arc<Mutex<Vec<u8>>>,
) {
    let (mut tls_read, mut tls_write) = tokio::io::split(stream);
    let (mut worker_read, mut worker_write) = tokio::io::split(worker);
    let inbound = async {
        while let Ok(Some(frame)) = read_client_frame(&mut tls_read).await {
            match (frame.opcode(), frame.payload.as_slice()) {
                (0x2, [255, 0]) => {
                    seen.lock().unwrap().stdin_closes += 1;
                    let _ = worker_write.shutdown().await;
                }
                (0x2, [0, bytes @ ..]) => {
                    seen.lock().unwrap().stdin.extend_from_slice(bytes);
                    if worker_write.write_all(bytes).await.is_err() {
                        break;
                    }
                }
                (0x8, [high, low, ..]) => {
                    seen.lock()
                        .unwrap()
                        .closes
                        .push(u16::from_be_bytes([*high, *low]));
                    break;
                }
                (0x8, []) => break,
                _ => seen.lock().unwrap().unexpected += 1,
            }
        }
        seen.lock().unwrap().ended = true;
    };
    let outbound = async {
        let mut chunk = vec![0_u8; 16 * 1024];
        loop {
            match worker_read.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    worker_out
                        .lock()
                        .unwrap()
                        .extend_from_slice(&chunk[..count]);
                    if tls_write
                        .write_all(&server_message(1, &chunk[..count]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
        let _ = tls_write
            .write_all(&server_message(3, br#"{"status":"Success"}"#))
            .await;
        let _ = tls_write.flush().await;
    };
    tokio::join!(inbound, outbound);
}

pub(in crate::runtime::kubernetes) fn supervisor_config(
    workspace: &std::path::Path,
    home: &std::path::Path,
) -> crate::runtime::kubernetes::session_supervisor::SupervisorConfigV3 {
    use crate::runtime::kubernetes::session_supervisor::{
        LauncherV3, ReapScopeV3, SupervisorConfigV3,
    };
    SupervisorConfigV3 {
        workspace: workspace.to_owned(),
        home: home.to_owned(),
        helper_program: "/bin/cat".into(),
        helper_args: Vec::new(),
        egress_port: 3128,
        handoff_time: Duration::from_secs(5),
        import_time: Duration::from_secs(10),
        start_time: Duration::from_secs(5),
        launcher: LauncherV3::Fixed {
            program: "/bin/cat".into(),
            args: Vec::new(),
            environment: Default::default(),
        },
        reap: ReapScopeV3::ProcessGroups,
    }
}
