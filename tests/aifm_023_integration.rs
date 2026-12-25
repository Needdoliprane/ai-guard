//! Comprehensive AIFM-023 integration test suite.
//!
//! Exercises the REAL Axum gateway router, REAL Mode 2 companion SQLite store
//! (`aifm_control.sqlite`), REAL `LivePolicyHandle`, REAL `KubernetesJobBackend`
//! and REAL `Transport` against loopback HTTPS/rustls mocks:
//! - Mock Kubernetes API HTTPS server (`RuntimeClass`, `batch/v1` Jobs,
//!   `ownerReferences`-verified Pod list, `DELETE` with `preconditions.uid`)
//! - Mock AIFM C12 worker-missions **mTLS** HTTPS server (`fetch`,
//!   `acknowledge`, `acknowledgement`, `claim-start`) calling the REAL AI Guard
//!   gateway's `GET /api/v1/installations/{id}/missions/{mission_id}/admission`
//! - Mock Unleash daemon/bootstrap (`Hello`, draft `text_hash`, validation
//!   `normalized_digest`, local version `1` publication, readback, and
//!   at-most-once business task counter) + J05 `format_lot` fixture.

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AIFM_ERROR_V1, AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmMachineCredentialConfig,
        AifmMachineRole, AifmService, AifmServiceRuntimeOptions, AifmStore, MISSION_ADMISSION_V1,
        MISSION_CANCEL_REQUEST_V1, MISSION_OPERATION_REQUEST_V1, MISSION_REMOVE_REQUEST_V1,
        MISSION_RESUME_REQUEST_V1, MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1, MissionAdmissionViewV1,
        MissionAssignmentV1, MissionMutationRequestV1, MissionObservationV1,
        MissionOperationRequestV1, MissionOperationStateV1, MissionResumeRequestV1,
        MissionSuspendForApprovalRequestV1, POLICY_ACTIVATION_REQUEST_V1,
        POLICY_REVISION_REQUEST_V1, PolicyActivationObservationV1, PolicyActivationRequestV1,
        PolicyObservationV1, PolicyRevisionObservationV1, PutPolicyRevisionRequestV1,
        WorkloadIdentityV1,
    },
    api::{GatewayState, gateway_router},
    audit::{AuditCapacityPolicyV1, Store, WorkloadAuditPolicyV1},
    control_fs::{PrivateFile, TrustedExecutable},
    human_authority::{
        HumanAuthorityClosureV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    operations::initialize_fresh_owned_sqlite,
    policy::{Policy, canonical_policy_sha256},
    redaction::Redactor,
    runtime::kubernetes::{
        KubernetesAuthorityV1, KubernetesCredentials, KubernetesJobBackend, deterministic_job_name,
    },
    tls::{ServerIdentity, serve as serve_tls},
};
use axum::{
    Extension, Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperAutoBuilder,
    service::TowerToHyperService,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::TcpListener as StdTcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        server::WebPkiClientVerifier,
    },
};
use tower::ServiceExt as _;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Reference constants from AIFM-023 dossier
// ---------------------------------------------------------------------------

const K8S_BEARER_TOKEN: &str = "aifm023-k8s-broker-loopback-token-000000000000000000";
const CLUSTER_UID: &str = "11111111-1111-4111-8111-111111111111";
const NAMESPACE_UID: &str = "22222222-2222-4222-8222-222222222222";
const K8S_NAMESPACE: &str = "aifm-recette";
const WORKER_SA: &str = "unleash-worker";
const WORKLOAD_ISSUER: &str = "https://issuer.cluster.example.invalid";
const PROJECTED_AUDIENCE: &str = "aifm-c12";

const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IMAGE_REF: &str = "registry.internal/aifm/unleash-worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const SOURCE_COMMIT: &str = "cccccccccccccccccccccccccccccccccccccccc";
const UNLEASH_REVISION: &str = "c6ce57da13b8626c8ad310326b3fb9da221190a5";

// Exact 681-byte fixture `abc@7` from AIFM-023 dossier.
const ABC_V7_CONTENT_BASE64: &str = "ewogICJzY2hlbWFfdmVyc2lvbiI6ICJ1bmxlYXNoLndvcmtmbG93LnYxLjEiLAogICJ3b3JrZmxvd19pZCI6ICJhYmMiLAogICJ2ZXJzaW9uIjogMSwKICAibmFtZSI6ICJGaXh0dXJlIGFiYyIsCiAgImRlc2NyaXB0aW9uIjogIkRlZmluaXRpb24gbG9jYWxlIHNhbnMgZXhlY3V0aW9uIiwKICAibW9kZWxfcG9saWN5IjogImZvcmJpZGRlbiIsCiAgImJpbmRpbmdzIjoge30sCiAgImJ1ZGdldCI6IHsKICAgICJtYXhfZHVyYXRpb25fc2Vjb25kcyI6IDYwLAogICAgIm1heF9zdGVwX2FjdGl2YXRpb25zIjogMSwKICAgICJtYXhfbGxtX2NhbGxzIjogMCwKICAgICJtYXhfb3V0cHV0X3Rva2VucyI6IDAsCiAgICAibWF4X2Nvc3RfbWljcm91c2QiOiAwLAogICAgIm1heF9hZ2VudF9leGVjdXRpb25zIjogMCwKICAgICJtYXhfY29uY3VycmVudF9hY3Rpb25fZXhlY3V0aW9ucyI6IDAKICB9LAogICJib2R5IjogewogICAgImlkIjogInJvb3QiLAogICAgImtpbmQiOiAiZmFpbCIsCiAgICAiY29kZSI6ICJGSVhUVVJFX0ZBSUwiLAogICAgIm1lc3NhZ2UiOiAiRmluIGxvY2FsZSBkZSBmaXh0dXJlIgogIH0sCiAgImNvbXBsZXRpb24iOiB7CiAgICAic3VjY2Vzc193aGVuIjogewogICAgICAib3AiOiAiZXhpc3RzIiwKICAgICAgInBhdGgiOiAiL3Jlc3VsdHMvcm9vdC9zdGF0dXMiCiAgICB9CiAgfQp9";
const ABC_V7_SHA256: &str =
    "sha256:47b8b4ac6ba49097d669aaa4856c7ca886422b8797260c3da623cf1411b47e73";

// Reference readiness policy (strict AIFM ceiling compliant with mandatory denied floor).
const READINESS_POLICY_JSON: &str = "{\n  \"allowed_argv\": [\n    [\n      \"/usr/local/bin/aifm-unleash-readiness\"\n    ]\n  ],\n  \"denied_executables\": [\n    \"sh\",\n    \"bash\",\n    \"curl\",\n    \"wget\",\n    \"rm\",\n    \"dd\",\n    \"mkfs\",\n    \"mount\",\n    \"umount\",\n    \"sudo\",\n    \"su\",\n    \"docker\",\n    \"podman\",\n    \"nsenter\",\n    \"unshare\",\n    \"reboot\",\n    \"shutdown\"\n  ]\n}\n";
const READINESS_POLICY_SHA256: &str =
    "sha256:1f0e72c4151cbfa97da1ed333a803a38c3d4f2afe78c411f155f6e20f5f788a7";

const BASE_NOW: i64 = 1_893_455_700;

// ---------------------------------------------------------------------------
// Test clock & filesystem / PKI helpers
// ---------------------------------------------------------------------------

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now)))
    }
    fn advance(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::AcqRel);
    }
    fn get(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

impl AifmClock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

fn canonical_private_tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix(prefix)
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir"))
        .expect("create private temp dir")
}

fn private_write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private fixture file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600 fixture");
}

async fn run_openssl<'a>(root: &Path, args: impl IntoIterator<Item = &'a str>) {
    let openssl = TrustedExecutable::open(Path::new("/usr/bin/openssl"))
        .expect("OpenSSL is required for loopback TLS/mTLS test fixtures");
    let mut cmd = tokio::process::Command::new(openssl.path());
    cmd.env_clear()
        .current_dir(root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().expect("spawn openssl");
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("openssl timeout")
        .expect("openssl wait");
    assert!(status.success(), "openssl failed");
}

struct TestPki {
    _root: TempDir,
    ca_cert: PathBuf,
    ca_key: PathBuf,
    server_chain: PathBuf,
    server_key: PathBuf,
    rogue_ca_cert: PathBuf,
    rogue_ca_key: PathBuf,
}

struct ClientCertBundle {
    sha256: String,
    combined_pem: Vec<u8>,
}

impl TestPki {
    async fn create() -> Self {
        let root = canonical_private_tempdir("aifm023-pki-");
        let ca_cert = root.path().join("ca.pem");
        let ca_key = root.path().join("ca.key");
        let rogue_ca_cert = root.path().join("rogue-ca.pem");
        let rogue_ca_key = root.path().join("rogue-ca.key");
        let server_leaf = root.path().join("server-leaf.pem");
        let server_chain = root.path().join("server-chain.pem");
        let server_key = root.path().join("server.key");
        let server_csr = root.path().join("server.csr");
        let server_ext = root.path().join("server.ext");

        private_write(
            &server_ext,
            b"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        );

        for (cn, cert_out, key_out) in [
            ("/CN=aifm023-test-ca", &ca_cert, &ca_key),
            ("/CN=aifm023-rogue-ca", &rogue_ca_cert, &rogue_ca_key),
        ] {
            run_openssl(
                root.path(),
                [
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-sha256",
                    "-days",
                    "30",
                    "-subj",
                    cn,
                    "-addext",
                    "basicConstraints=critical,CA:TRUE,pathlen:0",
                    "-addext",
                    "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
                    "-keyout",
                    key_out.to_str().unwrap(),
                    "-out",
                    cert_out.to_str().unwrap(),
                ],
            )
            .await;
            fs::set_permissions(cert_out, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(key_out, fs::Permissions::from_mode(0o600)).unwrap();
        }

        run_openssl(
            root.path(),
            [
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                "/CN=127.0.0.1",
                "-keyout",
                server_key.to_str().unwrap(),
                "-out",
                server_csr.to_str().unwrap(),
            ],
        )
        .await;
        run_openssl(
            root.path(),
            [
                "x509",
                "-req",
                "-sha256",
                "-days",
                "30",
                "-in",
                server_csr.to_str().unwrap(),
                "-CA",
                ca_cert.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-extfile",
                server_ext.to_str().unwrap(),
                "-out",
                server_leaf.to_str().unwrap(),
            ],
        )
        .await;
        let mut chain = fs::read(&server_leaf).unwrap();
        chain.push(b'\n');
        chain.extend_from_slice(&fs::read(&ca_cert).unwrap());
        private_write(&server_chain, &chain);
        fs::set_permissions(&server_key, fs::Permissions::from_mode(0o600)).unwrap();

        Self {
            _root: root,
            ca_cert,
            ca_key,
            server_chain,
            server_key,
            rogue_ca_cert,
            rogue_ca_key,
        }
    }

    async fn issue_client_cert(&self, name: &str, trusted_ca: bool) -> ClientCertBundle {
        let dir = self._root.path();
        let cert_pem = dir.join(format!("client-{name}.pem"));
        let key_pem = dir.join(format!("client-{name}.key"));
        let csr = dir.join(format!("client-{name}.csr"));
        let ext = dir.join(format!("client-{name}.ext"));
        private_write(
            &ext,
            b"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
        );
        run_openssl(
            dir,
            [
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-subj",
                &format!("/CN={name}"),
                "-keyout",
                key_pem.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
            ],
        )
        .await;
        let (ca_c, ca_k) = if trusted_ca {
            (&self.ca_cert, &self.ca_key)
        } else {
            (&self.rogue_ca_cert, &self.rogue_ca_key)
        };
        run_openssl(
            dir,
            [
                "x509",
                "-req",
                "-sha256",
                "-days",
                "30",
                "-in",
                csr.to_str().unwrap(),
                "-CA",
                ca_c.to_str().unwrap(),
                "-CAkey",
                ca_k.to_str().unwrap(),
                "-CAcreateserial",
                "-extfile",
                ext.to_str().unwrap(),
                "-out",
                cert_pem.to_str().unwrap(),
            ],
        )
        .await;
        fs::set_permissions(&cert_pem, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&key_pem, fs::Permissions::from_mode(0o600)).unwrap();
        let cert_bytes = fs::read(&cert_pem).unwrap();
        let key_bytes = fs::read(&key_pem).unwrap();
        let der = CertificateDer::from_pem_slice(&cert_bytes)
            .expect("parse issued client DER")
            .as_ref()
            .to_vec();
        let sha256 = format!("sha256:{}", hex::encode(Sha256::digest(&der)));
        let mut combined_pem = cert_bytes;
        combined_pem.push(b'\n');
        combined_pem.extend_from_slice(&key_bytes);
        ClientCertBundle {
            sha256,
            combined_pem,
        }
    }

    fn ca_trust_digest(&self) -> String {
        PrivateFile::open(&self.ca_cert, 65_536)
            .expect("open CA PrivateFile")
            .digest()
            .to_owned()
    }
}

// ---------------------------------------------------------------------------
// Mock Kubernetes HTTPS API Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockK8sJob {
    name: String,
    namespace: String,
    uid: String,
    resource_version: String,
    manifest: Value,
    active: u32,
    succeeded: u32,
    failed: u32,
    conditions: Vec<Value>,
}

#[derive(Clone)]
struct MockK8sPod {
    name: String,
    namespace: String,
    uid: String,
    owner_job_name: String,
    owner_job_uid: String,
    owner_controller: bool,
    service_account: String,
    image: String,
    phase: String,
    reason: Option<String>,
    oom_killed: bool,
    exit_code: Option<i32>,
    started_at: Option<String>,
}

struct MockK8sState {
    runtime_classes: HashMap<String, String>,
    network_policies: Vec<Value>,
    jobs: HashMap<String, MockK8sJob>,
    pods: Vec<MockK8sPod>,
    job_create_calls: usize,
    job_get_calls: usize,
    pod_list_calls: usize,
    delete_calls: Vec<(String, String)>,
    drop_next_create_response: bool,
    next_create_error_status: Option<StatusCode>,
    get_job_error_status: Option<StatusCode>,
    runtime_class_error_status: Option<StatusCode>,
    get_job_delay: Option<Duration>,
    in_flight_job_gets: usize,
    last_create_observed_in_flight_job_gets: usize,
    job_get_entered: Arc<tokio::sync::Notify>,
    delete_removes_pods: bool,
}

fn default_deny_all_egress_network_policy() -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "aifm-j05-deny-all-egress",
            "namespace": K8S_NAMESPACE
        },
        "spec": {
            "podSelector": {},
            "policyTypes": ["Egress"]
        }
    })
}

struct MockK8sServer {
    endpoint: String,
    state: Arc<Mutex<MockK8sState>>,
    token_file: PathBuf,
    _token_dir: TempDir,
    task: JoinHandle<()>,
}

impl Drop for MockK8sServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockK8sServer {
    async fn start(pki: &TestPki) -> Self {
        let token_dir = canonical_private_tempdir("aifm023-k8s-tok-");
        let token_file = token_dir.path().join("bearer");
        private_write(&token_file, K8S_BEARER_TOKEN.as_bytes());

        let state = Arc::new(Mutex::new(MockK8sState {
            runtime_classes: HashMap::new(),
            network_policies: vec![default_deny_all_egress_network_policy()],
            jobs: HashMap::new(),
            pods: Vec::new(),
            job_create_calls: 0,
            job_get_calls: 0,
            pod_list_calls: 0,
            delete_calls: Vec::new(),
            drop_next_create_response: false,
            next_create_error_status: None,
            get_job_error_status: None,
            runtime_class_error_status: None,
            get_job_delay: None,
            in_flight_job_gets: 0,
            last_create_observed_in_flight_job_gets: 0,
            job_get_entered: Arc::new(tokio::sync::Notify::new()),
            delete_removes_pods: true,
        }));

        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock k8s");
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let tokio_listener = TcpListener::from_std(listener).unwrap();
        let identity = ServerIdentity::from_files(&pki.server_chain, &pki.server_key)
            .expect("load mock k8s server TLS");

        let app = Router::new()
            .fallback(k8s_handler)
            .with_state(Arc::clone(&state));
        let task = tokio::spawn(async move {
            let _ = serve_tls(tokio_listener, app, identity, std::future::pending::<()>()).await;
        });

        Self {
            endpoint,
            state,
            token_file,
            _token_dir: token_dir,
            task,
        }
    }

    fn backend(&self, pki: &TestPki) -> Arc<KubernetesJobBackend> {
        let authority = KubernetesAuthorityV1::new(
            Uuid::new_v4(),
            &self.endpoint,
            CLUSTER_UID,
            K8S_NAMESPACE,
            NAMESPACE_UID,
            &pki.ca_trust_digest(),
        )
        .expect("valid mock k8s authority");
        let creds = KubernetesCredentials::bearer(
            PrivateFile::open(&pki.ca_cert, 65_536).unwrap(),
            PrivateFile::open(&self.token_file, 8192).unwrap(),
        );
        Arc::new(
            KubernetesJobBackend::connect("cluster-recette".into(), authority, creds)
                .expect("connect KubernetesJobBackend"),
        )
    }

    fn set_runtime_class(&self, name: &str, handler: &str) {
        self.state
            .lock()
            .unwrap()
            .runtime_classes
            .insert(name.into(), handler.into());
    }

    fn remove_runtime_class(&self, name: &str) {
        self.state.lock().unwrap().runtime_classes.remove(name);
    }

    fn clear_network_policies(&self) {
        self.state.lock().unwrap().network_policies.clear();
    }

    fn set_network_policies(&self, policies: Vec<Value>) {
        self.state.lock().unwrap().network_policies = policies;
    }

    fn add_pod(&self, pod: MockK8sPod) {
        self.state.lock().unwrap().pods.push(pod);
    }

    fn clear_pods(&self) {
        self.state.lock().unwrap().pods.clear();
    }

    fn job_create_calls(&self) -> usize {
        self.state.lock().unwrap().job_create_calls
    }

    fn job_get_calls(&self) -> usize {
        self.state.lock().unwrap().job_get_calls
    }

    fn pod_list_calls(&self) -> usize {
        self.state.lock().unwrap().pod_list_calls
    }

    fn reset_job_get_calls(&self) {
        let mut st = self.state.lock().unwrap();
        st.job_get_calls = 0;
        st.pod_list_calls = 0;
    }

    fn get_job_manifest(&self, name: &str) -> Option<Value> {
        self.state
            .lock()
            .unwrap()
            .jobs
            .get(name)
            .map(|j| j.manifest.clone())
    }

    fn remaining_job_count(&self) -> usize {
        self.state.lock().unwrap().jobs.len()
    }

    fn remaining_pod_count(&self) -> usize {
        self.state.lock().unwrap().pods.len()
    }
}

async fn k8s_handler(
    State(state): State<Arc<Mutex<MockK8sState>>>,
    request: Request<Body>,
) -> Response {
    let expected_auth = format!("Bearer {K8S_BEARER_TOKEN}");
    let auth_ok = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(expected_auth.as_str());
    if !auth_ok {
        return json_response(StatusCode::UNAUTHORIZED, &json!({"status":"Failure"}));
    }

    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let body_bytes = axum::body::to_bytes(request.into_body(), 128 * 1024)
        .await
        .unwrap_or_default();

    // RuntimeClass GET
    if method == Method::GET
        && let Some(rc_name) = path.strip_prefix("/apis/node.k8s.io/v1/runtimeclasses/")
    {
        let st = state.lock().unwrap();
        if let Some(err_status) = st.runtime_class_error_status {
            return json_response(err_status, &json!({"status":"Failure"}));
        }
        if let Some(handler) = st.runtime_classes.get(rc_name) {
            return json_response(
                StatusCode::OK,
                &json!({
                    "apiVersion": "node.k8s.io/v1",
                    "kind": "RuntimeClass",
                    "metadata": { "name": rc_name },
                    "handler": handler
                }),
            );
        }
        return json_response(StatusCode::NOT_FOUND, &json!({"status":"Failure"}));
    }

    // NetworkPolicy LIST
    let netpol_path =
        format!("/apis/networking.k8s.io/v1/namespaces/{K8S_NAMESPACE}/networkpolicies");
    if method == Method::GET && path == netpol_path {
        let st = state.lock().unwrap();
        return json_response(
            StatusCode::OK,
            &json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicyList",
                "items": st.network_policies
            }),
        );
    }

    let jobs_prefix = format!("/apis/batch/v1/namespaces/{K8S_NAMESPACE}/jobs");
    // Job CREATE
    if method == Method::POST && path == jobs_prefix {
        let manifest: Value = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(_) => return json_response(StatusCode::BAD_REQUEST, &json!({})),
        };
        let name = manifest
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut st = state.lock().unwrap();
        st.job_create_calls += 1;
        st.last_create_observed_in_flight_job_gets = st.in_flight_job_gets;
        if let Some(err_status) = st.next_create_error_status.take() {
            return json_response(err_status, &json!({"reason":"InjectedCreateFailure"}));
        }
        if st.jobs.contains_key(&name) {
            return json_response(StatusCode::CONFLICT, &json!({"reason":"AlreadyExists"}));
        }
        let uid = Uuid::new_v4().to_string();
        let job = MockK8sJob {
            name: name.clone(),
            namespace: K8S_NAMESPACE.into(),
            uid: uid.clone(),
            resource_version: "101".into(),
            manifest: manifest.clone(),
            active: 1,
            succeeded: 0,
            failed: 0,
            conditions: Vec::new(),
        };
        st.jobs.insert(name.clone(), job.clone());
        if st.drop_next_create_response {
            st.drop_next_create_response = false;
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"reason":"SimulatedLostCreateResponse"}),
            );
        }
        return json_response(StatusCode::CREATED, &render_mock_job(&job));
    }

    // Job GET
    if method == Method::GET
        && let Some(job_name) = path.strip_prefix(&format!("{jobs_prefix}/"))
    {
        struct InFlightJobGetGuard(Arc<Mutex<MockK8sState>>);
        impl Drop for InFlightJobGetGuard {
            fn drop(&mut self) {
                let mut st = self.0.lock().unwrap();
                st.in_flight_job_gets = st.in_flight_job_gets.saturating_sub(1);
            }
        }
        let (delay, entered) = {
            let mut st = state.lock().unwrap();
            st.job_get_calls += 1;
            st.in_flight_job_gets += 1;
            (st.get_job_delay, Arc::clone(&st.job_get_entered))
        };
        let _in_flight_guard = InFlightJobGetGuard(Arc::clone(&state));
        entered.notify_waiters();
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let st = state.lock().unwrap();
        if let Some(err_status) = st.get_job_error_status {
            return json_response(err_status, &json!({"reason":"InjectedGetJobFailure"}));
        }
        if let Some(job) = st.jobs.get(job_name) {
            return json_response(StatusCode::OK, &render_mock_job(job));
        }
        return json_response(StatusCode::NOT_FOUND, &json!({"reason":"NotFound"}));
    }

    // Job DELETE with preconditions.uid
    if method == Method::DELETE
        && let Some(job_name) = path.strip_prefix(&format!("{jobs_prefix}/"))
    {
        let opts: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
        let precond_uid = opts
            .pointer("/preconditions/uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut st = state.lock().unwrap();
        st.delete_calls
            .push((job_name.to_owned(), precond_uid.clone()));
        let Some(existing) = st.jobs.get(job_name) else {
            return json_response(StatusCode::NOT_FOUND, &json!({"reason":"NotFound"}));
        };
        if !precond_uid.is_empty() && existing.uid != precond_uid {
            return json_response(StatusCode::CONFLICT, &json!({"reason":"Conflict"}));
        }
        let deleted_uid = existing.uid.clone();
        st.jobs.remove(job_name);
        if st.delete_removes_pods {
            st.pods.retain(|p| p.owner_job_uid != deleted_uid);
        }
        return json_response(StatusCode::OK, &json!({"status":"Success"}));
    }

    // Pods LIST
    let pods_path = format!("/api/v1/namespaces/{K8S_NAMESPACE}/pods");
    if method == Method::GET && path == pods_path {
        let wanted_job = query.strip_prefix("labelSelector=job-name%3D");
        let mut st = state.lock().unwrap();
        st.pod_list_calls += 1;
        let items: Vec<Value> = st
            .pods
            .iter()
            .filter(|p| wanted_job.is_none_or(|j| p.owner_job_name == j))
            .map(|p| {
                let mut container_status = json!({
                    "name": "worker",
                    "state": {}
                });
                if p.oom_killed {
                    container_status["state"] = json!({
                        "terminated": { "reason": "OOMKilled", "exitCode": 137 }
                    });
                } else if let Some(code) = p.exit_code {
                    container_status["state"] = json!({
                        "terminated": { "reason": if code == 0 { "Completed" } else { "Error" }, "exitCode": code }
                    });
                }
                let mut status = json!({
                    "phase": p.phase,
                    "containerStatuses": [container_status]
                });
                if let Some(reason) = &p.reason {
                    status["reason"] = json!(reason);
                }
                if let Some(started) = &p.started_at {
                    status["startTime"] = json!(started);
                }
                json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": p.name,
                        "namespace": p.namespace,
                        "uid": p.uid,
                        "labels": { "job-name": p.owner_job_name },
                        "ownerReferences": [{
                            "apiVersion": "batch/v1",
                            "kind": "Job",
                            "name": p.owner_job_name,
                            "uid": p.owner_job_uid,
                            "controller": p.owner_controller
                        }]
                    },
                    "spec": {
                        "serviceAccountName": p.service_account,
                        "containers": [{ "name": "worker", "image": p.image }]
                    },
                    "status": status
                })
            })
            .collect();
        return json_response(
            StatusCode::OK,
            &json!({
                "apiVersion": "v1",
                "kind": "PodList",
                "items": items
            }),
        );
    }

    json_response(
        StatusCode::NOT_FOUND,
        &json!({"reason":"UnhandledMockRoute"}),
    )
}

fn render_mock_job(job: &MockK8sJob) -> Value {
    json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job.name,
            "namespace": job.namespace,
            "uid": job.uid,
            "resourceVersion": job.resource_version
        },
        "status": {
            "active": job.active,
            "succeeded": job.succeeded,
            "failed": job.failed,
            "conditions": job.conditions
        }
    })
}

fn json_response(status: StatusCode, value: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(value).unwrap()))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Mock AIFM C12 Worker-Missions mTLS HTTPS Server (calls REAL AI Guard router!)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PeerCertDer(Vec<u8>);

#[derive(Clone)]
struct EnrolledPodCert {
    pod_uid: String,
    issuer: String,
    subject: String,
    tenant_id: Uuid,
    installation_id: Uuid,
    expires_at: i64,
}

#[derive(Clone)]
struct MockTokenInfo {
    pod_uid: String,
    issuer: String,
    audience: String,
    subject: String,
    expires_at: i64,
}

#[derive(Clone)]
struct MockPublication {
    workflow: String,
    revision: u64,
    content: Vec<u8>,
    digest: String,
    published_by: String,
}

struct MockC12State {
    clock: Arc<ManualClock>,
    guard_router: Router,
    guard_read_bearer: String,
    installation_id: Uuid,
    enrolled_certs: HashMap<String, EnrolledPodCert>,
    valid_tokens: HashMap<String, MockTokenInfo>,
    publications: HashMap<(String, u64), MockPublication>,
    assignments: HashMap<Uuid, MissionAssignmentV1>,
    acknowledgements: HashMap<Uuid, (Uuid, Value, Vec<u8>)>,
    start_claims: HashMap<Uuid, (Uuid, Uuid)>,
}

struct MockC12Server {
    endpoint: String,
    state: Arc<Mutex<MockC12State>>,
    task: JoinHandle<()>,
}

impl Drop for MockC12Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockC12Server {
    async fn start(
        pki: &TestPki,
        clock: Arc<ManualClock>,
        guard_router: Router,
        guard_read_bearer: String,
        installation_id: Uuid,
    ) -> Self {
        let state = Arc::new(Mutex::new(MockC12State {
            clock,
            guard_router,
            guard_read_bearer,
            installation_id,
            enrolled_certs: HashMap::new(),
            valid_tokens: HashMap::new(),
            publications: HashMap::new(),
            assignments: HashMap::new(),
            acknowledgements: HashMap::new(),
            start_claims: HashMap::new(),
        }));

        let ca_bytes = fs::read(&pki.ca_cert).unwrap();
        let ca_der = CertificateDer::from_pem_slice(&ca_bytes).unwrap();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(ca_der).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .expect("build mTLS client verifier");

        let server_chain_bytes = fs::read(&pki.server_chain).unwrap();
        let server_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&server_chain_bytes)
                .map(|c| c.expect("parse server cert"))
                .collect();
        let server_key_bytes = fs::read(&pki.server_key).unwrap();
        let server_key = PrivateKeyDer::from_pem_slice(&server_key_bytes).unwrap();

        let tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());

        let base_app = Router::new()
            .fallback(c12_handler)
            .with_state(Arc::clone(&state));

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _addr)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let app = base_app.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let peer_der = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .map(|c| c.as_ref().to_vec())
                        .unwrap_or_default();
                    let conn_app = app.layer(Extension(PeerCertDer(peer_der)));
                    let service = TowerToHyperService::new(conn_app);
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls_stream), service)
                        .await;
                });
            }
        });

        Self {
            endpoint,
            state,
            task,
        }
    }

    fn publish_workflow(
        &self,
        workflow: &str,
        revision: u64,
        content: Vec<u8>,
        published_by: &str,
    ) {
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&content)));
        self.state.lock().unwrap().publications.insert(
            (workflow.into(), revision),
            MockPublication {
                workflow: workflow.into(),
                revision,
                content,
                digest,
                published_by: published_by.into(),
            },
        );
    }

    fn assign_mission(&self, assignment: MissionAssignmentV1) {
        self.state
            .lock()
            .unwrap()
            .assignments
            .insert(assignment.mission_id, assignment);
    }

    fn enroll_pod(
        &self,
        cert_sha256: &str,
        cert: EnrolledPodCert,
        token: &str,
        info: MockTokenInfo,
    ) {
        let mut st = self.state.lock().unwrap();
        st.enrolled_certs.insert(cert_sha256.into(), cert);
        st.valid_tokens.insert(token.into(), info);
    }

    fn client_for(&self, pki: &TestPki, cert: &ClientCertBundle) -> reqwest::Client {
        let ca_bytes = fs::read(&pki.ca_cert).unwrap();
        reqwest::Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(&ca_bytes).unwrap())
            .identity(reqwest::Identity::from_pem(&cert.combined_pem).unwrap())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }
}

fn canonical_ascii_json(value: &Value) -> Vec<u8> {
    fn write_sorted(val: &Value, out: &mut Vec<u8>) {
        match val {
            Value::Object(map) => {
                out.push(b'{');
                let sorted: BTreeMap<_, _> = map.iter().collect();
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, k).unwrap();
                    out.push(b':');
                    write_sorted(v, out);
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_sorted(item, out);
                }
                out.push(b']');
            }
            scalar => serde_json::to_writer(&mut *out, scalar).unwrap(),
        }
    }
    let mut out = Vec::new();
    write_sorted(value, &mut out);
    out
}

fn c12_problem(status: StatusCode, code: &str) -> Response {
    let body = canonical_ascii_json(&json!({
        "schema_version": "aifm.worker-mission-error.v1",
        "code": code,
        "retryable": status == StatusCode::SERVICE_UNAVAILABLE
    }));
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap()
}

fn c12_ok(body: Vec<u8>, is_fetch: bool) -> Response {
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
    let digest_header = if is_fetch {
        "x-aifm-manifest-sha256"
    } else {
        "x-aifm-receipt-sha256"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(digest_header, digest)
        .body(Body::from(body))
        .unwrap()
}

async fn c12_handler(
    State(state): State<Arc<Mutex<MockC12State>>>,
    Extension(PeerCertDer(peer_der)): Extension<PeerCertDer>,
    request: Request<Body>,
) -> Response {
    if request.method() != Method::POST {
        return c12_problem(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED");
    }
    let path = request.uri().path().to_owned();
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(ToOwned::to_owned);
    let body_bytes = axum::body::to_bytes(request.into_body(), 16 * 1024)
        .await
        .unwrap_or_default();
    let Ok(doc) = serde_json::from_slice::<Value>(&body_bytes) else {
        return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    };

    // 1. Verify mTLS cert + projected Bearer token against C12 enrollment & TokenReview rules.
    let (verified_identity, guard_router, guard_bearer, installation_id, now) = {
        let st = state.lock().unwrap();
        let now = st.clock.get();
        let cert_sha = format!("sha256:{}", hex::encode(Sha256::digest(&peer_der)));
        let Some(enrolled) = st.enrolled_certs.get(&cert_sha).cloned() else {
            return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
        };
        if enrolled.expires_at <= now {
            return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
        }
        let Some(tok_str) = token.as_deref() else {
            return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
        };
        let Some(tok_info) = st.valid_tokens.get(tok_str).cloned() else {
            return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
        };
        if tok_info.expires_at <= now
            || tok_info.audience != PROJECTED_AUDIENCE
            || tok_info.issuer != enrolled.issuer
            || tok_info.subject != enrolled.subject
            || tok_info.pod_uid != enrolled.pod_uid
        {
            return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
        }
        let identity = WorkloadIdentityV1 {
            issuer: enrolled.issuer,
            subject: enrolled.subject,
            tenant_id: enrolled.tenant_id,
            installation_id: enrolled.installation_id,
            instance_id: enrolled.pod_uid,
        };
        (
            identity,
            st.guard_router.clone(),
            st.guard_read_bearer.clone(),
            st.installation_id,
            now,
        )
    };

    let Some(mission_id) = doc
        .get("mission_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    };
    let Some(attempt_id) = doc
        .get("attempt_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    };

    // 2. Call REAL AI Guard gateway's GET /api/v1/installations/{id}/missions/{mission_id}/admission!
    let guard_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/installations/{installation_id}/missions/{mission_id}/admission"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {guard_bearer}"))
        .body(Body::empty())
        .unwrap();
    let guard_resp = guard_router.oneshot(guard_req).await.unwrap();
    if guard_resp.status() != StatusCode::OK {
        return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
    }
    let guard_body = guard_resp.into_body().collect().await.unwrap().to_bytes();
    let Ok(admission) = serde_json::from_slice::<MissionAdmissionViewV1>(&guard_body) else {
        return c12_problem(StatusCode::SERVICE_UNAVAILABLE, "MISSION_UNAVAILABLE");
    };
    if !admission.accepted
        || admission.state != MissionOperationStateV1::PodObserved
        || admission.mission.attempt_id != attempt_id
        || admission.mission.expires_at <= now
        || admission.identity.as_ref() != Some(&verified_identity)
    {
        return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
    }

    // 3. Execute exact C12 operation matching worker_http.py & missions.py!
    let mut st = state.lock().unwrap();
    let Some(assignment) = st.assignments.get(&mission_id).cloned() else {
        return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
    };
    if assignment != admission.mission || assignment.expires_at <= st.clock.get() {
        return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
    }
    let Some(publication) = st
        .publications
        .get(&(assignment.workflow.clone(), assignment.revision))
        .cloned()
    else {
        return c12_problem(StatusCode::FORBIDDEN, "MISSION_NOT_ADMITTED");
    };

    match path.as_str() {
        "/internal/v1/worker-missions/fetch" => {
            if doc.get("schema_version").and_then(Value::as_str)
                != Some("aifm.worker-mission-request.v1")
            {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            }
            let manifest = json!({
                "schema_version": "aifm.worker-mission.v1",
                "mission": assignment,
                "workflow": {
                    "name": publication.workflow,
                    "revision": publication.revision,
                    "digest": publication.digest,
                    "content_base64": base64::engine::general_purpose::STANDARD.encode(&publication.content),
                    "published_by": publication.published_by
                },
                "admission_id": admission.admission_id
            });
            c12_ok(canonical_ascii_json(&manifest), true)
        }
        "/internal/v1/worker-missions/acknowledge" => {
            if doc.get("schema_version").and_then(Value::as_str)
                != Some("aifm.worker-acknowledgement-request.v1")
            {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            }
            let Some(ack_id) = doc
                .get("acknowledgement_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            };
            let Some(report) = doc.get("report").cloned() else {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            };
            if report.get("revision").and_then(Value::as_u64) != Some(assignment.revision)
                || report.get("digest").and_then(Value::as_str) != Some(publication.digest.as_str())
                || report.get("draft_digest").and_then(Value::as_str)
                    != Some(publication.digest.as_str())
                || report.get("admission_id").and_then(Value::as_str)
                    != Some(admission.admission_id.to_string().as_str())
                || report.get("workflow_id").and_then(Value::as_str)
                    != Some(assignment.workflow.as_str())
                || report.get("visibility").and_then(Value::as_str) != Some("published")
                || report.get("normalized_digest") != report.get("content_hash")
            {
                return c12_problem(StatusCode::CONFLICT, "ACKNOWLEDGEMENT_CONFLICT");
            }
            if let Some((stored_ack_id, stored_report, stored_bytes)) =
                st.acknowledgements.get(&mission_id)
            {
                if *stored_ack_id == ack_id && *stored_report == report {
                    return c12_ok(stored_bytes.clone(), false);
                }
                return c12_problem(StatusCode::CONFLICT, "ACKNOWLEDGEMENT_CONFLICT");
            }
            let receipt = json!({
                "schema_version": "aifm.worker-acknowledgement.v1",
                "status": "WORKER_DECLARATION_RECORDED",
                "acknowledgement_id": ack_id,
                "recorded_at": st.clock.get(),
                "server_verified": {
                    "assignment": {
                        "mission_id": assignment.mission_id,
                        "scope": [assignment.tenant_id, assignment.project_id],
                        "run_id": assignment.run_id,
                        "attempt_id": assignment.attempt_id,
                        "generation": assignment.generation,
                        "workflow": assignment.workflow,
                        "revision": assignment.revision,
                        "installation_id": assignment.installation_id,
                        "policy_digest": assignment.policy_digest,
                        "image_digest": assignment.image_digest,
                        "expires_at": assignment.expires_at
                    },
                    "identity": verified_identity,
                    "admission_id": admission.admission_id,
                    "publication_digest": publication.digest
                },
                "worker_report": report
            });
            let bytes = canonical_ascii_json(&receipt);
            st.acknowledgements
                .insert(mission_id, (ack_id, report, bytes.clone()));
            c12_ok(bytes, false)
        }
        "/internal/v1/worker-missions/acknowledgement" => {
            if doc.get("schema_version").and_then(Value::as_str)
                != Some("aifm.worker-acknowledgement-read.v1")
            {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            }
            let Some((_, _, stored_bytes)) = st.acknowledgements.get(&mission_id) else {
                return c12_problem(StatusCode::CONFLICT, "ACKNOWLEDGEMENT_CONFLICT");
            };
            c12_ok(stored_bytes.clone(), false)
        }
        "/internal/v1/worker-missions/claim-start" => {
            if doc.get("schema_version").and_then(Value::as_str)
                != Some("aifm.worker-start-claim-request.v1")
            {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            }
            let Some(ack_id) = doc
                .get("acknowledgement_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            };
            let Some(claim_id) = doc
                .get("claim_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                return c12_problem(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
            };
            let Some((stored_ack_id, _, _)) = st.acknowledgements.get(&mission_id) else {
                return c12_problem(StatusCode::CONFLICT, "ACKNOWLEDGEMENT_CONFLICT");
            };
            if *stored_ack_id != ack_id {
                return c12_problem(StatusCode::CONFLICT, "ACKNOWLEDGEMENT_CONFLICT");
            }
            let disposition = if let Some((prev_ack, prev_claim)) = st.start_claims.get(&mission_id)
            {
                if *prev_ack == ack_id && *prev_claim == claim_id {
                    "already_consumed"
                } else {
                    return c12_problem(StatusCode::CONFLICT, "START_CLAIM_CONFLICT");
                }
            } else {
                st.start_claims.insert(mission_id, (ack_id, claim_id));
                "emit_once"
            };
            let body = canonical_ascii_json(&json!({
                "schema_version": "aifm.worker-start-claim.v1",
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "acknowledgement_id": ack_id,
                "claim_id": claim_id,
                "disposition": disposition
            }));
            c12_ok(body, false)
        }
        _ => c12_problem(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

// ---------------------------------------------------------------------------
// Mock Unleash Daemon / Bootstrap + J05 `format_lot` fixture
// ---------------------------------------------------------------------------

struct MockUnleashDaemon {
    authority_generation: Uuid,
    daemon_instance_id: Uuid,
    publication_project_id: Uuid,
    workflow_version_id: Uuid,
    validation_report_id: Uuid,
    daemon_epoch: u64,
    business_tasks_started: AtomicUsize,
}

struct UnleashPublishedReadback {
    workflow_id: String,
    local_version: u32,
    visibility: String,
    draft_digest: String,
    normalized_digest: String,
    content_hash: String,
}

impl MockUnleashDaemon {
    fn new() -> Self {
        Self {
            authority_generation: Uuid::parse_str("18ed83d9-c56a-4bd3-8000-000000000001").unwrap(),
            daemon_instance_id: Uuid::parse_str("18ed83d9-c56a-4bd3-8000-000000000005").unwrap(),
            publication_project_id: Uuid::parse_str("abc00000-0000-4000-8000-000000000001")
                .unwrap(),
            workflow_version_id: Uuid::parse_str("18ed83d9-c56a-4bd3-8000-00000000000e").unwrap(),
            validation_report_id: Uuid::parse_str("abc00000-0000-4000-8000-000000000003").unwrap(),
            daemon_epoch: 1,
            business_tasks_started: AtomicUsize::new(0),
        }
    }

    fn apply_and_publish(&self, raw_workflow_bytes: &[u8]) -> UnleashPublishedReadback {
        // Hello + CreateDraft + text_hash
        let draft_digest = format!("sha256:{}", hex::encode(Sha256::digest(raw_workflow_bytes)));
        let parsed: Value =
            serde_json::from_slice(raw_workflow_bytes).expect("valid workflow JSON");
        let workflow_id = parsed["workflow_id"]
            .as_str()
            .expect("workflow_id")
            .to_owned();
        let doc_version = parsed["version"].as_u64().expect("version") as u32;
        assert_eq!(doc_version, 1, "local Unleash version must be 1");
        // ValidateDraft + PublishWorkflowVersion + GetWorkflowVersion normalized digest
        let normalized_bytes = canonical_ascii_json(&parsed);
        let normalized_digest =
            format!("sha256:{}", hex::encode(Sha256::digest(&normalized_bytes)));
        UnleashPublishedReadback {
            workflow_id,
            local_version: doc_version,
            visibility: "published".into(),
            draft_digest,
            normalized_digest: normalized_digest.clone(),
            content_hash: normalized_digest,
        }
    }

    fn build_ack_report(
        &self,
        assignment: &MissionAssignmentV1,
        admission_id: Uuid,
        readback: &UnleashPublishedReadback,
    ) -> Value {
        json!({
            "revision": assignment.revision,
            "digest": readback.draft_digest,
            "admission_id": admission_id,
            "generation": assignment.generation,
            "expires_at": assignment.expires_at,
            "unleash_revision": UNLEASH_REVISION,
            "authority_generation": self.authority_generation,
            "daemon_epoch": self.daemon_epoch,
            "daemon_instance_id": self.daemon_instance_id,
            "workflow_id": readback.workflow_id,
            "workflow_version_id": self.workflow_version_id,
            "version": readback.local_version,
            "visibility": readback.visibility,
            "draft_digest": readback.draft_digest,
            "normalized_digest": readback.normalized_digest,
            "content_hash": readback.content_hash,
            "validation_report_id": self.validation_report_id,
            "publication_project_id": self.publication_project_id
        })
    }

    fn emit_business_only_on_emit_once<F, R>(&self, disposition: &str, f: F) -> Option<R>
    where
        F: FnOnce() -> R,
    {
        if disposition == "emit_once" {
            self.business_tasks_started.fetch_add(1, Ordering::AcqRel);
            Some(f())
        } else {
            None
        }
    }
}

struct FormatLotSuiteResult {
    passed: usize,
    failed: usize,
    exit_code: i32,
}

fn run_j05_format_lot_suite(hyphen_restored: bool) -> FormatLotSuiteResult {
    let format_lot = |n: u32| -> String {
        if hyphen_restored {
            format!("LOT-{n:02}")
        } else {
            format!("LOT{n:02}")
        }
    };
    let mut passed = 0;
    let mut failed = 0;
    // Test 1: prefix check (passes before & after diff)
    if format_lot(7).starts_with("LOT") {
        passed += 1;
    } else {
        failed += 1;
    }
    // Test 2: canonical hyphenated format `LOT-07` (fails before diff, passes after diff)
    if format_lot(7) == "LOT-07" {
        passed += 1;
    } else {
        failed += 1;
    }
    FormatLotSuiteResult {
        passed,
        failed,
        exit_code: if failed == 0 { 0 } else { 1 },
    }
}

// ---------------------------------------------------------------------------
// Harness assembling REAL GatewayState + REAL Mode 2 AifmService + Mock K8s
// ---------------------------------------------------------------------------

fn build_owned_sources_gateway_state_with_redactor(
    root: &Path,
    policy: Policy,
    redactor: Redactor,
    with_operator: bool,
) -> (GatewayState, PathBuf, Option<String>) {
    let native_dir = root.join("owned-native");
    let operator = with_operator.then(|| {
        agentsandbox::operations::InitialOwnedOperator::administrator("sec02-admin", "org-a")
    });
    let installed =
        initialize_fresh_owned_sqlite(&native_dir, "tenant-a", 10_000, operator, |_, _| {
            Ok("ab".repeat(32))
        })
        .expect("initialize fresh owned sqlite");
    let human_bearer = installed.initial_operator.as_ref().map(|files| {
        std::fs::read_to_string(&files.credential_file)
            .expect("read initial operator credential")
            .trim()
            .to_string()
    });
    let manifest = PrivateFile::open(&installed.manifest, 1_048_576).expect("open owned manifest");
    let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes()).expect("parse closure");
    let files = closure
        .configuration
        .files
        .iter()
        .map(|file| {
            Ok((
                file.kind,
                PrivateFile::open(&file.storage_binding.path(), 1_048_576)?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .expect("open owned configuration files");
    let descriptor = closure.sources[0].clone();
    let capacity = AuditCapacityPolicyV1::resolved(10_000);
    let options = HumanOwnedSourceOptions::TenantStore {
        redactor: redactor.clone(),
        max_events: 10_000,
        workload: WorkloadAuditPolicyV1::resolved(10_000, &capacity),
        capacity,
        retention: Default::default(),
    };
    let db_path = descriptor.storage_binding.path();
    let bundle = HumanOwnedStartupBundle::open_native_sqlite(HumanOwnedStartupRequest {
        manifest,
        configuration: HumanSourcesConfigurationV1::new(
            closure.sources.clone(),
            closure.configuration.clone(),
            files,
        )
        .expect("build HumanSourcesConfigurationV1"),
        sources: BTreeMap::from([(descriptor.source_id, options)]),
    })
    .expect("open HumanOwnedStartupBundle");
    let state = GatewayState::for_owned_human_sources(bundle, policy, None, redactor)
        .expect("construct owned_sources GatewayState");
    (state, db_path, human_bearer)
}

fn build_owned_sources_gateway_state(root: &Path, policy: Policy) -> (GatewayState, PathBuf) {
    let (state, db_path, _) =
        build_owned_sources_gateway_state_with_redactor(root, policy, Redactor::new(vec![]), false);
    (state, db_path)
}

struct TestHarness {
    _root: TempDir,
    state_dir: PathBuf,
    watched_policy_file: PathBuf,
    tenant_id: Uuid,
    installation_id: Uuid,
    project_id: Uuid,
    admin_principal_id: Uuid,
    read_token: String,
    admin_token: String,
    operator_token: String,
    mediator_token: String,
    read_token_file: PathBuf,
    admin_token_file: PathBuf,
    operator_token_file: PathBuf,
    _mediator_token_file: PathBuf,
    pki: TestPki,
    k8s: MockK8sServer,
    clock: Arc<ManualClock>,
    aifm_service: Arc<AifmService>,
    gw_state: GatewayState,
    router: Router,
}

impl TestHarness {
    async fn new(max_active_missions: u32, with_gvisor_rc: bool) -> Self {
        Self::new_configured(
            max_active_missions,
            if with_gvisor_rc {
                Some(("gvisor", "runsc"))
            } else {
                None
            },
            Some(("gvisor", "runsc")),
            None,
        )
        .await
    }

    async fn new_configured(
        max_active_missions: u32,
        cluster_runtime_class: Option<(&str, &str)>,
        configured_runtime_class: Option<(&str, &str)>,
        worker_mtls_secret_name: Option<&str>,
    ) -> Self {
        let root = canonical_private_tempdir("aifm023-harness-");
        let state_dir = root.path().join("aifm-state");
        let store_path = root.path().join("tenant-a.sqlite");
        let watched_policy_file = root.path().join("policy.json");

        let aifm_seed_policy = Policy::default_aifm();
        let policy_bytes = serde_json::to_vec_pretty(&aifm_seed_policy).unwrap();
        private_write(&watched_policy_file, &policy_bytes);

        let tenant_id = Uuid::parse_str("00000001-abcd-4abc-8123-000000000001").unwrap();
        let project_id = Uuid::parse_str("00000002-abcd-4abc-8123-000000000001").unwrap();
        let installation_id = Uuid::parse_str("00000004-abcd-4abc-8123-000000000001").unwrap();
        let admin_principal_id = Uuid::parse_str("00000008-abcd-4abc-8123-000000000001").unwrap();

        let read_token = "aifm023-read-token-000000000000000000001".to_owned();
        let admin_token = "aifm023-admin-token-00000000000000000001".to_owned();
        let operator_token = "aifm023-operator-token-00000000000000001".to_owned();
        let mediator_token = "aifm023-mediator-token-00000000000000001".to_owned();

        let read_token_file = root.path().join("cred-read.token");
        let admin_token_file = root.path().join("cred-admin.token");
        let operator_token_file = root.path().join("cred-operator.token");
        let mediator_token_file = root.path().join("cred-mediator.token");
        private_write(&read_token_file, format!("{read_token}\n").as_bytes());
        private_write(&admin_token_file, format!("{admin_token}\n").as_bytes());
        private_write(
            &operator_token_file,
            format!("{operator_token}\n").as_bytes(),
        );
        private_write(
            &mediator_token_file,
            format!("{mediator_token}\n").as_bytes(),
        );

        let pki = TestPki::create().await;
        let k8s = MockK8sServer::start(&pki).await;
        if let Some((rc_name, rc_handler)) = cluster_runtime_class {
            k8s.set_runtime_class(rc_name, rc_handler);
        }
        let clock = ManualClock::new(BASE_NOW);

        let credentials = vec![
            AifmMachineCredentialConfig {
                credential_id: "cred-read".into(),
                principal_id: Uuid::parse_str("00000011-abcd-4abc-8123-000000000001").unwrap(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::Read,
                token_file: read_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-policy-admin".into(),
                principal_id: admin_principal_id,
                tenant_id,
                installation_id,
                role: AifmMachineRole::PolicyAdmin,
                token_file: admin_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-mission-op".into(),
                principal_id: Uuid::parse_str("00000012-abcd-4abc-8123-000000000001").unwrap(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: operator_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-egress-mediator".into(),
                principal_id: Uuid::parse_str("00000013-abcd-4abc-8123-000000000001").unwrap(),
                tenant_id,
                installation_id,
                role: AifmMachineRole::EgressMediator,
                token_file: mediator_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
        ];

        let options = AifmServiceRuntimeOptions {
            tenant_id,
            installation_id,
            max_active_missions,
            policy_freshness_window_seconds: 30,
            watched_policy_file: Some(watched_policy_file.clone()),
            worker_service_account: WORKER_SA.into(),
            workload_issuer: WORKLOAD_ISSUER.into(),
            projected_token_audience: PROJECTED_AUDIENCE.into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: configured_runtime_class.map(|(n, _)| n.to_owned()),
            gvisor_runtime_class_handler: configured_runtime_class.map(|(_, h)| h.to_owned()),
            worker_mtls_secret_name: worker_mtls_secret_name.map(ToOwned::to_owned),
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        };

        let base_redactor = Redactor::new(vec![]);
        let (aifm_service, _live_policy, aifm_redactor) = AifmService::new(
            &state_dir,
            options,
            &credentials,
            aifm_seed_policy,
            &policy_bytes,
            k8s.backend(&pki),
            Arc::clone(&clock) as Arc<dyn AifmClock>,
            &base_redactor,
        )
        .expect("construct Mode 2 AifmService");

        let store = Arc::new(
            Store::open(&store_path, base_redactor.clone(), 1000)
                .expect("open Mode 1 tenant store"),
        );
        let gw_state = GatewayState::new(
            store,
            "runner-standalone-token-00000000000001".into(),
            "viewer-standalone-token-00000000000001".into(),
            Policy::default(),
            None,
            base_redactor,
        )
        .with_aifm(Arc::clone(&aifm_service), aifm_redactor)
        .expect("attach AIFM to standalone GatewayState");
        let router = gateway_router(gw_state.clone());

        Self {
            _root: root,
            state_dir,
            watched_policy_file,
            tenant_id,
            installation_id,
            project_id,
            admin_principal_id,
            read_token,
            admin_token,
            operator_token,
            mediator_token,
            read_token_file,
            admin_token_file,
            operator_token_file,
            _mediator_token_file: mediator_token_file,
            pki,
            k8s,
            clock,
            aifm_service,
            gw_state,
            router,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(tok) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req_body = match body {
            Some(v) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed)
    }

    #[allow(clippy::too_many_arguments)]
    fn mission_request(
        &self,
        operation_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        policy_digest: &str,
        expected_policy_generation: u64,
        profile: &str,
        expires_at: i64,
    ) -> MissionOperationRequestV1 {
        MissionOperationRequestV1 {
            schema_version: MISSION_OPERATION_REQUEST_V1.into(),
            operation_id,
            mission: MissionAssignmentV1 {
                mission_id,
                tenant_id: self.tenant_id,
                project_id: self.project_id,
                run_id: Uuid::parse_str("00000003-abcd-4abc-8123-000000000001").unwrap(),
                attempt_id,
                generation: 1,
                workflow: "abc".into(),
                revision: 7,
                installation_id: self.installation_id,
                policy_digest: policy_digest.into(),
                image_digest: IMAGE_DIGEST.into(),
                expires_at,
                data_workspace_id: None,
                data_workspace_slug: None,
            },
            workflow_digest: ABC_V7_SHA256.into(),
            expected_policy_generation,
            profile: profile.into(),
            source_commit: SOURCE_COMMIT.into(),
        }
    }

    async fn observe_policy(&self) -> PolicyObservationV1 {
        let (status, val) = self
            .call(
                Method::GET,
                &format!(
                    "/api/v1/installations/{}/policy-observation",
                    self.installation_id
                ),
                Some(&self.read_token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_value(val).unwrap()
    }
}

// ---------------------------------------------------------------------------
// Acceptance Matrix Tests (Mode 1 + Rows 1..=11)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn case_01_mode1_standalone_non_interference() {
    let dir = canonical_private_tempdir("aifm023-mode1-");
    let db_path = dir.path().join("standalone.sqlite");
    let store = Arc::new(Store::open(&db_path, Redactor::new(vec![]), 1000).expect("open Store"));
    let state = GatewayState::new(
        Arc::clone(&store),
        "standalone-runner-token-0000000000001".into(),
        "standalone-viewer-token-0000000000001".into(),
        Policy::default(),
        None,
        Redactor::new(vec![]),
    );
    let router = gateway_router(state);

    // 1. Existing /healthz works unchanged.
    let health = router
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // 2. Existing /api/v1/decide works identically through LivePolicyHandle.
    let decide_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/decide")
        .header(
            header::AUTHORIZATION,
            "Bearer standalone-runner-token-0000000000001",
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "request_id": Uuid::new_v4().to_string(),
                "profile": "strict",
                "command": { "argv": ["/usr/bin/id"], "cwd": "/workspace" }
            }))
            .unwrap(),
        ))
        .unwrap();
    let decide_resp = router.clone().oneshot(decide_req).await.unwrap();
    assert_eq!(decide_resp.status(), StatusCode::OK);

    // Both routers close AIFM by default. The owned router also closes GuardPort.
    let (owned_state, owned_db_path) =
        build_owned_sources_gateway_state(dir.path(), Policy::default());
    let owned_router = gateway_router(owned_state);
    let inst = Uuid::new_v4();
    let op = Uuid::new_v4();
    let aifm_uris = [
        format!("/api/v1/installations/{inst}/policy-observation"),
        format!("/api/v1/installations/{inst}/policy-revisions/7"),
        format!("/api/v1/installations/{inst}/policy-activations"),
        format!("/api/v1/installations/{inst}/policy-activations/{op}"),
        format!("/api/v1/installations/{inst}/mission-operations"),
        format!("/api/v1/installations/{inst}/mission-operations/{op}"),
        format!("/api/v1/installations/{inst}/missions/{op}/admission"),
        format!("/api/v1/installations/{inst}/mission-operations/{op}/cancel"),
        format!("/api/v1/installations/{inst}/mission-operations/{op}/remove"),
    ];
    let guard_uris = [
        "/v1/health",
        "/v1/capabilities",
        "/v1/evaluate",
        "/v1/revocations",
        "/v1/revocations/synthetic",
        "/v1/policy/summary",
        "/v1/audit/eval:synthetic",
    ];
    let all_methods = [
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
        Method::HEAD,
    ];
    for (router_label, candidate_router, extra_routes) in [
        ("legacy", &router, &[][..]),
        ("owned_sources", &owned_router, guard_uris.as_slice()),
    ] {
        for uri in aifm_uris
            .iter()
            .map(String::as_str)
            .chain(extra_routes.iter().copied())
        {
            for method in &all_methods {
                let body_polls = Arc::new(AtomicUsize::new(0));
                let observed = Arc::clone(&body_polls);
                let body = Body::from_stream(futures_util::stream::once(async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, std::io::Error>("{}")
                }));
                let resp = candidate_router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method.clone())
                            .uri(uri)
                            .body(body)
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::NOT_FOUND,
                    "Mode 1 ({router_label}) must close {method} {uri} with opaque 404"
                );
                assert!(
                    resp.headers().get(header::ALLOW).is_none(),
                    "Mode 1 ({router_label}) 404 for {method} {uri} must not leak Allow header"
                );
                assert_eq!(
                    resp.headers()
                        .get(header::CACHE_CONTROL)
                        .and_then(|v| v.to_str().ok()),
                    Some("no-store"),
                    "Mode 1 ({router_label}) 404 must retain security headers"
                );
                assert_eq!(
                    body_polls.load(Ordering::SeqCst),
                    0,
                    "Mode 1 ({router_label}) read the body of {method} {uri}"
                );
                let content = resp.into_body().collect().await.unwrap().to_bytes();
                assert!(
                    content.is_empty(),
                    "Mode 1 returned content for {method} {uri}"
                );
            }
        }
    }

    // 4. Store15/16 schema is 100% untouched (zero AIFM tables present) in both Mode 1 DBs.
    for candidate_db in [&db_path, &owned_db_path] {
        let conn = rusqlite::Connection::open(candidate_db).unwrap();
        let aifm_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND (name LIKE 'aifm%' OR name IN ('policy_revisions','policy_activations','mission_operations','mission_admissions'))",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(aifm_tables, 0, "Store15/16 must remain untouched in Mode 1");
    }
}

#[tokio::test]
async fn owned_disabled_machine_namespaces_keep_browser_responses_opaque() {
    let dir = canonical_private_tempdir("mode1-browser-");
    let (state, _) = build_owned_sources_gateway_state(dir.path(), Policy::default());
    let disabled = gateway_router(state.clone());
    let active_guard = gateway_router(
        state
            .with_guard_v1(agentsandbox::guard_v1::policy::GuardV1Config {
                path_prefix: Some("/api/v1/installations/interop".into()),
                ..Default::default()
            })
            .unwrap(),
    );
    for (router, path, expected) in [
        (&disabled, "/v1", StatusCode::NOT_FOUND),
        (&disabled, "/v1/health", StatusCode::NOT_FOUND),
        (&disabled, "/api/v1/installations", StatusCode::NOT_FOUND),
        (
            &disabled,
            "/api/v1/installations/sample/policy-observation",
            StatusCode::NOT_FOUND,
        ),
        (&disabled, "/v10/health", StatusCode::FORBIDDEN),
        (
            &disabled,
            "/api/v1/installations-extra",
            StatusCode::FORBIDDEN,
        ),
        (&disabled, "/healthz", StatusCode::FORBIDDEN),
        (&active_guard, "/v1/health", StatusCode::FORBIDDEN),
        (
            &active_guard,
            "/api/v1/installations/interop/v1/health",
            StatusCode::FORBIDDEN,
        ),
    ] {
        for (header, value) in [
            ("origin", "https://dashboard.example.test"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header, value)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{header} on {path}");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if expected == StatusCode::NOT_FOUND {
                assert!(response.headers().get(header::ALLOW).is_none());
                assert!(
                    response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty()
                );
            }
        }
    }
}

#[tokio::test]
async fn case_02_policy_drift_divergence_stale_cas_and_restart() {
    let h = TestHarness::new(4, true).await;
    let initial_obs = h.observe_policy().await;
    assert_eq!(initial_obs.policy_generation, 1);
    assert_eq!(initial_obs.revision, 1);
    assert!(initial_obs.fresh);
    assert!(!initial_obs.replica_divergent);

    // 1. Policy drift on disk blocks mission creation with 503 POLICY_DIVERGENT.
    private_write(&h.watched_policy_file, READINESS_POLICY_JSON.as_bytes());
    let drifted_obs = h.observe_policy().await;
    assert!(drifted_obs.replica_divergent);

    let req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &initial_obs.content_sha256,
        1,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (status, err) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err["code"], "POLICY_DIVERGENT");
    assert_eq!(h.k8s.job_create_calls(), 0);

    // 2. PUT /policy-revisions/7 (exact readiness policy SHA-256), replay & privilege ceiling check.
    assert_eq!(
        canonical_policy_sha256(READINESS_POLICY_JSON.as_bytes()),
        READINESS_POLICY_SHA256
    );
    let bad_policy = json!({
        "allowed_argv": [["/bin/sh", "-c", "id"]],
        "denied_executables": ["sudo", "su", "docker", "podman", "nsenter", "unshare", "mount", "umount"]
    });
    let bad_bytes = serde_json::to_vec(&bad_policy).unwrap();
    let bad_put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 6,
        content_base64: base64::engine::general_purpose::STANDARD.encode(&bad_bytes),
        content_sha256: canonical_policy_sha256(&bad_bytes),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_bad, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/6",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&bad_put).unwrap()),
        )
        .await;
    assert_eq!(st_bad, StatusCode::FORBIDDEN);

    let put_op = Uuid::new_v4();
    let put_req = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: put_op,
        revision: 7,
        content_base64: base64::engine::general_purpose::STANDARD
            .encode(READINESS_POLICY_JSON.as_bytes()),
        content_sha256: READINESS_POLICY_SHA256.into(),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_put, put_val) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put_req).unwrap()),
        )
        .await;
    assert_eq!(st_put, StatusCode::CREATED);
    let put_obs: PolicyRevisionObservationV1 = serde_json::from_value(put_val).unwrap();
    assert_eq!(put_obs.state, "stored");
    assert_eq!(put_obs.content_sha256, READINESS_POLICY_SHA256);

    // Idempotent PUT replay (same or fresh operation_id with identical SHA-256) returns 200 OK
    // with replayed=true (11-016); divergent content SHA-256 on same revision returns 409.
    let (st_replay, replay_val) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put_req).unwrap()),
        )
        .await;
    assert_eq!(st_replay, StatusCode::OK);
    let replay_obs: PolicyRevisionObservationV1 = serde_json::from_value(replay_val).unwrap();
    assert!(replay_obs.replayed);

    let mut fresh_op_same_sha = put_req.clone();
    fresh_op_same_sha.operation_id = Uuid::new_v4();
    let (st_same_sha, same_sha_val) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&fresh_op_same_sha).unwrap()),
        )
        .await;
    assert_eq!(st_same_sha, StatusCode::OK);
    let same_sha_obs: PolicyRevisionObservationV1 = serde_json::from_value(same_sha_val).unwrap();
    assert!(same_sha_obs.replayed);

    let alt_policy_bytes = serde_json::to_vec(&Policy::default_aifm()).unwrap();
    let mut div_put = put_req.clone();
    div_put.operation_id = Uuid::new_v4();
    div_put.content_base64 = base64::engine::general_purpose::STANDARD.encode(&alt_policy_bytes);
    div_put.content_sha256 = canonical_policy_sha256(&alt_policy_bytes);
    let (st_div, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&div_put).unwrap()),
        )
        .await;
    assert_eq!(st_div, StatusCode::CONFLICT);

    // 3. POST /policy-activations CAS check: wrong expected_generation -> 409; right -> converges!
    let bad_act = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 99,
        administrator_id: h.admin_principal_id,
    };
    let (st_cas_fail, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&bad_act).unwrap()),
        )
        .await;
    assert_eq!(st_cas_fail, StatusCode::CONFLICT);

    let act_op = Uuid::new_v4();
    let act_req = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: act_op,
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    let (st_act, act_val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act_req).unwrap()),
        )
        .await;
    assert_eq!(st_act, StatusCode::OK);
    let act_obs: PolicyActivationObservationV1 = serde_json::from_value(act_val).unwrap();
    assert_eq!(act_obs.policy_generation, 2);
    assert_eq!(act_obs.revision, 7);

    // GET /policy-activations/{operation_id} readback
    let (st_act_get, _) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/policy-activations/{act_op}",
                h.installation_id
            ),
            Some(&h.admin_token),
            None,
        )
        .await;
    assert_eq!(st_act_get, StatusCode::OK);

    let converged = h.observe_policy().await;
    assert_eq!(converged.policy_generation, 2);
    assert_eq!(converged.revision, 7);
    assert_eq!(converged.content_sha256, READINESS_POLICY_SHA256);
    assert!(converged.fresh);
    assert!(!converged.replica_divergent);

    // 4. Stale observation blocks mission creation with 503 POLICY_DIVERGENT
    //    genuinely without any test backdoor (11-012): advancing the clock past
    //    the 30s freshness window makes POST /mission-operations fail closed
    //    until an explicit GET /policy-observation re-verifies against SQLite.
    h.clock.advance(120); // exceeds 30s freshness window
    let stale_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        READINESS_POLICY_SHA256,
        2,
        "bootstrap-abc-v1",
        h.clock.get() + 600,
    );
    let (st_stale, err_stale) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&stale_req).unwrap()),
        )
        .await;
    assert_eq!(st_stale, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_stale["code"], "POLICY_DIVERGENT");
    assert_eq!(h.k8s.job_create_calls(), 0);

    // Explicit policy observation re-verifies against durable SQLite and restores freshness.
    let refreshed = h.observe_policy().await;
    assert!(refreshed.fresh);
    assert!(!refreshed.replica_divergent);

    // 5. Replica divergence: second store handle activates rev 8 -> gen 3 in SQLite;
    //    replica 1 immediately detects divergence, exposes durable_policy_generation (11-001),
    //    and blocks mission creation.
    let replica2_store = AifmStore::open(
        &h.state_dir,
        h.installation_id,
        h.tenant_id,
        READINESS_POLICY_JSON,
        READINESS_POLICY_SHA256,
        "api",
        h.clock.get(),
        Redactor::new(vec![]),
    )
    .unwrap();
    let rev8_policy = Policy::default_aifm();
    let rev8_bytes = serde_json::to_vec(&rev8_policy).unwrap();
    let rev8_sha = canonical_policy_sha256(&rev8_bytes);
    let rev8_put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 8,
        content_base64: base64::engine::general_purpose::STANDARD.encode(&rev8_bytes),
        content_sha256: rev8_sha.clone(),
        profile: "bootstrap-abc-v1".into(),
        administrator_id: h.admin_principal_id,
    };
    replica2_store
        .put_policy_revision(
            h.installation_id,
            h.tenant_id,
            "replica-2",
            &rev8_put,
            std::str::from_utf8(&rev8_bytes).unwrap(),
            h.clock.get(),
        )
        .unwrap();
    replica2_store
        .activate_policy(
            h.installation_id,
            h.tenant_id,
            "replica-2",
            Uuid::new_v4(),
            &PolicyActivationRequestV1 {
                schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
                operation_id: Uuid::new_v4(),
                revision: 8,
                content_sha256: rev8_sha.clone(),
                expected_generation: 2,
                administrator_id: h.admin_principal_id,
            },
            h.clock.get(),
        )
        .unwrap();

    let div_obs = h.observe_policy().await;
    assert!(div_obs.replica_divergent);
    assert_eq!(div_obs.policy_generation, 2);
    assert_eq!(div_obs.durable_policy_generation, Some(3));
    let (st_div_mission, err_div_mission) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&stale_req).unwrap()),
        )
        .await;
    assert_eq!(st_div_mission, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_div_mission["code"], "POLICY_DIVERGENT");

    // 6. Restart reconciles durable API policy generation (gen 3, rev 8) cleanly
    //    even though --policy seed file on disk differs (11-017).
    let (restarted_service, restarted_live, _) = AifmService::new(
        &h.state_dir,
        AifmServiceRuntimeOptions {
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            max_active_missions: 4,
            policy_freshness_window_seconds: 30,
            watched_policy_file: Some(h.watched_policy_file.clone()),
            worker_service_account: WORKER_SA.into(),
            workload_issuer: WORKLOAD_ISSUER.into(),
            projected_token_audience: PROJECTED_AUDIENCE.into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: None,
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        },
        &[AifmMachineCredentialConfig {
            credential_id: "cred-read".into(),
            principal_id: Uuid::new_v4(),
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            role: AifmMachineRole::Read,
            token_file: h.read_token_file.clone(),
            mtls_allowed_identities: Vec::new(),
        }],
        Policy::default_aifm(),
        &serde_json::to_vec(&Policy::default_aifm()).unwrap(),
        h.k8s.backend(&h.pki),
        Arc::clone(&h.clock) as Arc<dyn AifmClock>,
        &Redactor::new(vec![]),
    )
    .expect("restart AifmService");
    assert_eq!(restarted_live.load().generation, 3);
    assert_eq!(restarted_live.load().revision, "8");
    assert_eq!(restarted_live.load().content_sha256, rev8_sha);
    assert!(!restarted_live.is_replica_divergent());
    assert!(restarted_service.store().verify_audit_chain().unwrap() >= 4);
}

#[tokio::test]
async fn case_03_auth_rbac_tenant_isolation_and_quota() {
    let h = TestHarness::new(1, true).await;
    let pol = h.observe_policy().await;
    let op1 = Uuid::new_v4();
    let req1 = h.mission_request(
        op1,
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );

    // 1. Missing, invalid, and duplicate Authorization headers -> 401 UNAUTHORIZED.
    let (st_no_auth, err_no_auth) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/policy-observation",
                h.installation_id
            ),
            None,
            None,
        )
        .await;
    assert_eq!(st_no_auth, StatusCode::UNAUTHORIZED);
    assert_eq!(err_no_auth["code"], "UNAUTHORIZED");

    let dup_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/installations/{}/policy-observation",
            h.installation_id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {}", h.read_token))
        .header(header::AUTHORIZATION, format!("Bearer {}", h.read_token))
        .body(Body::empty())
        .unwrap();
    let dup_resp = h.router.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(dup_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Wrong role: Read and PolicyAdmin cannot create missions; MissionOperator cannot write policy.
    for tok in [&h.read_token, &h.admin_token] {
        let (st, err) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations",
                    h.installation_id
                ),
                Some(tok),
                Some(serde_json::to_value(&req1).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(err["code"], "FORBIDDEN");
    }

    let (st_op_pol, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(json!({})),
        )
        .await;
    assert_eq!(st_op_pol, StatusCode::FORBIDDEN);

    // 3. Foreign installation_id -> 403 FORBIDDEN; unknown operation_id -> 404 opaque.
    let foreign_inst = Uuid::new_v4();
    let (st_foreign, _) = h
        .call(
            Method::GET,
            &format!("/api/v1/installations/{foreign_inst}/policy-observation"),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_foreign, StatusCode::FORBIDDEN);

    let (st_unknown, err_unknown) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{}",
                h.installation_id,
                Uuid::new_v4()
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_unknown, StatusCode::NOT_FOUND);
    assert_eq!(err_unknown["code"], "NOT_FOUND");
    assert_eq!(h.k8s.job_create_calls(), 0);

    // 4. Quota limit = 1: first mission succeeds, second mission returns 429 QUOTA_EXCEEDED with ZERO extra Jobs.
    let (st1, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::ACCEPTED);
    assert_eq!(h.k8s.job_create_calls(), 1);

    let req2 = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (st2, err2) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2).unwrap()),
        )
        .await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err2["code"], "QUOTA_EXCEEDED");
    assert_eq!(err2["retryable"], true);
    assert_eq!(h.k8s.job_create_calls(), 1);
    assert!(h.aifm_service.store().verify_audit_chain().unwrap() >= 3);
}

#[tokio::test]
async fn case_04_idempotent_submit_divergent_conflict_and_manifest_hardening() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );

    let (st1, val1) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val1).unwrap();
    assert_eq!(h.k8s.job_create_calls(), 1);

    // Inspect rendered Kubernetes Job manifest for strict confinement & token isolation.
    let job_name = deterministic_job_name(mission_id, attempt_id, 1);
    let manifest = h.k8s.get_job_manifest(&job_name).expect("Job created");
    assert_eq!(manifest["spec"]["parallelism"], 1);
    assert_eq!(manifest["spec"]["completions"], 1);
    assert_eq!(manifest["spec"]["backoffLimit"], 0);
    let pod_spec = &manifest["spec"]["template"]["spec"];
    assert_eq!(pod_spec["restartPolicy"], "Never");
    assert_eq!(pod_spec["automountServiceAccountToken"], false);
    assert_eq!(pod_spec["enableServiceLinks"], false);
    assert_eq!(pod_spec["hostNetwork"], false);
    assert_eq!(pod_spec["hostPID"], false);
    assert_eq!(pod_spec["hostIPC"], false);
    assert_eq!(pod_spec["shareProcessNamespace"], false);
    // Projected SA token mounted ONLY in bootstrap initContainer (readOnly), NEVER in worker container!
    let bootstrap_mounts = pod_spec["initContainers"][0]["volumeMounts"]
        .as_array()
        .unwrap();
    assert!(
        bootstrap_mounts
            .iter()
            .any(|m| m["name"] == "identite-aifm" && m["readOnly"] == true)
    );
    let worker_mounts = pod_spec["containers"][0]["volumeMounts"]
        .as_array()
        .unwrap();
    assert!(!worker_mounts.iter().any(|m| m["name"] == "identite-aifm"));
    assert_eq!(
        pod_spec["containers"][0]["securityContext"]["allowPrivilegeEscalation"],
        false
    );
    assert_eq!(
        pod_spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
        true
    );
    // 11-011: Mission ID, attempt ID, and operation ID injected as explicit worker env vars.
    let worker_env = pod_spec["containers"][0]["env"].as_array().unwrap();
    assert!(
        worker_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_MISSION_ID" && e["value"] == mission_id.to_string() })
    );
    assert!(
        worker_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_ATTEMPT_ID" && e["value"] == attempt_id.to_string() })
    );
    assert!(
        worker_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_OPERATION_ID" && e["value"] == op_id.to_string() })
    );

    // Exact replay -> 200 OK, same admission_id & job_uid, STILL 1 Job created.
    let (st2, val2) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    let obs2: MissionObservationV1 = serde_json::from_value(val2).unwrap();
    assert_eq!(obs2.admission_id, obs1.admission_id);
    assert_eq!(obs2.job_uid, obs1.job_uid);
    assert_eq!(h.k8s.job_create_calls(), 1);

    // Divergent payload with same operation_id -> 409 CONFLICT, ZERO extra Jobs.
    let mut divergent = req.clone();
    divergent.source_commit = "dddddddddddddddddddddddddddddddddddddddd".into();
    let (st3, err3) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&divergent).unwrap()),
        )
        .await;
    assert_eq!(st3, StatusCode::CONFLICT);
    assert_eq!(err3["code"], "CONFLICT");
    assert_eq!(h.k8s.job_create_calls(), 1);
}

#[tokio::test]
async fn case_05_lost_create_response_reconciliation() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    h.k8s.state.lock().unwrap().drop_next_create_response = true;

    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );

    // K8s creates the Job then drops the HTTP response -> Gateway returns 503 retryable.
    let (st1, err1) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err1["retryable"], true);
    assert_eq!(h.k8s.job_create_calls(), 1);

    // Replay same operation_id reconciles existing Job by deterministic name & UID without creating a 2nd Job!
    let (st2, val2) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    let obs2: MissionObservationV1 = serde_json::from_value(val2).unwrap();
    assert!(obs2.job_uid.is_some());
    assert_eq!(
        h.k8s.job_create_calls(),
        1,
        "lost CREATE replay must reconcile existing Job without a second CREATE"
    );
}

#[tokio::test]
async fn case_06_pod_pending_observed_and_replacement_zero_double_holder() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let c12 = MockC12Server::start(
        &h.pki,
        Arc::clone(&h.clock),
        h.router.clone(),
        h.read_token.clone(),
        h.installation_id,
    )
    .await;
    let abc_v7_bytes = base64::engine::general_purpose::STANDARD
        .decode(ABC_V7_CONTENT_BASE64)
        .unwrap();
    c12.publish_workflow("abc", 7, abc_v7_bytes, &h.admin_principal_id.to_string());

    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    c12.assign_mission(req.mission.clone());

    let (st_sub, val_sub) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st_sub, StatusCode::ACCEPTED);
    let obs_pending: MissionObservationV1 = serde_json::from_value(val_sub).unwrap();
    let job_uid = obs_pending.job_uid.clone().expect("job_uid");
    assert!(obs_pending.pod_uid.is_none());
    assert!(!obs_pending.accepted);

    // Add a DECOY Pod with matching job-name label but DIFFERENT ownerReferences.uid:
    // AI Guard MUST ignore it (never trusting labels alone)!
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-decoy", obs_pending.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs_pending.job_name.clone(),
        owner_job_uid: Uuid::new_v4().to_string(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:00Z".into()),
    });

    // Issue mTLS certs & tokens for Pod 1 and Pod 2 (same ServiceAccount!).
    let pod1_uid = Uuid::new_v4().to_string();
    let pod2_uid = Uuid::new_v4().to_string();
    let pod1_cert = h.pki.issue_client_cert("pod-1", true).await;
    let pod2_cert = h.pki.issue_client_cert("pod-2", true).await;
    let pod1_tok = "projected-sa-token-pod-1";
    let pod2_tok = "projected-sa-token-pod-2";
    let subject = format!("system:serviceaccount:{K8S_NAMESPACE}:{WORKER_SA}");
    for (uid, cert, tok) in [
        (&pod1_uid, &pod1_cert, pod1_tok),
        (&pod2_uid, &pod2_cert, pod2_tok),
    ] {
        c12.enroll_pod(
            &cert.sha256,
            EnrolledPodCert {
                pod_uid: uid.clone(),
                issuer: WORKLOAD_ISSUER.into(),
                subject: subject.clone(),
                tenant_id: h.tenant_id,
                installation_id: h.installation_id,
                expires_at: BASE_NOW + 3600,
            },
            tok,
            MockTokenInfo {
                pod_uid: uid.clone(),
                issuer: WORKLOAD_ISSUER.into(),
                audience: PROJECTED_AUDIENCE.into(),
                subject: subject.clone(),
                expires_at: BASE_NOW + 3600,
            },
        );
    }

    // While pending (only decoy pod exists), C12 fetch MUST return 403 MISSION_NOT_ADMITTED.
    let pod1_client = c12.client_for(&h.pki, &pod1_cert);
    let fetch_body = json!({
        "schema_version": "aifm.worker-mission-request.v1",
        "mission_id": mission_id,
        "attempt_id": attempt_id
    });
    let pending_fetch = pod1_client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth(pod1_tok)
        .json(&fetch_body)
        .send()
        .await
        .unwrap();
    assert_eq!(pending_fetch.status(), StatusCode::FORBIDDEN);

    // Real owned Pod 1 appears -> Guard binds pod1_uid & accepts; C12 fetch succeeds (200 OK).
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod1", obs_pending.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod1_uid.clone(),
        owner_job_name: obs_pending.job_name.clone(),
        owner_job_uid: job_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });
    // Advance past the 2-second K8s read cache TTL (11-004).
    h.clock.advance(3);
    let ok_fetch = pod1_client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth(pod1_tok)
        .json(&fetch_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_fetch.status(), StatusCode::OK);

    // Pod 2 replaces/joins under the SAME Job UID & SAME ServiceAccount!
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod2", obs_pending.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod2_uid.clone(),
        owner_job_name: obs_pending.job_name.clone(),
        owner_job_uid: job_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:02Z".into()),
    });
    h.clock.advance(3);

    // Guard flags pod_replacement_detected and revokes admission immediately.
    let (st_adm, adm_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/missions/{mission_id}/admission",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_adm, StatusCode::OK);
    let adm: MissionAdmissionViewV1 = serde_json::from_value(adm_val).unwrap();
    assert_eq!(adm.schema_version, MISSION_ADMISSION_V1);
    assert!(!adm.accepted);
    assert!(adm.pod_replacement_detected);
    assert_eq!(
        adm.revocation_reason.as_deref(),
        Some("pod_replacement_detected")
    );

    // Old Pod 1 is IMMEDIATELY rejected by C12 on fetch, acknowledge, AND acknowledgement!
    for (suffix, body) in [
        ("/internal/v1/worker-missions/fetch", fetch_body.clone()),
        (
            "/internal/v1/worker-missions/acknowledge",
            json!({
                "schema_version": "aifm.worker-acknowledgement-request.v1",
                "mission_id": mission_id,
                "attempt_id": attempt_id,
                "acknowledgement_id": Uuid::new_v4(),
                "report": {}
            }),
        ),
        (
            "/internal/v1/worker-missions/acknowledgement",
            json!({
                "schema_version": "aifm.worker-acknowledgement-read.v1",
                "mission_id": mission_id,
                "attempt_id": attempt_id
            }),
        ),
    ] {
        let resp = pod1_client
            .post(format!("{}{suffix}", c12.endpoint))
            .bearer_auth(pod1_tok)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let err_json: Value = resp.json().await.unwrap();
        assert_eq!(err_json["code"], "MISSION_NOT_ADMITTED");
    }

    // Replacement Pod 2 is ALSO rejected (zero double-holder!).
    let pod2_client = c12.client_for(&h.pki, &pod2_cert);
    let pod2_fetch = pod2_client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth(pod2_tok)
        .json(&fetch_body)
        .send()
        .await
        .unwrap();
    assert_eq!(pod2_fetch.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn case_07_invalid_tls_token_audience_issuer_expired_and_revoked() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let c12 = MockC12Server::start(
        &h.pki,
        Arc::clone(&h.clock),
        h.router.clone(),
        h.read_token.clone(),
        h.installation_id,
    )
    .await;
    let abc_v7_bytes = base64::engine::general_purpose::STANDARD
        .decode(ABC_V7_CONTENT_BASE64)
        .unwrap();
    c12.publish_workflow("abc", 7, abc_v7_bytes, &h.admin_principal_id.to_string());

    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 60,
    );
    c12.assign_mission(req.mission.clone());

    let (_, val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();
    let pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-p1", obs.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod_uid.clone(),
        owner_job_name: obs.job_name.clone(),
        owner_job_uid: obs.job_uid.clone().unwrap(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });

    let valid_cert = h.pki.issue_client_cert("valid-pod", true).await;
    let rogue_cert = h.pki.issue_client_cert("rogue-pod", false).await;
    let subject = format!("system:serviceaccount:{K8S_NAMESPACE}:{WORKER_SA}");
    c12.enroll_pod(
        &valid_cert.sha256,
        EnrolledPodCert {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            subject: subject.clone(),
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            expires_at: BASE_NOW + 3600,
        },
        "good-token",
        MockTokenInfo {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            audience: PROJECTED_AUDIENCE.into(),
            subject: subject.clone(),
            expires_at: BASE_NOW + 3600,
        },
    );
    // Register bad-audience, bad-issuer, and expired tokens.
    {
        let mut st = c12.state.lock().unwrap();
        st.valid_tokens.insert(
            "wrong-aud-token".into(),
            MockTokenInfo {
                pod_uid: pod_uid.clone(),
                issuer: WORKLOAD_ISSUER.into(),
                audience: "wrong-audience".into(),
                subject: subject.clone(),
                expires_at: BASE_NOW + 3600,
            },
        );
        st.valid_tokens.insert(
            "wrong-iss-token".into(),
            MockTokenInfo {
                pod_uid: pod_uid.clone(),
                issuer: "https://rogue.issuer.invalid".into(),
                audience: PROJECTED_AUDIENCE.into(),
                subject: subject.clone(),
                expires_at: BASE_NOW + 3600,
            },
        );
        st.valid_tokens.insert(
            "expired-token".into(),
            MockTokenInfo {
                pod_uid: pod_uid.clone(),
                issuer: WORKLOAD_ISSUER.into(),
                audience: PROJECTED_AUDIENCE.into(),
                subject: subject.clone(),
                expires_at: BASE_NOW - 1,
            },
        );
    }

    let fetch_body = json!({
        "schema_version": "aifm.worker-mission-request.v1",
        "mission_id": mission_id,
        "attempt_id": attempt_id
    });
    let daemon = MockUnleashDaemon::new();

    // 1. Rogue mTLS client cert fails TLS handshake before HTTP.
    let rogue_client = c12.client_for(&h.pki, &rogue_cert);
    let tls_err = rogue_client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth("good-token")
        .json(&fetch_body)
        .send()
        .await;
    assert!(tls_err.is_err(), "untrusted mTLS client cert must fail TLS");

    // 2. Wrong token / wrong audience / wrong issuer / expired token -> 403, zero workflow bytes.
    let valid_client = c12.client_for(&h.pki, &valid_cert);
    for bad_tok in [
        "unknown-token",
        "wrong-aud-token",
        "wrong-iss-token",
        "expired-token",
    ] {
        let resp = valid_client
            .post(format!(
                "{}/internal/v1/worker-missions/fetch",
                c12.endpoint
            ))
            .bearer_auth(bad_tok)
            .json(&fetch_body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let text = resp.text().await.unwrap();
        assert!(!text.contains("content_base64"));
    }

    // 3. Expired mission -> Guard rejects admission & C12 returns 403, zero workflow bytes.
    h.clock.advance(120);
    let exp_resp = valid_client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth("good-token")
        .json(&fetch_body)
        .send()
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn case_08_abc7_stable_after_abc8_and_unleash_local_version_1() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let c12 = MockC12Server::start(
        &h.pki,
        Arc::clone(&h.clock),
        h.router.clone(),
        h.read_token.clone(),
        h.installation_id,
    )
    .await;

    let abc_v7_bytes = base64::engine::general_purpose::STANDARD
        .decode(ABC_V7_CONTENT_BASE64)
        .unwrap();
    assert_eq!(abc_v7_bytes.len(), 681);
    assert_eq!(
        format!("sha256:{}", hex::encode(Sha256::digest(&abc_v7_bytes))),
        ABC_V7_SHA256
    );
    c12.publish_workflow(
        "abc",
        7,
        abc_v7_bytes.clone(),
        &h.admin_principal_id.to_string(),
    );

    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    c12.assign_mission(req.mission.clone());

    // Publish abc@8 AFTER abc@7 was assigned!
    c12.publish_workflow(
        "abc",
        8,
        br#"{"workflow_id":"abc","version":1,"name":"newer-v8"}"#.to_vec(),
        &h.admin_principal_id.to_string(),
    );

    let (_, val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();
    let pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-worker", obs.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod_uid.clone(),
        owner_job_name: obs.job_name.clone(),
        owner_job_uid: obs.job_uid.clone().unwrap(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });

    let pod_cert = h.pki.issue_client_cert("abc7-pod", true).await;
    let subject = format!("system:serviceaccount:{K8S_NAMESPACE}:{WORKER_SA}");
    c12.enroll_pod(
        &pod_cert.sha256,
        EnrolledPodCert {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            subject: subject.clone(),
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            expires_at: BASE_NOW + 3600,
        },
        "abc7-pod-token",
        MockTokenInfo {
            pod_uid,
            issuer: WORKLOAD_ISSUER.into(),
            audience: PROJECTED_AUDIENCE.into(),
            subject,
            expires_at: BASE_NOW + 3600,
        },
    );

    let client = c12.client_for(&h.pki, &pod_cert);
    let fetch_resp = client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth("abc7-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-mission-request.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fetch_resp.status(), StatusCode::OK);
    let manifest_hdr = fetch_resp
        .headers()
        .get("x-aifm-manifest-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let manifest_bytes = fetch_resp.bytes().await.unwrap();
    assert_eq!(
        manifest_hdr,
        format!("sha256:{}", hex::encode(Sha256::digest(&manifest_bytes)))
    );
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["workflow"]["revision"], 7);
    assert_eq!(manifest["workflow"]["digest"], ABC_V7_SHA256);
    let fetched_bytes = base64::engine::general_purpose::STANDARD
        .decode(manifest["workflow"]["content_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(fetched_bytes, abc_v7_bytes);

    let daemon = MockUnleashDaemon::new();
    let readback = daemon.apply_and_publish(&fetched_bytes);
    assert_eq!(readback.local_version, 1);
    assert_eq!(readback.draft_digest, ABC_V7_SHA256);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 0);

    let ack_id = Uuid::new_v4();
    let report = daemon.build_ack_report(&req.mission, obs.admission_id, &readback);
    let ack_resp = client
        .post(format!(
            "{}/internal/v1/worker-missions/acknowledge",
            c12.endpoint
        ))
        .bearer_auth("abc7-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-acknowledgement-request.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id,
            "acknowledgement_id": ack_id,
            "report": report
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let ack_json: Value = ack_resp.json().await.unwrap();
    assert_eq!(ack_json["server_verified"]["assignment"]["revision"], 7);
    assert_eq!(ack_json["worker_report"]["version"], 1);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn case_09_lost_ack_conflicting_ack_and_emit_once_claim() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let c12 = MockC12Server::start(
        &h.pki,
        Arc::clone(&h.clock),
        h.router.clone(),
        h.read_token.clone(),
        h.installation_id,
    )
    .await;
    let abc_v7_bytes = base64::engine::general_purpose::STANDARD
        .decode(ABC_V7_CONTENT_BASE64)
        .unwrap();
    c12.publish_workflow(
        "abc",
        7,
        abc_v7_bytes.clone(),
        &h.admin_principal_id.to_string(),
    );

    let op_id = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let req = h.mission_request(
        op_id,
        mission_id,
        attempt_id,
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    c12.assign_mission(req.mission.clone());

    let (_, val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();
    let pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-ack-pod", obs.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod_uid.clone(),
        owner_job_name: obs.job_name.clone(),
        owner_job_uid: obs.job_uid.clone().unwrap(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });

    let pod_cert = h.pki.issue_client_cert("ack-pod", true).await;
    let subject = format!("system:serviceaccount:{K8S_NAMESPACE}:{WORKER_SA}");
    c12.enroll_pod(
        &pod_cert.sha256,
        EnrolledPodCert {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            subject: subject.clone(),
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            expires_at: BASE_NOW + 3600,
        },
        "ack-pod-token",
        MockTokenInfo {
            pod_uid,
            issuer: WORKLOAD_ISSUER.into(),
            audience: PROJECTED_AUDIENCE.into(),
            subject,
            expires_at: BASE_NOW + 3600,
        },
    );

    let client = c12.client_for(&h.pki, &pod_cert);
    let daemon = MockUnleashDaemon::new();
    let readback = daemon.apply_and_publish(&abc_v7_bytes);
    let ack_id = Uuid::new_v4();
    let report = daemon.build_ack_report(&req.mission, obs.admission_id, &readback);
    let ack_resp = client
        .post(format!(
            "{}/internal/v1/worker-missions/acknowledge",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-acknowledgement-request.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id,
            "acknowledgement_id": ack_id,
            "report": report
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let orig_ack_bytes = ack_resp.bytes().await.unwrap().to_vec();
    let orig_ack_json: Value = serde_json::from_slice(&orig_ack_bytes).unwrap();
    let recorded_at = orig_ack_json["recorded_at"].as_i64().unwrap();

    h.clock.advance(5);
    let readback_resp = client
        .post(format!(
            "{}/internal/v1/worker-missions/acknowledgement",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-acknowledgement-read.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(readback_resp.status(), StatusCode::OK);
    let reread_bytes = readback_resp.bytes().await.unwrap().to_vec();
    assert_eq!(reread_bytes, orig_ack_bytes);
    let reread_json: Value = serde_json::from_slice(&reread_bytes).unwrap();
    assert_eq!(reread_json["recorded_at"].as_i64().unwrap(), recorded_at);

    let conflict_ack = client
        .post(format!(
            "{}/internal/v1/worker-missions/acknowledge",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-acknowledgement-request.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id,
            "acknowledgement_id": Uuid::new_v4(),
            "report": report
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_ack.status(), StatusCode::CONFLICT);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 0);

    let claim_id = Uuid::new_v4();
    let claim_body = json!({
        "schema_version": "aifm.worker-start-claim-request.v1",
        "mission_id": mission_id,
        "attempt_id": attempt_id,
        "acknowledgement_id": ack_id,
        "claim_id": claim_id
    });
    let claim1: Value = client
        .post(format!(
            "{}/internal/v1/worker-missions/claim-start",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&claim_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(claim1["disposition"], "emit_once");
    daemon.emit_business_only_on_emit_once(claim1["disposition"].as_str().unwrap(), || {});
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 1);

    let claim2: Value = client
        .post(format!(
            "{}/internal/v1/worker-missions/claim-start",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&claim_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(claim2["disposition"], "already_consumed");
    daemon.emit_business_only_on_emit_once(claim2["disposition"].as_str().unwrap(), || {});
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 1);

    let claim_conflict = client
        .post(format!(
            "{}/internal/v1/worker-missions/claim-start",
            c12.endpoint
        ))
        .bearer_auth("ack-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-start-claim-request.v1",
            "mission_id": mission_id,
            "attempt_id": attempt_id,
            "acknowledgement_id": ack_id,
            "claim_id": Uuid::new_v4()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(claim_conflict.status(), StatusCode::CONFLICT);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn case_10_cancel_uid_precondition_conflict_and_confirmed_remove_quota_release() {
    let h = TestHarness::new(1, true).await;
    let pol = h.observe_policy().await;

    // Submit mission 1 (occupies the single quota slot).
    let op1 = Uuid::new_v4();
    let m1 = Uuid::new_v4();
    let req1 = h.mission_request(
        op1,
        m1,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (st, val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val).unwrap();
    let orig_job_uid = obs1.job_uid.clone().unwrap();

    // Attach a lingering owned Pod under orig_job_uid and simulate a recreated
    // Job in K8s with the SAME job_name and a DIFFERENT UID! Because an owned
    // Pod still lingers, POST /remove MUST return 409 CONFLICT, MUST NOT delete
    // the foreign Job, and MUST NOT release quota yet (see also reg_11_013 for
    // the 0-lingering-Pod recovery case).
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-lingering", obs1.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs1.job_name.clone(),
        owner_job_uid: orig_job_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });
    let recreated_uid = Uuid::new_v4().to_string();
    {
        let mut k8s_st = h.k8s.state.lock().unwrap();
        let entry = k8s_st.jobs.get_mut(&obs1.job_name).unwrap();
        entry.uid = recreated_uid.clone();
    }

    // POST /remove sends DELETE with preconditions.uid == orig_job_uid -> 409 CONFLICT;
    // recreated Job MUST NOT be deleted, and quota MUST NOT be released!
    let remove_conflict_req = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(orig_job_uid.clone()),
        pod_uid: None,
        reason: Some("cleanup_test".into()),
        data_workspace_id: None,
    };
    let (st_rm_conflict, err_rm_conflict) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&remove_conflict_req).unwrap()),
        )
        .await;
    assert_eq!(st_rm_conflict, StatusCode::CONFLICT);
    assert_eq!(err_rm_conflict["code"], "CONFLICT");
    assert!(
        h.k8s
            .state
            .lock()
            .unwrap()
            .delete_calls
            .contains(&(obs1.job_name.clone(), orig_job_uid.clone())),
        "DELETE must carry preconditions.uid == orig_job_uid"
    );
    assert_eq!(
        h.k8s
            .state
            .lock()
            .unwrap()
            .jobs
            .get(&obs1.job_name)
            .unwrap()
            .uid,
        recreated_uid,
        "recreated Job with different UID must NEVER be deleted"
    );
    // GET keeps operation open (not removed, quota still held!).
    let (_, after_conflict_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let after_conflict: MissionObservationV1 = serde_json::from_value(after_conflict_val).unwrap();
    assert_ne!(after_conflict.state, MissionOperationStateV1::Removed);
    assert!(!after_conflict.cleanup_confirmed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // Restore original UID, keep lingering Pod alive during delete so we prove quota waits for 0 remaining Pods!
    {
        let mut k8s_st = h.k8s.state.lock().unwrap();
        k8s_st.jobs.get_mut(&obs1.job_name).unwrap().uid = orig_job_uid.clone();
        k8s_st.delete_removes_pods = false;
    }

    // Cancel before remove -> revokes admission; remove issues DELETE with preconditions.uid.
    let cancel_req = MissionMutationRequestV1 {
        schema_version: MISSION_CANCEL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(orig_job_uid.clone()),
        pod_uid: None,
        reason: Some("operator_cancel".into()),
        data_workspace_id: None,
    };
    let (st_cancel, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/cancel",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel_req).unwrap()),
        )
        .await;
    assert_eq!(st_cancel, StatusCode::ACCEPTED);

    let remove_req2 = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(orig_job_uid.clone()),
        pod_uid: None,
        reason: Some("operator_remove".into()),
        data_workspace_id: None,
    };
    let (st_rm2, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&remove_req2).unwrap()),
        )
        .await;
    assert_eq!(st_rm2, StatusCode::ACCEPTED);

    // While owned Pod still lingers, cleanup is NOT confirmed and quota is STILL held (429 for mission 2).
    let (_, lingering_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let lingering: MissionObservationV1 = serde_json::from_value(lingering_val).unwrap();
    assert!(!lingering.cleanup_confirmed);
    assert!(!lingering.resources_absent);

    let req2 = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (st_m2_blocked, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2).unwrap()),
        )
        .await;
    assert_eq!(st_m2_blocked, StatusCode::TOO_MANY_REQUESTS);

    // Once owned Pods terminate and disappear -> GET confirms Removed + releases quota!
    h.k8s.clear_pods();
    h.clock.advance(3);
    let (_, removed_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let removed: MissionObservationV1 = serde_json::from_value(removed_val).unwrap();
    assert_eq!(removed.state, MissionOperationStateV1::Removed);
    assert!(removed.terminal);
    assert!(removed.resources_absent);
    assert!(removed.cleanup_confirmed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0
    );

    // Now mission 2 succeeds cleanly!
    let (st_m2_ok, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2).unwrap()),
        )
        .await;
    assert_eq!(st_m2_ok, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn case_11_j05_gvisor_qualification_failure_modes_and_nominal_format_lot_e2e() {
    // Start WITHOUT gVisor RuntimeClass installed.
    let h = TestHarness::new(4, false).await;
    let pol = h.observe_policy().await;

    // 1. Missing gVisor RuntimeClass for J05 -> 503 SANDBOX_NOT_QUALIFIED, ZERO Jobs created!
    let j05_blocked = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        BASE_NOW + 600,
    );
    let (st_no_rc, err_no_rc) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_blocked).unwrap()),
        )
        .await;
    assert_eq!(st_no_rc, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_no_rc["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(err_no_rc["retryable"], false);
    assert_eq!(h.k8s.job_create_calls(), 0);

    // Wrong handler ("runc" instead of "runsc") -> still 503 SANDBOX_NOT_QUALIFIED, ZERO Jobs!
    h.k8s.set_runtime_class("gvisor", "runc");
    let (st_bad_rc, err_bad_rc) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_blocked).unwrap()),
        )
        .await;
    assert_eq!(st_bad_rc, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_bad_rc["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(err_bad_rc["retryable"], false);
    assert_eq!(h.k8s.job_create_calls(), 0);

    // Install qualified gVisor RuntimeClass (`handler: "runsc"`).
    h.k8s.remove_runtime_class("gvisor");
    h.k8s.set_runtime_class("gvisor", "runsc");

    // 2. Distinct failure classifications: OOMKilled, Evicted, DeadlineExceeded.
    for (label, oom, evicted, deadline, expected_reason) in [
        ("oom", true, false, false, "oom_killed"),
        ("evicted", false, true, false, "evicted"),
        ("deadline", false, false, true, "deadline_exceeded"),
    ] {
        let op = Uuid::new_v4();
        let req = h.mission_request(
            op,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &pol.content_sha256,
            pol.policy_generation,
            "j05",
            BASE_NOW + 600,
        );
        let (st, val) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations",
                    h.installation_id
                ),
                Some(&h.operator_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::ACCEPTED, "submit {label}");
        let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();
        let job_uid = obs.job_uid.clone().unwrap();
        if deadline {
            let mut st = h.k8s.state.lock().unwrap();
            let job = st.jobs.get_mut(&obs.job_name).unwrap();
            job.active = 0;
            job.failed = 1;
            job.conditions.push(json!({
                "type": "Failed",
                "status": "True",
                "reason": "DeadlineExceeded"
            }));
        } else {
            h.k8s.add_pod(MockK8sPod {
                name: format!("{}-{label}", obs.job_name),
                namespace: K8S_NAMESPACE.into(),
                uid: Uuid::new_v4().to_string(),
                owner_job_name: obs.job_name.clone(),
                owner_job_uid: job_uid.clone(),
                owner_controller: true,
                service_account: WORKER_SA.into(),
                image: IMAGE_REF.into(),
                phase: "Failed".into(),
                reason: evicted.then(|| "Evicted".into()),
                oom_killed: oom,
                exit_code: Some(if oom { 137 } else { 1 }),
                started_at: Some("2026-12-03T06:00:01Z".into()),
            });
        }
        let (_, failed_val) = h
            .call(
                Method::GET,
                &format!(
                    "/api/v1/installations/{}/mission-operations/{op}",
                    h.installation_id
                ),
                Some(&h.read_token),
                None,
            )
            .await;
        let failed: MissionObservationV1 = serde_json::from_value(failed_val).unwrap();
        assert_eq!(failed.state, MissionOperationStateV1::Failed, "{label}");
        assert!(failed.terminal);
        assert_eq!(
            failed.terminal_reason.as_deref(),
            Some(expected_reason),
            "{label}"
        );
        // Clean up so cluster is empty before nominal E2E run.
        let (st_rm, _) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations/{op}/remove",
                    h.installation_id
                ),
                Some(&h.operator_token),
                Some(
                    serde_json::to_value(MissionMutationRequestV1 {
                        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
                        request_id: Uuid::new_v4(),
                        expected_generation: 1,
                        job_uid: Some(job_uid),
                        pod_uid: failed.pod_uid.clone(),
                        reason: Some("cleanup_failed".into()),
                        data_workspace_id: None,
                    })
                    .unwrap(),
                ),
            )
            .await;
        assert_eq!(st_rm, StatusCode::ACCEPTED);
        let (_, rm_val) = h
            .call(
                Method::GET,
                &format!(
                    "/api/v1/installations/{}/mission-operations/{op}",
                    h.installation_id
                ),
                Some(&h.read_token),
                None,
            )
            .await;
        let rm_obs: MissionObservationV1 = serde_json::from_value(rm_val).unwrap();
        assert_eq!(rm_obs.state, MissionOperationStateV1::Removed);
    }

    // 3. Full nominal E2E: abc@7 + J05 `format_lot` (LOT07 fails 1/2 exit 1 -> diff LOT-07 passes 2/2 exit 0)!
    let c12 = MockC12Server::start(
        &h.pki,
        Arc::clone(&h.clock),
        h.router.clone(),
        h.read_token.clone(),
        h.installation_id,
    )
    .await;
    let abc_v7_bytes = base64::engine::general_purpose::STANDARD
        .decode(ABC_V7_CONTENT_BASE64)
        .unwrap();
    c12.publish_workflow("abc", 7, abc_v7_bytes, &h.admin_principal_id.to_string());

    let op_nom = Uuid::new_v4();
    let mission_nom = Uuid::new_v4();
    let attempt_nom = Uuid::new_v4();
    let req_nom = h.mission_request(
        op_nom,
        mission_nom,
        attempt_nom,
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        BASE_NOW + 600,
    );
    c12.assign_mission(req_nom.mission.clone());

    let (st_nom, val_nom) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req_nom).unwrap()),
        )
        .await;
    assert_eq!(st_nom, StatusCode::ACCEPTED);
    let obs_nom: MissionObservationV1 = serde_json::from_value(val_nom).unwrap();
    let job_uid = obs_nom.job_uid.clone().unwrap();

    // Verify J05 manifest resource profile, gVisor RuntimeClass, and 11-011 hardening
    // (no bootstrap initContainer, no projected token volume, explicit mission env vars).
    let manifest = h.k8s.get_job_manifest(&obs_nom.job_name).unwrap();
    assert_eq!(manifest["spec"]["activeDeadlineSeconds"], 300);
    assert_eq!(
        manifest["spec"]["template"]["spec"]["runtimeClassName"],
        "gvisor"
    );
    assert!(
        manifest["spec"]["template"]["spec"]["initContainers"].is_null(),
        "j05 must not inject bootstrap initContainers"
    );
    let j05_volumes = manifest["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    assert!(
        !j05_volumes.iter().any(|v| v["name"] == "identite-aifm"),
        "j05 must not mount projected SA token volume"
    );
    let limits = &manifest["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"];
    assert_eq!(limits["cpu"], "2");
    assert_eq!(limits["memory"], "4096Mi");
    assert_eq!(limits["ephemeral-storage"], "10240Mi");

    // Pod starts, fetches abc@7 over mTLS, applies/publishes local v1, ACKs, claims emit_once, runs J05!
    let pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-j05", obs_nom.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: pod_uid.clone(),
        owner_job_name: obs_nom.job_name.clone(),
        owner_job_uid: job_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });

    let pod_cert = h.pki.issue_client_cert("j05-pod", true).await;
    let subject = format!("system:serviceaccount:{K8S_NAMESPACE}:{WORKER_SA}");
    c12.enroll_pod(
        &pod_cert.sha256,
        EnrolledPodCert {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            subject: subject.clone(),
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            expires_at: BASE_NOW + 3600,
        },
        "j05-pod-token",
        MockTokenInfo {
            pod_uid: pod_uid.clone(),
            issuer: WORKLOAD_ISSUER.into(),
            audience: PROJECTED_AUDIENCE.into(),
            subject,
            expires_at: BASE_NOW + 3600,
        },
    );

    let client = c12.client_for(&h.pki, &pod_cert);
    let manifest_val: Value = client
        .post(format!(
            "{}/internal/v1/worker-missions/fetch",
            c12.endpoint
        ))
        .bearer_auth("j05-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-mission-request.v1",
            "mission_id": mission_nom,
            "attempt_id": attempt_nom
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wf_bytes = base64::engine::general_purpose::STANDARD
        .decode(manifest_val["workflow"]["content_base64"].as_str().unwrap())
        .unwrap();
    let daemon = MockUnleashDaemon::new();
    let readback = daemon.apply_and_publish(&wf_bytes);
    let ack_id = Uuid::new_v4();
    let report = daemon.build_ack_report(&req_nom.mission, obs_nom.admission_id, &readback);
    let ack_resp = client
        .post(format!(
            "{}/internal/v1/worker-missions/acknowledge",
            c12.endpoint
        ))
        .bearer_auth("j05-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-acknowledgement-request.v1",
            "mission_id": mission_nom,
            "attempt_id": attempt_nom,
            "acknowledgement_id": ack_id,
            "report": report
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 0);

    let claim_id = Uuid::new_v4();
    let claim_val: Value = client
        .post(format!(
            "{}/internal/v1/worker-missions/claim-start",
            c12.endpoint
        ))
        .bearer_auth("j05-pod-token")
        .json(&json!({
            "schema_version": "aifm.worker-start-claim-request.v1",
            "mission_id": mission_nom,
            "attempt_id": attempt_nom,
            "acknowledgement_id": ack_id,
            "claim_id": claim_id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(claim_val["disposition"], "emit_once");

    let (before_diff, after_diff) = daemon
        .emit_business_only_on_emit_once(claim_val["disposition"].as_str().unwrap(), || {
            let before = run_j05_format_lot_suite(false);
            let after = run_j05_format_lot_suite(true);
            (before, after)
        })
        .expect("business task must run once after emit_once");
    assert_eq!(daemon.business_tasks_started.load(Ordering::Acquire), 1);
    assert_eq!(
        (
            before_diff.passed,
            before_diff.failed,
            before_diff.exit_code
        ),
        (1, 1, 1)
    );
    assert_eq!(
        (after_diff.passed, after_diff.failed, after_diff.exit_code),
        (2, 0, 0)
    );

    // Mark Pod Succeeded, remove Job with UID precondition, verify zero remaining Job/Pod UIDs & valid audit chain.
    {
        let mut st = h.k8s.state.lock().unwrap();
        st.pods[0].phase = "Succeeded".into();
        st.pods[0].exit_code = Some(0);
    }
    h.clock.advance(3);
    let (_, succ_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_nom}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let succ_obs: MissionObservationV1 = serde_json::from_value(succ_val).unwrap();
    assert!(succ_obs.terminal);
    assert_eq!(succ_obs.terminal_reason.as_deref(), Some("succeeded"));

    let (st_rm, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_nom}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(
                serde_json::to_value(MissionMutationRequestV1 {
                    schema_version: MISSION_REMOVE_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: Some(job_uid),
                    pod_uid: Some(pod_uid),
                    reason: Some("nominal_complete".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_rm, StatusCode::ACCEPTED);
    let (_, final_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op_nom}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let final_obs: MissionObservationV1 = serde_json::from_value(final_val).unwrap();
    assert_eq!(final_obs.state, MissionOperationStateV1::Removed);
    assert!(final_obs.resources_absent);
    assert!(final_obs.cleanup_confirmed);
    assert_eq!(h.k8s.remaining_job_count(), 0);
    assert_eq!(h.k8s.remaining_pod_count(), 0);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0
    );
    assert!(h.aifm_service.store().verify_audit_chain().unwrap() >= 8);
}

#[tokio::test]
async fn case_12_aifm_config_file_loading_and_token_redaction() {
    let dir = canonical_private_tempdir("aifm023-cfg-");
    let pki = TestPki::create().await;
    let k8s = MockK8sServer::start(&pki).await;
    k8s.set_runtime_class("gvisor", "runsc");

    let secret_tok = "aifm023-config-file-secret-canary-999999";
    let tok_file = dir.path().join("operator.token");
    private_write(&tok_file, format!("{secret_tok}\n").as_bytes());

    let tenant_id = Uuid::new_v4();
    let installation_id = Uuid::new_v4();
    let authority = KubernetesAuthorityV1::new(
        Uuid::new_v4(),
        &k8s.endpoint,
        CLUSTER_UID,
        K8S_NAMESPACE,
        NAMESPACE_UID,
        &pki.ca_trust_digest(),
    )
    .unwrap();
    let cfg_path = dir.path().join("aifm-config.json");
    let state_dir = dir.path().join("state");
    let cfg_json = json!({
        "schema_version": "ai-guard.aifm-config.v1",
        "tenant_id": tenant_id,
        "installation_id": installation_id,
        "state_dir": state_dir,
        "max_active_missions": 2,
        "policy_freshness_window_seconds": 30,
        "credentials": [{
            "credential_id": "cred-file-op",
            "principal_id": Uuid::new_v4(),
            "tenant_id": tenant_id,
            "installation_id": installation_id,
            "role": "mission_operator",
            "token_file": tok_file
        }],
        "kubernetes": {
            "cluster_id": "cluster-cfg",
            "authority": authority,
            "ca_file": pki.ca_cert,
            "bearer_token_file": k8s.token_file,
            "worker_service_account": WORKER_SA,
            "workload_issuer": WORKLOAD_ISSUER,
            "projected_token_audience": PROJECTED_AUDIENCE,
            "projected_token_expiration_seconds": 600,
            "gvisor_runtime_class_name": "gvisor",
            "gvisor_runtime_class_handler": "runsc",
            "allowed_images": [{
                "image_digest": IMAGE_DIGEST,
                "image_ref": IMAGE_REF
            }]
        },
        "egress_policy": {
            "c12_control_endpoint": {
                "host": "aifm-c12.ovpt-aifm.svc.cluster.local",
                "port": 8443,
                "require_mtls": true,
                "pinned_ca_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "allowed_channels": ["bootstrap", "llm_relay_c14", "events"],
                "zero_llm_keys_in_worker": true,
                "pinned_ips": []
            },
            "allow_http_port_80": false,
            "max_redirect_hops": 5,
            "max_browser_permit_ttl_seconds": 3600
        }
    });
    private_write(&cfg_path, &serde_json::to_vec_pretty(&cfg_json).unwrap());

    // AUD-GUARD-005 (A18): Omitting `egress_policy` or `c12_control_endpoint` MUST fail closed.
    let mut cfg_no_egress = cfg_json.clone();
    cfg_no_egress
        .as_object_mut()
        .unwrap()
        .remove("egress_policy");
    let cfg_no_egress_path = dir.path().join("aifm-config-no-egress.json");
    private_write(
        &cfg_no_egress_path,
        &serde_json::to_vec_pretty(&cfg_no_egress).unwrap(),
    );
    assert!(
        AifmConfigV1::load_private_file(&cfg_no_egress_path).is_err(),
        "AifmConfigV1 without egress_policy must fail closed (AUD-GUARD-005 / A18)"
    );
    let mut cfg_no_c12 = cfg_json.clone();
    cfg_no_c12["egress_policy"]
        .as_object_mut()
        .unwrap()
        .remove("c12_control_endpoint");
    let cfg_no_c12_path = dir.path().join("aifm-config-no-c12.json");
    private_write(
        &cfg_no_c12_path,
        &serde_json::to_vec_pretty(&cfg_no_c12).unwrap(),
    );
    assert!(
        AifmConfigV1::load_private_file(&cfg_no_c12_path).is_err(),
        "AifmConfigV1 without c12_control_endpoint must fail closed (AUD-GUARD-005 / A18)"
    );

    let default_policy = Policy::default_aifm();
    let policy_bytes = serde_json::to_vec(&default_policy).unwrap();
    let (svc, live, redactor) = AifmService::open_from_config(
        &cfg_path,
        default_policy,
        &policy_bytes,
        None,
        &Redactor::new(vec![]),
    )
    .expect("load private AIFM config file");
    assert_eq!(live.load().generation, 1);
    assert!(!redactor.text(secret_tok).contains(secret_tok));

    // CLD-094: a checkpoint budget that cannot hold one 64 MiB archive is refused at startup.
    let mut cfg_tiny_budget = cfg_json.clone();
    cfg_tiny_budget["checkpoint_budget_bytes"] = json!(1 << 20);
    cfg_tiny_budget["state_dir"] = json!(dir.path().join("state-tiny-budget"));
    let cfg_tiny_budget_path = dir.path().join("aifm-config-tiny-budget.json");
    private_write(
        &cfg_tiny_budget_path,
        &serde_json::to_vec_pretty(&cfg_tiny_budget).unwrap(),
    );
    let refused = AifmService::open_from_config(
        &cfg_tiny_budget_path,
        Policy::default_aifm(),
        &policy_bytes,
        None,
        &Redactor::new(vec![]),
    )
    .err()
    .expect("CLD-094: a checkpoint budget below 64 MiB must be refused");
    assert!(format!("{refused:#}").contains("checkpoint_budget_bytes"));

    // Verify refusal audit redacts any canary secret before SQLite / WAL persistence (11-006).
    svc.store()
        .record_refusal(
            installation_id,
            tenant_id,
            secret_tok,
            "test.redaction",
            &json!({ "note": format!("leak={secret_tok}") }),
            BASE_NOW,
        )
        .unwrap();
    assert!(svc.store().verify_audit_chain().unwrap() >= 2);
    let db_path = svc.store().db_path().to_path_buf();
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    for candidate in [&db_path, &wal_path] {
        if candidate.exists() {
            let raw = fs::read(candidate).unwrap();
            assert!(
                !String::from_utf8_lossy(&raw).contains(secret_tok),
                "machine bearer token must NEVER appear in {}",
                candidate.display()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Cible B Security & Reliability Regression Suite (11-001 .. 12B-002)
// ---------------------------------------------------------------------------

fn strict_policy_with_allowed(allowed_argv: &[&[&str]]) -> Vec<u8> {
    let mut policy = Policy::default_aifm();
    policy.allowed_argv = allowed_argv
        .iter()
        .map(|cmd| cmd.iter().map(|s| (*s).to_owned()).collect())
        .collect();
    serde_json::to_vec(&policy).unwrap()
}

fn restart_harness_service(
    h: &TestHarness,
    policy_bytes: &[u8],
    policy: Policy,
    watched_policy_file: Option<PathBuf>,
) -> anyhow::Result<(
    Arc<AifmService>,
    Arc<agentsandbox::policy::LivePolicyHandle>,
    Redactor,
)> {
    AifmService::new(
        &h.state_dir,
        AifmServiceRuntimeOptions {
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            max_active_missions: 4,
            policy_freshness_window_seconds: 30,
            watched_policy_file,
            worker_service_account: WORKER_SA.into(),
            workload_issuer: WORKLOAD_ISSUER.into(),
            projected_token_audience: PROJECTED_AUDIENCE.into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: None,
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        },
        &[
            AifmMachineCredentialConfig {
                credential_id: "cred-read".into(),
                principal_id: Uuid::parse_str("00000011-abcd-4abc-8123-000000000001").unwrap(),
                tenant_id: h.tenant_id,
                installation_id: h.installation_id,
                role: AifmMachineRole::Read,
                token_file: h.read_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-policy-admin".into(),
                principal_id: h.admin_principal_id,
                tenant_id: h.tenant_id,
                installation_id: h.installation_id,
                role: AifmMachineRole::PolicyAdmin,
                token_file: h.admin_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "cred-mission-op".into(),
                principal_id: Uuid::parse_str("00000012-abcd-4abc-8123-000000000001").unwrap(),
                tenant_id: h.tenant_id,
                installation_id: h.installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: h.operator_token_file.clone(),
                mtls_allowed_identities: Vec::new(),
            },
        ],
        policy,
        policy_bytes,
        h.k8s.backend(&h.pki),
        Arc::clone(&h.clock) as Arc<dyn AifmClock>,
        &Redactor::new(vec![]),
    )
}

#[tokio::test]
async fn reg_11_001_late_and_concurrent_activation_replay_never_downgrades_or_diverges() {
    let h = TestHarness::new(4, true).await;

    // Upload rev 7 and rev 8.
    let rev7_bytes = READINESS_POLICY_JSON.as_bytes().to_vec();
    let rev7_sha = canonical_policy_sha256(&rev7_bytes);
    let rev8_bytes = strict_policy_with_allowed(&[&["/usr/local/bin/aifm-alt-tool"]]);
    let rev8_sha = canonical_policy_sha256(&rev8_bytes);

    for (rev, bytes, sha) in [
        (7u64, &rev7_bytes, &rev7_sha),
        (8u64, &rev8_bytes, &rev8_sha),
    ] {
        let put = PutPolicyRevisionRequestV1 {
            schema_version: POLICY_REVISION_REQUEST_V1.into(),
            operation_id: Uuid::new_v4(),
            revision: rev,
            content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            content_sha256: sha.clone(),
            profile: "readiness".into(),
            administrator_id: h.admin_principal_id,
        };
        let (st, _) = h
            .call(
                Method::PUT,
                &format!(
                    "/api/v1/installations/{}/policy-revisions/{rev}",
                    h.installation_id
                ),
                Some(&h.admin_token),
                Some(serde_json::to_value(&put).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Activate rev 7 (gen 1 -> 2), then rev 8 (gen 2 -> 3).
    let act1 = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: rev7_sha.clone(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    let (st1, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act1).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::OK);

    let act2 = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 8,
        content_sha256: rev8_sha.clone(),
        expected_generation: 2,
        administrator_id: h.admin_principal_id,
    };
    let (st2, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act2).unwrap()),
        )
        .await;
    assert_eq!(st2, StatusCode::OK);

    // Late replay of act1 (older gen 2) must return 200 OK for act1 without
    // downgrading the live policy or inducing global 503 POLICY_DIVERGENT.
    let (st_replay, replay_val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act1).unwrap()),
        )
        .await;
    assert_eq!(st_replay, StatusCode::OK);
    let replay_obs: PolicyActivationObservationV1 = serde_json::from_value(replay_val).unwrap();
    assert_eq!(replay_obs.policy_generation, 2);

    let obs = h.observe_policy().await;
    assert_eq!(obs.policy_generation, 3);
    assert_eq!(obs.revision, 8);
    assert_eq!(obs.content_sha256, rev8_sha);
    assert!(!obs.replica_divergent);
    assert!(obs.durable_policy_generation.is_none());

    // Mission submission continues to succeed at gen 3 (zero divergence fallout).
    let mreq = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &rev8_sha,
        3,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_m, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&mreq).unwrap()),
        )
        .await;
    assert_eq!(st_m, StatusCode::ACCEPTED);

    // Concurrent CAS activations targeting gen 3: exactly one wins gen 4, the
    // other gets 409 CONFLICT, and live policy stays monotonically at gen 4.
    let race_a = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: rev7_sha,
        expected_generation: 3,
        administrator_id: h.admin_principal_id,
    };
    let race_b = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 8,
        content_sha256: rev8_sha,
        expected_generation: 3,
        administrator_id: h.admin_principal_id,
    };
    let act_uri = format!(
        "/api/v1/installations/{}/policy-activations",
        h.installation_id
    );
    let ((st_a, _), (st_b, _)) = tokio::join!(
        h.call(
            Method::POST,
            &act_uri,
            Some(&h.admin_token),
            Some(serde_json::to_value(&race_a).unwrap()),
        ),
        h.call(
            Method::POST,
            &act_uri,
            Some(&h.admin_token),
            Some(serde_json::to_value(&race_b).unwrap()),
        )
    );
    assert!(
        (st_a == StatusCode::OK && st_b == StatusCode::CONFLICT)
            || (st_a == StatusCode::CONFLICT && st_b == StatusCode::OK),
        "expected exactly one winner (200) and one loser (409), got ({st_a}, {st_b})"
    );
    let after_race = h.observe_policy().await;
    assert_eq!(after_race.policy_generation, 4);
    assert!(!after_race.replica_divergent);
}

#[tokio::test]
async fn reg_11_050_12b_001_mode2_aifm_policy_decoupled_from_human_local_policy() {
    let h = TestHarness::new(4, true).await;

    let decide = |argv: &[&str]| {
        let router = h.router.clone();
        let body = serde_json::to_vec(&json!({
            "request_id": Uuid::new_v4().to_string(),
            "profile": "strict",
            "command": { "argv": argv, "cwd": "/workspace" }
        }))
        .unwrap();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/decide")
                .header(
                    header::AUTHORIZATION,
                    "Bearer runner-standalone-token-00000000000001",
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        }
    };

    // Before Mode 2 policy activation, local --policy (Policy::default()) allows /usr/bin/id
    // and denies /usr/local/bin/aifm-unleash-readiness.
    assert_eq!(
        decide(&["/usr/bin/id"]).await["decision"]["outcome"],
        "allow"
    );
    assert_eq!(
        decide(&["/usr/local/bin/aifm-unleash-readiness"]).await["decision"]["outcome"],
        "deny"
    );

    // Activate READINESS_POLICY_JSON via Mode 2 PolicyAdmin (allows ONLY aifm-unleash-readiness).
    let put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_base64: base64::engine::general_purpose::STANDARD
            .encode(READINESS_POLICY_JSON.as_bytes()),
        content_sha256: READINESS_POLICY_SHA256.into(),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_put, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put).unwrap()),
        )
        .await;
    assert_eq!(st_put, StatusCode::CREATED);
    let act = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    let (st_act, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act).unwrap()),
        )
        .await;
    assert_eq!(st_act, StatusCode::OK);
    assert_eq!(
        h.observe_policy().await.content_sha256,
        READINESS_POLICY_SHA256
    );

    // Local human/standalone /api/v1/decide MUST remain 100% bound to --policy!
    assert_eq!(
        decide(&["/usr/bin/id"]).await["decision"]["outcome"],
        "allow"
    );
    assert_eq!(
        decide(&["/usr/local/bin/aifm-unleash-readiness"]).await["decision"]["outcome"],
        "deny"
    );

    // Defense-in-depth: LivePolicyHandle::load_checked fails closed when divergent.
    assert!(h.aifm_service.policy_handle().load_checked().is_ok());
    h.aifm_service.policy_handle().set_replica_divergent(true);
    assert!(h.aifm_service.policy_handle().load_checked().is_err());
    h.aifm_service.policy_handle().set_replica_divergent(false);
}

#[tokio::test]
async fn reg_11_002_failed_k8s_create_transient_replay_and_definitive_4xx_quota_and_mission_retry()
{
    let h = TestHarness::new(2, true).await;
    let pol = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // Part A: Transient K8s 503 BEFORE Job creation leaves job_uid=None;
    // exact operation_id replay probes GET (404) and re-emits CREATE -> 202 Accepted!
    h.k8s.state.lock().unwrap().next_create_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    let op1 = Uuid::new_v4();
    let m1 = Uuid::new_v4();
    let att1 = Uuid::new_v4();
    let req1 = h.mission_request(
        op1,
        m1,
        att1,
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_503, err_503) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_503["retryable"], true);
    assert_eq!(h.k8s.remaining_job_count(), 0);
    assert_eq!(h.k8s.job_create_calls(), 1);

    let (st_retry, val_retry) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st_retry, StatusCode::ACCEPTED);
    let obs_retry: MissionObservationV1 = serde_json::from_value(val_retry).unwrap();
    assert!(obs_retry.job_uid.is_some());
    assert_eq!(h.k8s.remaining_job_count(), 1);
    assert_eq!(h.k8s.job_create_calls(), 2);

    // Part B: Definitive K8s 403 refusal during CREATE marks operation terminal
    // `failed` AND releases held quota immediately so the SAME mission_id can be
    // retried with a fresh attempt_id & operation_id!
    h.k8s.state.lock().unwrap().next_create_error_status = Some(StatusCode::FORBIDDEN);
    let op2a = Uuid::new_v4();
    let m2 = Uuid::new_v4();
    let req2a = h.mission_request(
        op2a,
        m2,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_403, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2a).unwrap()),
        )
        .await;
    assert_eq!(st_403, StatusCode::FORBIDDEN);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1,
        "quota for definitive 403 CREATE refusal must be released immediately"
    );
    let (st_get2a, val_get2a) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op2a}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_get2a, StatusCode::OK);
    let obs2a: MissionObservationV1 = serde_json::from_value(val_get2a).unwrap();
    assert_eq!(obs2a.state, MissionOperationStateV1::Failed);
    assert!(obs2a.terminal);
    assert_eq!(
        obs2a.terminal_reason.as_deref(),
        Some("k8s_create_rejected_403")
    );

    // Retry SAME mission_id `m2` with fresh attempt_id & operation_id -> succeeds!
    let op2b = Uuid::new_v4();
    let req2b = h.mission_request(
        op2b,
        m2,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_2b, val_2b) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2b).unwrap()),
        )
        .await;
    assert_eq!(st_2b, StatusCode::ACCEPTED);
    let obs2b: MissionObservationV1 = serde_json::from_value(val_2b).unwrap();

    // Part C: Concurrent active attempt for the SAME mission_id is still refused
    // with 409 CONFLICT, while a fresh attempt AFTER confirmed `Removed` succeeds!
    let req2c_while_active = h.mission_request(
        Uuid::new_v4(),
        m2,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_dup_active, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2c_while_active).unwrap()),
        )
        .await;
    assert_eq!(st_dup_active, StatusCode::CONFLICT);

    // Remove op2b and confirm Removed -> quota drops to 1 and mission_id m2 is reusable.
    let (st_rm, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op2b}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(
                serde_json::to_value(MissionMutationRequestV1 {
                    schema_version: MISSION_REMOVE_REQUEST_V1.into(),
                    request_id: Uuid::new_v4(),
                    expected_generation: 1,
                    job_uid: obs2b.job_uid.clone(),
                    pod_uid: None,
                    reason: Some("retry_after_remove".into()),
                    data_workspace_id: None,
                })
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(st_rm, StatusCode::ACCEPTED);
    let (_, rm_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op2b}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let rm_obs: MissionObservationV1 = serde_json::from_value(rm_val).unwrap();
    assert_eq!(rm_obs.state, MissionOperationStateV1::Removed);

    let req2c_after_remove = h.mission_request(
        Uuid::new_v4(),
        m2,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_2c, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2c_after_remove).unwrap()),
        )
        .await;
    assert_eq!(st_2c, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn reg_11_004_read_burst_cannot_starve_mutations_and_transient_rc_is_retryable_and_read_cache_works()
 {
    let h = TestHarness::new(16, true).await;
    let pol = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // Seed 10 distinct operations so each GET hits its own uncached job_name.
    let mut ops = Vec::new();
    for _ in 0..10 {
        let op = Uuid::new_v4();
        let req = h.mission_request(
            op,
            Uuid::new_v4(),
            Uuid::new_v4(),
            &pol.content_sha256,
            pol.policy_generation,
            "readiness-probe",
            BASE_NOW + 600,
        );
        let (st, _) = h
            .call(
                Method::POST,
                &submit_uri,
                Some(&h.operator_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        ops.push(op);
    }

    // Saturate the 8-slot K8s read pool with 10 slow GETs while submitting a J05 POST
    // (which verifies RuntimeClass, NetworkPolicy, and creates a Job on mutation_permits).
    let job_get_entered = {
        let mut st = h.k8s.state.lock().unwrap();
        st.get_job_delay = Some(Duration::from_millis(1500));
        Arc::clone(&st.job_get_entered)
    };
    h.clock.advance(3);

    let mut read_tasks = Vec::new();
    for op in &ops {
        let router = h.router.clone();
        let uri = format!(
            "/api/v1/installations/{}/mission-operations/{op}",
            h.installation_id
        );
        let auth = format!("Bearer {}", h.read_token);
        read_tasks.push(tokio::spawn(async move {
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(&uri)
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        }));
    }

    // Wait until all 8 `read_permits` slots are genuinely occupied inside the
    // slow MockK8s GET handler (past TLS handshake, holding every read slot).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notified = job_get_entered.notified();
            if h.k8s.state.lock().unwrap().in_flight_job_gets >= 8 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("all 8 read_permits slots must saturate in MockK8s GET handler");

    let j05_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        h.clock.get() + 600,
    );
    let (st_j05, err_j05) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_req).unwrap()),
        )
        .await;
    assert_eq!(
        st_j05,
        StatusCode::ACCEPTED,
        "slow Read polling burst must NEVER starve mutation_permits / J05 submission: {err_j05}"
    );
    assert!(
        h.k8s
            .state
            .lock()
            .unwrap()
            .last_create_observed_in_flight_job_gets
            >= 1,
        "J05 Job CREATE must execute on mutation_permits while slow GETs still saturate read_permits"
    );
    for task in read_tasks {
        assert_eq!(task.await.unwrap(), StatusCode::OK);
    }

    // Transient 503 from RuntimeClass GET -> 503 SERVICE_UNAVAILABLE (retryable=true)
    // and ZERO false `mission.refused.sandbox_not_qualified` audit events!
    {
        let mut st = h.k8s.state.lock().unwrap();
        st.get_job_delay = None;
        st.runtime_class_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    }
    let j05_transient = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        h.clock.get() + 600,
    );
    let (st_tr, err_tr) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_transient).unwrap()),
        )
        .await;
    assert_eq!(st_tr, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_tr["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(err_tr["retryable"], true);
    let conn = rusqlite::Connection::open(h.aifm_service.store().db_path()).unwrap();
    let false_refusals: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM aifm_audit_events WHERE kind = 'mission.refused.sandbox_not_qualified'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        false_refusals, 0,
        "transient RuntimeClass unavailability must not emit sandbox_not_qualified audit refusal"
    );

    // 2-second TTL in-memory K8s read cache coalesces repeated GET polling bursts.
    h.k8s.state.lock().unwrap().runtime_class_error_status = None;
    h.clock.advance(3);
    h.k8s.reset_job_get_calls();
    let op0_uri = format!(
        "/api/v1/installations/{}/mission-operations/{}",
        h.installation_id, ops[0]
    );
    for _ in 0..5 {
        let (st, _) = h
            .call(Method::GET, &op0_uri, Some(&h.read_token), None)
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(
        h.k8s.job_get_calls(),
        1,
        "5 GETs inside 2s TTL must hit K8s GET Job only once"
    );
    assert_eq!(
        h.k8s.pod_list_calls(),
        1,
        "5 GETs inside 2s TTL must hit K8s LIST Pods only once"
    );
    h.clock.advance(3);
    let (st_after, _) = h
        .call(Method::GET, &op0_uri, Some(&h.read_token), None)
        .await;
    assert_eq!(st_after, StatusCode::OK);
    assert_eq!(h.k8s.job_get_calls(), 2);
    assert_eq!(h.k8s.pod_list_calls(), 2);
}

#[tokio::test]
async fn reg_11_003_privilege_ceiling_blocks_wrappers_interpreters_wildcards_and_missing_denies() {
    let h = TestHarness::new(4, true).await;
    let base_denies: Vec<&str> = vec![
        "sh", "bash", "sudo", "su", "rm", "dd", "mkfs", "curl", "wget", "docker", "podman",
        "nsenter", "unshare", "mount", "umount",
    ];
    let missing_sh: Vec<&str> = base_denies.iter().copied().filter(|d| *d != "sh").collect();
    let missing_curl: Vec<&str> = base_denies
        .iter()
        .copied()
        .filter(|d| *d != "curl")
        .collect();

    let forbidden_cases: Vec<(&str, Value)> = vec![
        (
            "wrapper_env",
            json!({ "allowed_argv": [["/usr/bin/env", "/usr/bin/id"]], "denied_executables": base_denies }),
        ),
        (
            "versioned_python",
            json!({ "allowed_argv": [["/usr/bin/python3.11", "-c", "print(1)"]], "denied_executables": base_denies }),
        ),
        (
            "arg_shell_uppercase",
            json!({ "allowed_argv": [["/usr/local/bin/aifm-tool", "--exec", "/bin/SH"]], "denied_executables": base_denies }),
        ),
        (
            "wildcard_allowed",
            json!({ "allowed_argv": [["/usr/local/bin/aifm-*"]], "denied_executables": base_denies }),
        ),
        (
            "relative_executable",
            json!({ "allowed_argv": [["aifm-unleash-readiness"]], "denied_executables": base_denies }),
        ),
        (
            "missing_denied_sh",
            json!({ "allowed_argv": [["/usr/local/bin/aifm-unleash-readiness"]], "denied_executables": missing_sh }),
        ),
        (
            "missing_denied_curl",
            json!({ "allowed_argv": [["/usr/local/bin/aifm-unleash-readiness"]], "denied_executables": missing_curl }),
        ),
    ];

    for (idx, (label, doc)) in forbidden_cases.into_iter().enumerate() {
        let rev = 20 + idx as u64;
        let bytes = serde_json::to_vec(&doc).unwrap();
        let req = PutPolicyRevisionRequestV1 {
            schema_version: POLICY_REVISION_REQUEST_V1.into(),
            operation_id: Uuid::new_v4(),
            revision: rev,
            content_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            content_sha256: canonical_policy_sha256(&bytes),
            profile: "readiness".into(),
            administrator_id: h.admin_principal_id,
        };
        let (st, err) = h
            .call(
                Method::PUT,
                &format!(
                    "/api/v1/installations/{}/policy-revisions/{rev}",
                    h.installation_id
                ),
                Some(&h.admin_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "case {label} must be refused");
        assert_eq!(err["code"], "FORBIDDEN", "case {label}");
    }
}

#[tokio::test]
async fn reg_11_005_cancel_remove_propagates_get_job_error_without_false_202() {
    let h = TestHarness::new(2, true).await;
    let pol = h.observe_policy().await;

    // Reserve an operation whose CREATE failed (job_uid == None).
    h.k8s.state.lock().unwrap().next_create_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    let op = Uuid::new_v4();
    let req = h.mission_request(
        op,
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_sub, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st_sub, StatusCode::SERVICE_UNAVAILABLE);

    // Inject K8s GET Job 503 failure: BOTH cancel and remove must propagate 503
    // retryable=true and NEVER record delete_accepted / return false 202!
    h.k8s.state.lock().unwrap().get_job_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    for (suffix, schema) in [
        ("cancel", MISSION_CANCEL_REQUEST_V1),
        ("remove", MISSION_REMOVE_REQUEST_V1),
    ] {
        let mut_req = MissionMutationRequestV1 {
            schema_version: schema.into(),
            request_id: Uuid::new_v4(),
            expected_generation: 1,
            job_uid: None,
            pod_uid: None,
            reason: Some("probe_failure".into()),
            data_workspace_id: None,
        };
        let (st, err) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations/{op}/{suffix}",
                    h.installation_id
                ),
                Some(&h.operator_token),
                Some(serde_json::to_value(&mut_req).unwrap()),
            )
            .await;
        assert_eq!(
            st,
            StatusCode::SERVICE_UNAVAILABLE,
            "{suffix} must fail 503"
        );
        assert_eq!(err["retryable"], true, "{suffix}");
    }
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // Once GET Job recovers and returns explicit 404 NotFound, remove succeeds cleanly.
    h.k8s.state.lock().unwrap().get_job_error_status = None;
    let rm_req = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: None,
        pod_uid: None,
        reason: Some("confirmed_absent".into()),
        data_workspace_id: None,
    };
    let (st_ok, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&rm_req).unwrap()),
        )
        .await;
    assert_eq!(st_ok, StatusCode::ACCEPTED);
    let (_, obs_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let obs: MissionObservationV1 = serde_json::from_value(obs_val).unwrap();
    assert_eq!(obs.state, MissionOperationStateV1::Removed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn reg_11_006_reason_redacted_in_sqlite_wal_and_read_responses() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let op = Uuid::new_v4();
    let mission_id = Uuid::new_v4();
    let req = h.mission_request(
        op,
        mission_id,
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st, val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let obs: MissionObservationV1 = serde_json::from_value(val).unwrap();

    // Send cancel & remove containing operator/admin tokens inside `reason`.
    let cancel = MissionMutationRequestV1 {
        schema_version: MISSION_CANCEL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: obs.job_uid.clone(),
        pod_uid: None,
        reason: Some(format!("cancel_leak={}", h.operator_token)),
        data_workspace_id: None,
    };
    let (st_c, val_c) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op}/cancel",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel).unwrap()),
        )
        .await;
    assert_eq!(st_c, StatusCode::ACCEPTED);
    assert!(!val_c.to_string().contains(&h.operator_token));

    let remove = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: obs.job_uid.clone(),
        pod_uid: None,
        reason: Some(format!("remove_leak={}", h.admin_token)),
        data_workspace_id: None,
    };
    let (st_r, val_r) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&remove).unwrap()),
        )
        .await;
    assert_eq!(st_r, StatusCode::ACCEPTED);
    assert!(!val_r.to_string().contains(&h.admin_token));

    // Read-role HTTP observation responses must never expose plaintext tokens.
    let (_, op_get_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    let (_, adm_get_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/missions/{mission_id}/admission",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    for secret in [&h.operator_token, &h.admin_token, &h.read_token] {
        assert!(!op_get_val.to_string().contains(secret));
        assert!(!adm_get_val.to_string().contains(secret));
    }

    // Neither aifm_control.sqlite nor aifm_control.sqlite-wal may contain any token.
    let db_path = h.aifm_service.store().db_path().to_path_buf();
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    for file_path in [&db_path, &wal_path] {
        if file_path.exists() {
            let content = String::from_utf8_lossy(&fs::read(file_path).unwrap()).into_owned();
            for secret in [&h.operator_token, &h.admin_token, &h.read_token] {
                assert!(
                    !content.contains(secret),
                    "plaintext token leaked into {}",
                    file_path.display()
                );
            }
        }
    }
}

#[tokio::test]
async fn reg_11_007_restart_refuses_tampered_active_policy_json_or_ceiling_violation() {
    let h = TestHarness::new(4, true).await;
    let seed_bytes = fs::read(&h.watched_policy_file).unwrap();
    let seed_policy = Policy::default_aifm();

    // 1. Tampering active_policy_json without matching active_policy_sha256 fails startup.
    let db_path = h.aifm_service.store().db_path().to_path_buf();
    let orig_json: String = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let orig: String = conn
            .query_row(
                "SELECT active_policy_json FROM aifm_meta WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE aifm_meta SET active_policy_json = ?1 WHERE singleton = 1",
            [READINESS_POLICY_JSON],
        )
        .unwrap();
        orig
    };
    assert!(
        restart_harness_service(&h, &seed_bytes, seed_policy.clone(), None).is_err(),
        "restart must refuse SHA-256 mismatch on active_policy_json"
    );

    // 2. Tampering BOTH active_policy_json AND active_policy_sha256 with a ceiling-violating
    //    shell policy still fails startup through Policy::parse_strict_aifm!
    let evil_policy = json!({
        "allowed_argv": [["/bin/sh", "-c", "id"]],
        "denied_executables": ["sudo", "su", "rm", "dd", "mkfs", "curl", "wget", "docker", "podman", "nsenter", "unshare", "mount", "umount", "sh", "bash"]
    });
    let evil_json = serde_json::to_string(&evil_policy).unwrap();
    let evil_sha = canonical_policy_sha256(evil_json.as_bytes());
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE aifm_meta SET active_policy_json = ?1, active_policy_sha256 = ?2 WHERE singleton = 1",
            rusqlite::params![evil_json, evil_sha],
        )
        .unwrap();
    }
    assert!(
        restart_harness_service(&h, evil_json.as_bytes(), seed_policy.clone(), None).is_err(),
        "restart must refuse ceiling-violating active_policy_json even if SHA-256 matches"
    );

    // 3. Restore original file policy, activate rev 7 via API, then delete rev 7 from
    //    policy_revisions -> restart MUST fail closed on missing revision cross-check.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let orig_sha = canonical_policy_sha256(orig_json.as_bytes());
        conn.execute(
            "UPDATE aifm_meta SET active_policy_json = ?1, active_policy_sha256 = ?2 WHERE singleton = 1",
            rusqlite::params![orig_json, orig_sha],
        )
        .unwrap();
    }
    let put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_base64: base64::engine::general_purpose::STANDARD
            .encode(READINESS_POLICY_JSON.as_bytes()),
        content_sha256: READINESS_POLICY_SHA256.into(),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_put, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put).unwrap()),
        )
        .await;
    assert_eq!(st_put, StatusCode::CREATED);
    let act = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    let (st_act, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act).unwrap()),
        )
        .await;
    assert_eq!(st_act, StatusCode::OK);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM policy_revisions WHERE revision = 7", [])
            .unwrap();
    }
    assert!(
        restart_harness_service(&h, &seed_bytes, seed_policy, None).is_err(),
        "restart must refuse API active policy whose policy_revisions row was removed"
    );
}

#[tokio::test]
async fn reg_11_008_audit_tail_truncation_detected_and_401_403_replay_audited() {
    let h = TestHarness::new(4, true).await;

    // 1. Trigger 401 unauthorized + 403 forbidden + activation replay and verify audit trail.
    let obs_uri = format!(
        "/api/v1/installations/{}/policy-observation",
        h.installation_id
    );
    let (st_401, _) = h
        .call(
            Method::GET,
            &obs_uri,
            Some("invalid-bearer-token-000"),
            None,
        )
        .await;
    assert_eq!(st_401, StatusCode::UNAUTHORIZED);

    let (st_403, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.read_token),
            Some(json!({})),
        )
        .await;
    assert_eq!(st_403, StatusCode::FORBIDDEN);

    let put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_base64: base64::engine::general_purpose::STANDARD
            .encode(READINESS_POLICY_JSON.as_bytes()),
        content_sha256: READINESS_POLICY_SHA256.into(),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_put, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put).unwrap()),
        )
        .await;
    assert_eq!(st_put, StatusCode::CREATED);
    let act = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    for _ in 0..2 {
        let (st, _) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/policy-activations",
                    h.installation_id
                ),
                Some(&h.admin_token),
                Some(serde_json::to_value(&act).unwrap()),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Flood 70 unauthenticated requests within the same minute to verify 60/min cap.
    for _ in 0..70 {
        let (st, _) = h.call(Method::GET, &obs_uri, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    let db_path = h.aifm_service.store().db_path().to_path_buf();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count_kind = |kind: &str| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM aifm_audit_events WHERE kind = ?1",
                [kind],
                |r| r.get(0),
            )
            .unwrap()
        };
        let unauth_count = count_kind("auth.refused.unauthorized");
        assert!((1..=60).contains(&unauth_count), "unauth={unauth_count}");
        assert!(count_kind("auth.refused.forbidden") >= 1);
        assert!(count_kind("policy.activation.replayed") >= 1);
    }
    assert!(h.aifm_service.store().verify_audit_chain().is_ok());

    // 2. Delete the LAST row of aifm_audit_events (tail truncation) -> MUST be caught!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "DELETE FROM aifm_audit_events WHERE seq = (SELECT MAX(seq) FROM aifm_audit_events)",
            [],
        )
        .unwrap();
    }
    assert!(
        h.aifm_service.store().verify_audit_chain().is_err(),
        "tail truncation of aifm_audit_events MUST fail audit chain verification"
    );
    let seed_bytes = fs::read(&h.watched_policy_file).unwrap();
    assert!(
        restart_harness_service(&h, &seed_bytes, Policy::default_aifm(), None).is_err(),
        "restart MUST fail closed after audit tail truncation"
    );
}

#[tokio::test]
async fn reg_11_011_j05_omits_projected_token_injects_mission_env_and_requires_network_policy() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // 1. readiness-probe omits bootstrap initContainer & projected token volume
    //    and injects explicit mission env vars into worker.
    let probe_op = Uuid::new_v4();
    let probe_m = Uuid::new_v4();
    let probe_att = Uuid::new_v4();
    let probe_req = h.mission_request(
        probe_op,
        probe_m,
        probe_att,
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_probe, val_probe) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&probe_req).unwrap()),
        )
        .await;
    assert_eq!(st_probe, StatusCode::ACCEPTED);
    let probe_obs: MissionObservationV1 = serde_json::from_value(val_probe).unwrap();
    let probe_manifest = h.k8s.get_job_manifest(&probe_obs.job_name).unwrap();
    assert!(probe_manifest["spec"]["template"]["spec"]["initContainers"].is_null());
    assert!(
        !probe_manifest["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "identite-aifm")
    );
    let probe_env = probe_manifest["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap();
    assert!(
        probe_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_MISSION_ID" && e["value"] == probe_m.to_string() })
    );
    assert!(
        probe_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_ATTEMPT_ID" && e["value"] == probe_att.to_string() })
    );
    assert!(
        probe_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_OPERATION_ID" && e["value"] == probe_op.to_string() })
    );

    // 2. Removing deny-all egress NetworkPolicy blocks J05 with 503 SANDBOX_NOT_QUALIFIED.
    h.k8s.clear_network_policies();
    let j05_blocked = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        BASE_NOW + 600,
    );
    let (st_no_np, err_no_np) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_blocked).unwrap()),
        )
        .await;
    assert_eq!(st_no_np, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_no_np["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(err_no_np["retryable"], false);
    assert_eq!(h.k8s.job_create_calls(), 1);

    // 3. A permissive NetworkPolicy (non-empty egress rules) is ALSO refused.
    h.k8s.set_network_policies(vec![json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": { "name": "allow-egress", "namespace": K8S_NAMESPACE },
        "spec": { "podSelector": {}, "policyTypes": ["Egress"], "egress": [{}] }
    })]);
    let (st_open_np, err_open_np) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_blocked).unwrap()),
        )
        .await;
    assert_eq!(st_open_np, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_open_np["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h.k8s.job_create_calls(), 1);

    // 4. Installing a deny-all egress NetworkPolicy selecting ai-guard.ovpt.io/profile=j05
    //    unblocks J05 submission and renders zero projected token / initContainer + env vars.
    h.k8s.set_network_policies(vec![json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": { "name": "j05-deny-egress", "namespace": K8S_NAMESPACE },
        "spec": {
            "podSelector": { "matchLabels": { "ai-guard.ovpt.io/profile": "j05" } },
            "policyTypes": ["Egress"],
            "egress": []
        }
    })]);
    let j05_op = Uuid::new_v4();
    let j05_m = Uuid::new_v4();
    let j05_att = Uuid::new_v4();
    let j05_req = h.mission_request(
        j05_op,
        j05_m,
        j05_att,
        &pol.content_sha256,
        pol.policy_generation,
        "j05",
        BASE_NOW + 600,
    );
    let (st_ok, val_ok) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&j05_req).unwrap()),
        )
        .await;
    assert_eq!(st_ok, StatusCode::ACCEPTED);
    let j05_obs: MissionObservationV1 = serde_json::from_value(val_ok).unwrap();
    let j05_manifest = h.k8s.get_job_manifest(&j05_obs.job_name).unwrap();
    assert!(j05_manifest["spec"]["template"]["spec"]["initContainers"].is_null());
    assert!(
        !j05_manifest["spec"]["template"]["spec"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "identite-aifm")
    );
    let j05_env = j05_manifest["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap();
    assert!(
        j05_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_MISSION_ID" && e["value"] == j05_m.to_string() })
    );
}

#[tokio::test]
async fn reg_11_013_precondition_conflict_releases_quota_when_orig_pods_absent_without_deleting_foreign_job()
 {
    let h = TestHarness::new(1, true).await;
    let pol = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    let op1 = Uuid::new_v4();
    let req1 = h.mission_request(
        op1,
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st1, val1) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::ACCEPTED);
    let obs1: MissionObservationV1 = serde_json::from_value(val1).unwrap();
    let orig_uid = obs1.job_uid.clone().unwrap();

    // Replace the Job in K8s with a foreign UID while ZERO Pods belong to orig_uid.
    let foreign_uid = Uuid::new_v4().to_string();
    {
        let mut st = h.k8s.state.lock().unwrap();
        st.jobs.get_mut(&obs1.job_name).unwrap().uid = foreign_uid.clone();
    }

    // POST /remove hits 409 PreconditionConflict, re-reads Job + Pods, confirms
    // foreign UID holds the name and 0 Pods belong to orig_uid -> marks Removed,
    // releases quota, and NEVER deletes the foreign Job!
    let rm_req = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(orig_uid),
        pod_uid: None,
        reason: Some("foreign_recreation_cleanup".into()),
        data_workspace_id: None,
    };
    let (st_rm, val_rm) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&rm_req).unwrap()),
        )
        .await;
    assert_eq!(st_rm, StatusCode::ACCEPTED);
    let rm_obs: MissionObservationV1 = serde_json::from_value(val_rm).unwrap();
    assert!(rm_obs.cleanup_confirmed);
    assert!(rm_obs.resources_absent);
    let (st_get, get_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_get, StatusCode::OK);
    let get_obs: MissionObservationV1 = serde_json::from_value(get_val).unwrap();
    assert_eq!(get_obs.state, MissionOperationStateV1::Removed);
    assert!(get_obs.cleanup_confirmed);
    assert!(get_obs.resources_absent);
    assert_eq!(
        h.k8s
            .state
            .lock()
            .unwrap()
            .jobs
            .get(&obs1.job_name)
            .unwrap()
            .uid,
        foreign_uid,
        "foreign Job must remain untouched"
    );
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0
    );

    // Freed quota slot admits a fresh mission cleanly.
    let req2 = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st2, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req2).unwrap()),
        )
        .await;
    assert_eq!(st2, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn reg_11_014_mode2_owned_sources_query_string_400_and_error_schema() {
    let h = TestHarness::new(4, true).await;
    let owned_root = canonical_private_tempdir("aifm023-owned-m2-");
    let (owned_state, _db_path) =
        build_owned_sources_gateway_state(owned_root.path(), Policy::default());
    let mode2_owned_router = gateway_router(
        owned_state
            .with_aifm(Arc::clone(&h.aifm_service), Redactor::new(vec![]))
            .expect("attach AIFM with empty additional redactor"),
    );

    let qs_uri = format!(
        "/api/v1/installations/{}/policy-observation?unexpected=1",
        h.installation_id
    );
    let browser_response = mode2_owned_router
        .clone()
        .oneshot(
            Request::get(&qs_uri)
                .header(header::ORIGIN, "https://dashboard.example.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(browser_response.status(), StatusCode::FORBIDDEN);
    // Unauthenticated request with query string -> 401 UNAUTHORIZED (NOT 503 identity_unavailable).
    let resp_unauth = mode2_owned_router
        .clone()
        .oneshot(Request::get(&qs_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);
    let unauth_json: Value =
        serde_json::from_slice(&resp_unauth.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(unauth_json["schema_version"], AIFM_ERROR_V1);
    assert_eq!(unauth_json["code"], "UNAUTHORIZED");

    // Authenticated request with unexpected query string -> 400 INVALID_REQUEST (NOT 503).
    let resp_qs = mode2_owned_router
        .clone()
        .oneshot(
            Request::get(&qs_uri)
                .header(header::AUTHORIZATION, format!("Bearer {}", h.read_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_qs.status(), StatusCode::BAD_REQUEST);
    let qs_json: Value =
        serde_json::from_slice(&resp_qs.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(qs_json["schema_version"], AIFM_ERROR_V1);
    assert_eq!(qs_json["code"], "INVALID_REQUEST");

    // Valid Mode 2 request through owned_sources route_gate succeeds with 200 OK.
    let resp_ok = mode2_owned_router
        .oneshot(
            Request::get(format!(
                "/api/v1/installations/{}/policy-observation",
                h.installation_id
            ))
            .header(header::AUTHORIZATION, format!("Bearer {}", h.read_token))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn reg_11_016_config_scope_mismatch_inline_token_and_profile_aliases_rejected() {
    let h = TestHarness::new(4, true).await;
    let pol = h.observe_policy().await;

    // 1. Inline `"token"` in AifmMachineCredentialConfig JSON is rejected (token_file only).
    let inline_cred = json!({
        "credential_id": "inline-bad",
        "principal_id": Uuid::new_v4(),
        "tenant_id": h.tenant_id,
        "installation_id": h.installation_id,
        "role": "read",
        "token": "inline-secret-token-should-fail-00000"
    });
    assert!(
        serde_json::from_value::<AifmMachineCredentialConfig>(inline_cred).is_err(),
        "inline token must be rejected by strict serde schema"
    );

    // 2. Credential whose tenant_id or installation_id mismatches served options fails startup.
    let wrong_scope_dir = canonical_private_tempdir("aifm023-scope-");
    let seed_policy = Policy::default_aifm();
    let seed_bytes = serde_json::to_vec(&seed_policy).unwrap();
    let mismatched_creds = vec![AifmMachineCredentialConfig {
        credential_id: "cred-foreign".into(),
        principal_id: Uuid::new_v4(),
        tenant_id: h.tenant_id,
        installation_id: Uuid::new_v4(), // does not match options.installation_id!
        role: AifmMachineRole::Read,
        token_file: h.read_token_file.clone(),
        mtls_allowed_identities: Vec::new(),
    }];
    let scope_err = AifmService::new(
        &wrong_scope_dir.path().join("state"),
        AifmServiceRuntimeOptions {
            tenant_id: h.tenant_id,
            installation_id: h.installation_id,
            max_active_missions: 2,
            policy_freshness_window_seconds: 30,
            watched_policy_file: None,
            worker_service_account: WORKER_SA.into(),
            workload_issuer: WORKLOAD_ISSUER.into(),
            projected_token_audience: PROJECTED_AUDIENCE.into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: None,
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        },
        &mismatched_creds,
        seed_policy,
        &seed_bytes,
        h.k8s.backend(&h.pki),
        Arc::clone(&h.clock) as Arc<dyn AifmClock>,
        &Redactor::new(vec![]),
    );
    assert!(
        scope_err.is_err(),
        "mismatched credential installation_id/tenant_id must fail startup"
    );

    // 3. Removed profile aliases return 400 INVALID_REQUEST; only canonical names accepted.
    for alias in ["j05-gvisor", "abc-bootstrap", "readiness"] {
        let req = h.mission_request(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &pol.content_sha256,
            pol.policy_generation,
            alias,
            BASE_NOW + 600,
        );
        let (st, err) = h
            .call(
                Method::POST,
                &format!(
                    "/api/v1/installations/{}/mission-operations",
                    h.installation_id
                ),
                Some(&h.operator_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "alias {alias} must be rejected"
        );
        assert_eq!(err["code"], "INVALID_REQUEST", "alias {alias}");
    }
}

#[tokio::test]
async fn reg_11_017_startup_policy_file_drift_refused_for_file_source_allowed_for_api_source() {
    let h = TestHarness::new(4, true).await;
    let orig_seed_bytes = fs::read(&h.watched_policy_file).unwrap();
    let alt_policy_bytes = READINESS_POLICY_JSON.as_bytes().to_vec();
    let alt_policy = Policy::parse_strict_aifm(&alt_policy_bytes).unwrap();

    // 1. While active_policy_source == "file", restarting with a modified --policy
    //    file MUST fail closed instead of silently ignoring the disk change.
    private_write(&h.watched_policy_file, &alt_policy_bytes);
    assert!(
        restart_harness_service(
            &h,
            &alt_policy_bytes,
            alt_policy.clone(),
            Some(h.watched_policy_file.clone()),
        )
        .is_err(),
        "restart with modified --policy while active_policy_source=file must fail closed"
    );

    // Restore original disk seed file -> restart succeeds cleanly.
    private_write(&h.watched_policy_file, &orig_seed_bytes);
    assert!(
        restart_harness_service(
            &h,
            &orig_seed_bytes,
            Policy::default_aifm(),
            Some(h.watched_policy_file.clone()),
        )
        .is_ok()
    );

    // 2. Activate rev 7 via API (active_policy_source becomes "api").
    let put = PutPolicyRevisionRequestV1 {
        schema_version: POLICY_REVISION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_base64: base64::engine::general_purpose::STANDARD.encode(&alt_policy_bytes),
        content_sha256: READINESS_POLICY_SHA256.into(),
        profile: "readiness".into(),
        administrator_id: h.admin_principal_id,
    };
    let (st_put, _) = h
        .call(
            Method::PUT,
            &format!(
                "/api/v1/installations/{}/policy-revisions/7",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&put).unwrap()),
        )
        .await;
    assert_eq!(st_put, StatusCode::CREATED);
    let act = PolicyActivationRequestV1 {
        schema_version: POLICY_ACTIVATION_REQUEST_V1.into(),
        operation_id: Uuid::new_v4(),
        revision: 7,
        content_sha256: READINESS_POLICY_SHA256.into(),
        expected_generation: 1,
        administrator_id: h.admin_principal_id,
    };
    let (st_act, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/policy-activations",
                h.installation_id
            ),
            Some(&h.admin_token),
            Some(serde_json::to_value(&act).unwrap()),
        )
        .await;
    assert_eq!(st_act, StatusCode::OK);

    // Now restarting with a DIFFERENT --policy seed file on disk succeeds, keeps
    // durable API rev 7 (gen 2), and reports replica_divergent == false!
    let (restarted_svc, restarted_live, _) = restart_harness_service(
        &h,
        &orig_seed_bytes,
        Policy::default_aifm(),
        Some(h.watched_policy_file.clone()),
    )
    .expect("restart with superseded seed --policy must succeed when source=api");
    assert_eq!(restarted_live.load().generation, 2);
    assert_eq!(restarted_live.load().revision, "7");
    let obs = restarted_svc
        .evaluate_policy_state(h.clock.get(), true)
        .unwrap();
    assert!(!obs.replica_divergent);
    assert_eq!(obs.policy_generation, 2);
}

#[tokio::test]
async fn reg_12b_002_body_size_413_slow_body_408_and_per_credential_429() {
    let h = TestHarness::new(4, true).await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // 1. Declared Content-Length > 64 KiB immediately returns 413 PAYLOAD_TOO_LARGE
    //    without polling the request body.
    let declared_oversize = Request::builder()
        .method(Method::POST)
        .uri(&submit_uri)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", h.operator_token),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "70000")
        .body(Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap();
    let resp_413_cl = h.router.clone().oneshot(declared_oversize).await.unwrap();
    assert_eq!(resp_413_cl.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body_413_cl: Value =
        serde_json::from_slice(&resp_413_cl.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(body_413_cl["code"], "PAYLOAD_TOO_LARGE");

    // 2. Chunked/streaming body (no Content-Length) exceeding 64 KiB returns 413 PAYLOAD_TOO_LARGE.
    let oversized_chunk = axum::body::Bytes::from(vec![b' '; 70_000]);
    let chunked_oversize = Request::builder()
        .method(Method::POST)
        .uri(&submit_uri)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", h.operator_token),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(futures_util::stream::iter([Ok::<
            axum::body::Bytes,
            std::io::Error,
        >(
            oversized_chunk,
        )])))
        .unwrap();
    let resp_413_chunked = h.router.clone().oneshot(chunked_oversize).await.unwrap();
    assert_eq!(resp_413_chunked.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Per-credential concurrency cap (16): 16 in-flight requests occupy all slots
    //    for operator_token -> 17th gets 429 TOO_MANY_REQUESTS (retryable=true),
    //    while read_token remains unaffected (200 OK).
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    let mut holders = Vec::new();
    for _ in 0..16 {
        let router = h.router.clone();
        let uri = submit_uri.clone();
        let auth = format!("Bearer {}", h.operator_token);
        let stx = started_tx.clone();
        let rrx = release_rx.clone();
        holders.push(tokio::spawn(async move {
            let body = Body::from_stream(futures_util::stream::unfold(
                Some((stx, rrx)),
                |state| async move {
                    let (stx, mut rrx) = state?;
                    let _ = stx.send(());
                    let _ = rrx.wait_for(|released| *released).await;
                    Some((
                        Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from_static(
                            b"{}",
                        )),
                        None,
                    ))
                },
            ));
            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(header::AUTHORIZATION, auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        }));
    }
    for _ in 0..16 {
        started_rx.recv().await.expect("holder entered body read");
    }

    let (st_17th, err_17th) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(json!({})),
        )
        .await;
    assert_eq!(st_17th, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err_17th["code"], "TOO_MANY_REQUESTS");
    assert_eq!(err_17th["retryable"], true);

    // Independent credential (`read_token`) is NOT blocked by `operator_token` saturation.
    let obs = h.observe_policy().await;
    assert_eq!(obs.policy_generation, 1);

    // Release all 16 holders and verify slots return cleanly.
    release_tx.send(true).unwrap();
    for holder in holders {
        assert_eq!(holder.await.unwrap(), StatusCode::BAD_REQUEST);
    }
    let (st_recovered, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(json!({})),
        )
        .await;
    assert_eq!(st_recovered, StatusCode::BAD_REQUEST);

    // 4. Slow/stalled request body times out after 10s with 408 REQUEST_TIMEOUT (retryable=true).
    let slow_started = std::time::Instant::now();
    let slow_req = Request::builder()
        .method(Method::POST)
        .uri(&submit_uri)
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", h.operator_token),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >()))
        .unwrap();
    let resp_408 = h.router.clone().oneshot(slow_req).await.unwrap();
    assert!(
        slow_started.elapsed() < std::time::Duration::from_secs(15),
        "slow body must time out promptly at ~10s, not hang: {:?}",
        slow_started.elapsed()
    );
    assert_eq!(resp_408.status(), StatusCode::REQUEST_TIMEOUT);
    let body_408: Value =
        serde_json::from_slice(&resp_408.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body_408["code"], "REQUEST_TIMEOUT");
    assert_eq!(body_408["retryable"], true);
}

#[tokio::test]
async fn upgraded_v1_companion_preserves_history_and_allows_distinct_mission_attempts() {
    let h = TestHarness::new(1, true).await;
    let policy = h.observe_policy().await;
    let first = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy.content_sha256,
        policy.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    h.k8s.state.lock().unwrap().next_create_error_status = Some(StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&first).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let current = h.aifm_service.store();
    let meta = current.active_policy_meta().unwrap();
    let audit_count = current.verify_audit_chain().unwrap();

    // CDX-GUARD-022: Legacy v1 companion databases (`user_version = 1` or older schemas)
    // MUST be refused fail-closed on open WITHOUT modifying a single byte on disk (zero
    // in-place migration or schema adoption in V1).
    let legacy_root = canonical_private_tempdir("aifm023-v1-legacy-refused-");
    let legacy_path = legacy_root.path().join("aifm_control.sqlite");
    private_write(&legacy_path, &[]);
    let source = rusqlite::Connection::open(current.db_path()).unwrap();
    source
        .execute("VACUUM INTO ?1", [legacy_path.to_str().unwrap()])
        .unwrap();
    drop(source);
    let legacy_db = rusqlite::Connection::open(&legacy_path).unwrap();
    legacy_db
        .execute_batch("PRAGMA journal_mode = DELETE; PRAGMA user_version = 1;")
        .unwrap();
    drop(legacy_db);
    let bytes_before = std::fs::read(&legacy_path).unwrap();
    let refused = AifmStore::open(
        legacy_root.path(),
        h.installation_id,
        h.tenant_id,
        &meta.content_json,
        &meta.content_sha256,
        &meta.source,
        BASE_NOW,
        Redactor::new(vec![]),
    );
    assert!(
        refused.is_err(),
        "CDX-GUARD-022: legacy user_version=1 AIFM SQLite store MUST be refused fail-closed"
    );
    let bytes_after = std::fs::read(&legacy_path).unwrap();
    assert_eq!(
        bytes_before, bytes_after,
        "CDX-GUARD-022: refused legacy SQLite store MUST remain byte-for-byte identical on disk"
    );
    assert!(
        !legacy_root.path().join("aifm_control.sqlite-wal").exists(),
        "CDX-GUARD-022: refused legacy open must not create WAL sidecar"
    );

    // Current V1 store (user_version = 2) reopens cleanly and preserves audit chain & replay.
    let v2_root = canonical_private_tempdir("aifm023-v2-reopen-");
    let v2_path = v2_root.path().join("aifm_control.sqlite");
    private_write(&v2_path, &[]);
    let source2 = rusqlite::Connection::open(current.db_path()).unwrap();
    source2
        .execute("VACUUM INTO ?1", [v2_path.to_str().unwrap()])
        .unwrap();
    drop(source2);
    let open = || {
        AifmStore::open(
            v2_root.path(),
            h.installation_id,
            h.tenant_id,
            &meta.content_json,
            &meta.content_sha256,
            &meta.source,
            BASE_NOW,
            Redactor::new(vec![]),
        )
        .unwrap()
    };
    let reopened = open();
    assert_eq!(reopened.verify_audit_chain().unwrap(), audit_count);
    let historical = reopened
        .get_operation(h.installation_id, h.tenant_id, first.operation_id)
        .unwrap()
        .unwrap();
    assert!(historical.terminal && !historical.quota_held);
    assert_eq!(historical.request, first);

    let reserve = |store: &AifmStore, req: &MissionOperationRequestV1| {
        let hash = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(canonical_ascii_json(
                &serde_json::to_value(req).unwrap()
            )))
        );
        store.reserve_mission_operation(
            h.installation_id,
            h.tenant_id,
            "operator",
            req,
            &hash,
            policy.policy_generation,
            "cluster",
            "mission-ns",
            &deterministic_job_name(req.mission.mission_id, req.mission.attempt_id, 1),
            1,
            None,
            BASE_NOW,
        )
    };
    reserve(&reopened, &first).expect("exact replay matches the historical HTTP request digest");
    let mut next = first.clone();
    next.operation_id = Uuid::new_v4();
    let duplicate = reserve(&reopened, &next);
    assert!(
        matches!(
            duplicate,
            Err(agentsandbox::aifm::AifmStoreError::Conflict(_))
        ),
        "a different operation cannot reuse the historical attempt"
    );
    next.mission.attempt_id = Uuid::new_v4();
    reserve(&reopened, &next).expect("a new attempt may retry the same completed mission");
    assert_eq!(
        reopened
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );
    drop(reopened);
    let again = open();
    reserve(&again, &next).expect("exact retries remain idempotent after the next restart");
    assert_eq!(again.verify_audit_chain().unwrap(), audit_count + 1);
    assert_eq!(
        again
            .get_operation_by_mission(h.installation_id, h.tenant_id, first.mission.mission_id)
            .unwrap()
            .unwrap()
            .operation_id,
        next.operation_id
    );
}

#[tokio::test]
async fn reg_sec02_owned_mode1_rejects_unredacted_aifm_attachment_and_screens_aifm_tokens() {
    let h = TestHarness::new(4, true).await;
    let aifm_redactor = Redactor::new(vec![
        h.read_token.clone(),
        h.admin_token.clone(),
        h.operator_token.clone(),
    ]);

    // 1. Fail-closed: attaching AIFM onto an owned_sources GatewayState
    // whose Store was opened without AIFM secrets must be refused.
    let unredacted_root = canonical_private_tempdir("aifm023-sec02-unredacted-");
    let (unredacted_state, _) =
        build_owned_sources_gateway_state(unredacted_root.path(), Policy::default());
    let err = match unredacted_state.with_aifm(Arc::clone(&h.aifm_service), aifm_redactor.clone()) {
        Ok(_) => panic!("owned GatewayState without AIFM redaction coverage must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("owned source redaction must cover AIFM secrets"),
        "unexpected error: {err:#}"
    );

    // 2. When opened with AIFM redaction merged before open_owned_gateway
    // (matching serve_owned_human_gateway), with_aifm succeeds and Mode 1
    // POST /api/v1/human/owned/sessions/messages rejects Mode 2 AIFM tokens
    // with 400 content_requires_redaction and never persists them in SQLite.
    let merged_root = canonical_private_tempdir("aifm023-sec02-merged-");
    let (merged_state, db_path, human_bearer) = build_owned_sources_gateway_state_with_redactor(
        merged_root.path(),
        Policy::default(),
        aifm_redactor.clone(),
        true,
    );
    let human_bearer = human_bearer.expect("initial local operator bearer");
    let router = gateway_router(
        merged_state
            .with_aifm(Arc::clone(&h.aifm_service), aifm_redactor)
            .expect("owned GatewayState with AIFM redaction coverage accepts attachment"),
    );

    let ctx_resp = router
        .clone()
        .oneshot(
            Request::get("/api/v1/human/identity")
                .header(header::AUTHORIZATION, format!("Bearer {human_bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ctx_resp.status(), StatusCode::OK);
    let ctx_json: Value =
        serde_json::from_slice(&ctx_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let context_id = ctx_json["contexts"][0]["id"]
        .as_str()
        .expect("first owned human context id")
        .to_string();

    // Positive control: Mode 2 AIFM operator_token inside a Mode 1 prompt -> 400 content_requires_redaction.
    let leaked_body = serde_json::json!({
        "version": 1,
        "operation_id": Uuid::new_v4(),
        "session_id": Uuid::new_v4(),
        "expected_input_epoch": 1,
        "content": format!("inspect deployment with {}", h.operator_token),
    });
    let leak_resp = router
        .clone()
        .oneshot(
            Request::post("/api/v1/human/owned/sessions/messages")
                .header(header::AUTHORIZATION, format!("Bearer {human_bearer}"))
                .header("x-aiguard-context", &context_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&leaked_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(leak_resp.status(), StatusCode::BAD_REQUEST);
    let leak_json: Value =
        serde_json::from_slice(&leak_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(leak_json["error"]["code"], "content_requires_redaction");

    // Negative control: clean text passes the redaction check and reaches session authorization.
    let clean_body = serde_json::json!({
        "version": 1,
        "operation_id": Uuid::new_v4(),
        "session_id": Uuid::new_v4(),
        "expected_input_epoch": 1,
        "content": "echo hello-world",
    });
    let clean_resp = router
        .oneshot(
            Request::post("/api/v1/human/owned/sessions/messages")
                .header(header::AUTHORIZATION, format!("Bearer {human_bearer}"))
                .header("x-aiguard-context", &context_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&clean_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let clean_json: Value =
        serde_json::from_slice(&clean_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_ne!(clean_json["error"]["code"], "content_requires_redaction");

    // Raw Mode 1 SQLite bytes must never contain any Mode 2 AIFM bearer token.
    let raw_db = std::fs::read(&db_path).expect("read Mode 1 SQLite bytes");
    for secret in [&h.read_token, &h.admin_token, &h.operator_token] {
        assert!(
            !raw_db.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "Mode 2 AIFM bearer token must never persist in Mode 1 SQLite store"
        );
    }
}

#[tokio::test]
async fn worker_v2_profiles_real_tls_k8s_preflight_manifest_mounts_and_aifm023_non_regression() {
    // 1. Fail-closed when worker_mtls_secret_name is not configured (0 Job created).
    let h_no_mtls = TestHarness::new(4, true).await;
    let obs_no_mtls = h_no_mtls.observe_policy().await;
    let submit_no_mtls = format!(
        "/api/v1/installations/{}/mission-operations",
        h_no_mtls.installation_id
    );
    let req_no_mtls = h_no_mtls.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &obs_no_mtls.content_sha256,
        obs_no_mtls.policy_generation,
        "worker-v2",
        BASE_NOW + 600,
    );
    let (st_no_mtls, err_no_mtls) = h_no_mtls
        .call(
            Method::POST,
            &submit_no_mtls,
            Some(&h_no_mtls.operator_token),
            Some(serde_json::to_value(&req_no_mtls).unwrap()),
        )
        .await;
    assert_eq!(st_no_mtls, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_no_mtls["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h_no_mtls.k8s.job_create_calls(), 0);

    // 2. Fail-closed when configured RuntimeClass handler is unconfined `runc` (0 Job created).
    let h_runc = TestHarness::new_configured(
        4,
        Some(("default-runc", "runc")),
        Some(("default-runc", "runc")),
        Some("unleash-worker-mtls"),
    )
    .await;
    let obs_runc = h_runc.observe_policy().await;
    let submit_runc = format!(
        "/api/v1/installations/{}/mission-operations",
        h_runc.installation_id
    );
    let req_runc = h_runc.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &obs_runc.content_sha256,
        obs_runc.policy_generation,
        "worker-v2-j05",
        BASE_NOW + 600,
    );
    let (st_runc, err_runc) = h_runc
        .call(
            Method::POST,
            &submit_runc,
            Some(&h_runc.operator_token),
            Some(serde_json::to_value(&req_runc).unwrap()),
        )
        .await;
    assert_eq!(st_runc, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_runc["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h_runc.k8s.job_create_calls(), 0);

    // 3. Qualified Kata (`kata-qemu`) + worker_mtls_secret_name + bounded C12 NetworkPolicy:
    //    test worker-v2, worker-v2-j05 (worker-v2-web refused per OPUS-031) AND non-regression of bootstrap-abc-v1 + j05.
    let h = TestHarness::new_configured(
        8,
        Some(("kata-containers", "kata-qemu")),
        Some(("kata-containers", "kata-qemu")),
        Some("unleash-worker-mtls"),
    )
    .await;
    h.aifm_service
        .attach_egress_policy(test_c12_egress_policy())
        .unwrap();
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    // 3a. Missing NetworkPolicy blocks worker-v2 fail-closed (0 Job created).
    h.k8s.clear_network_policies();
    let req_no_np = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2",
        BASE_NOW + 600,
    );
    let (st_no_np, err_no_np) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req_no_np).unwrap()),
        )
        .await;
    assert_eq!(st_no_np, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_no_np["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h.k8s.job_create_calls(), 0);

    // 3b. Additive wildcard 0.0.0.0/0 policy alongside deny-all blocks worker-v2 fail-closed.
    h.k8s.set_network_policies(vec![
        default_deny_all_egress_network_policy(),
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "bad-wildcard", "namespace": K8S_NAMESPACE },
            "spec": {
                "podSelector": {},
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }],
                    "ports": [{ "protocol": "TCP", "port": 443 }]
                }]
            }
        }),
    ]);
    let req_wild = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2-web",
        BASE_NOW + 600,
    );
    let (st_wild, err_wild) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req_wild).unwrap()),
        )
        .await;
    assert_eq!(st_wild, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_wild["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h.k8s.job_create_calls(), 0);

    // 3c. Install baseline deny-all + narrow pinned AIFM C12 mTLS allow policy -> worker-v2 and
    //     worker-v2-j05 succeed over real TLS KubernetesJobBackend; worker-v2-web is refused (OPUS-031).
    h.k8s.set_network_policies(vec![
        default_deny_all_egress_network_policy(),
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "allow-aifm-c12-mtls", "namespace": K8S_NAMESPACE },
            "spec": {
                "podSelector": {
                    "matchExpressions": [{
                        "key": "ai-guard.ovpt.io/egress-mode",
                        "operator": "In",
                        "values": ["c12-only", "c12-and-web-permits"]
                    }]
                },
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "aifm-system" } },
                        "podSelector": { "matchLabels": { "app": "aifm-c12" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8443 }]
                }]
            }
        }),
    ]);

    for (profile_name, expected_egress_mode, expected_mem) in [
        ("worker-v2", "c12-only", "2048Mi"),
        ("worker-v2-j05", "c12-only", "4096Mi"),
    ] {
        let req = h.mission_request(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &policy_obs.content_sha256,
            policy_obs.policy_generation,
            profile_name,
            BASE_NOW + 600,
        );
        let (st, val) = h
            .call(
                Method::POST,
                &submit_uri,
                Some(&h.operator_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        assert_eq!(
            st,
            StatusCode::ACCEPTED,
            "profile {profile_name} failed: {val}"
        );
        let job_name = val["job_name"].as_str().unwrap();
        let manifest = h
            .k8s
            .get_job_manifest(job_name)
            .expect("created worker-v2 Job manifest");
        assert_eq!(
            manifest["metadata"]["labels"]["ai-guard.ovpt.io/profile"],
            profile_name
        );
        assert_eq!(
            manifest["metadata"]["labels"]["ai-guard.ovpt.io/egress-mode"],
            expected_egress_mode
        );
        let pod_spec = &manifest["spec"]["template"]["spec"];
        assert_eq!(pod_spec["automountServiceAccountToken"], false);
        assert_eq!(pod_spec["runtimeClassName"], "kata-containers");
        assert!(pod_spec.get("initContainers").is_none());
        let worker = &pod_spec["containers"][0];
        assert_eq!(worker["resources"]["limits"]["memory"], expected_mem);
        let mounts = worker["volumeMounts"].as_array().unwrap();
        assert!(mounts.iter().any(|m| {
            m["name"] == "identite-aifm"
                && m["mountPath"] == "/run/aifm/identity"
                && m["readOnly"] == true
        }));
        assert!(mounts.iter().any(|m| {
            m["name"] == "identite-mtls-worker"
                && m["mountPath"] == "/run/aifm/mtls"
                && m["readOnly"] == true
        }));
        let env = worker["env"].as_array().unwrap();
        assert!(env.iter().any(|e| {
            e["name"] == "AIGUARD_BEARER_TOKEN_PATH" && e["value"] == "/run/aifm/identity/token"
        }));
        assert!(env.iter().any(|e| {
            e["name"] == "AIGUARD_WORKER_EGRESS_MODE" && e["value"] == expected_egress_mode
        }));
        assert_eq!(
            worker["args"],
            json!([
                "worker",
                "mission",
                "--state-dir",
                "/dev/shm/unleash-mission"
            ])
        );
        assert!(env.iter().any(|e| {
            e["name"] == "AIGUARD_C12_BASE_URL"
                && e["value"] == "https://aifm-c12.aifm-system.svc.cluster.local:8443"
        }));
        assert!(env.iter().any(|e| {
            e["name"] == "AIGUARD_POLICY_DIGEST" && e["value"] == policy_obs.content_sha256
        }));
    }

    // 3d. Non-regression on the SAME gateway (with worker_mtls_secret_name configured):
    //     bootstrap-abc-v1 isolates projected token to bootstrap initContainer & omits mTLS Secret;
    //     j05 omits BOTH projected token and mTLS Secret.
    let req_bs = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (st_bs, val_bs) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req_bs).unwrap()),
        )
        .await;
    assert_eq!(st_bs, StatusCode::ACCEPTED);
    let bs_manifest = h
        .k8s
        .get_job_manifest(val_bs["job_name"].as_str().unwrap())
        .unwrap();
    let bs_pod = &bs_manifest["spec"]["template"]["spec"];
    assert!(
        bs_pod["initContainers"][0]["volumeMounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "identite-aifm")
    );
    let bs_worker_mounts = bs_pod["containers"][0]["volumeMounts"].as_array().unwrap();
    assert!(
        !bs_worker_mounts
            .iter()
            .any(|m| m["name"] == "identite-aifm" || m["name"] == "identite-mtls-worker")
    );

    let req_j05 = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "j05",
        BASE_NOW + 600,
    );
    let (st_j05, val_j05) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req_j05).unwrap()),
        )
        .await;
    assert_eq!(st_j05, StatusCode::ACCEPTED);
    let j05_manifest = h
        .k8s
        .get_job_manifest(val_j05["job_name"].as_str().unwrap())
        .unwrap();
    let j05_pod = &j05_manifest["spec"]["template"]["spec"];
    assert!(j05_pod.get("initContainers").is_none());
    let j05_worker_mounts = j05_pod["containers"][0]["volumeMounts"].as_array().unwrap();
    assert!(
        !j05_worker_mounts
            .iter()
            .any(|m| m["name"] == "identite-aifm" || m["name"] == "identite-mtls-worker")
    );
}

#[test]
fn aifm_config_requires_a_server_egress_policy_at_decode_time() {
    let raw = include_str!("../docs/examples/aifm-config.example.json");
    let mut config: serde_json::Value = serde_json::from_str(raw).unwrap();
    serde_json::from_value::<AifmConfigV1>(config.clone()).unwrap();
    config.as_object_mut().unwrap().remove("egress_policy");
    assert!(serde_json::from_value::<AifmConfigV1>(config.clone()).is_err());
    config["egress_policy"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<AifmConfigV1>(config).is_err());
}

#[test]
fn example_aifm_config_validates_directly_and_accepts_dotted_mtls_secret_name() {
    let raw = include_str!("../docs/examples/aifm-config.example.json");
    let mut cfg: AifmConfigV1 =
        serde_json::from_str(raw).expect("docs/examples/aifm-config.example.json must deserialize");
    cfg.validate()
        .expect("docs/examples/aifm-config.example.json must pass AifmConfigV1::validate");

    // Dotted RFC 1123 DNS subdomain Secret names are valid in Kubernetes.
    cfg.kubernetes.worker_mtls_secret_name = Some("unleash.worker.mtls".into());
    cfg.validate()
        .expect("dotted worker_mtls_secret_name must pass validation");

    // Invalid Secret names fail closed.
    for bad in [
        "",
        "UPPER",
        "unleash..mtls",
        ".leading",
        "trailing.",
        "../etc",
    ] {
        cfg.kubernetes.worker_mtls_secret_name = Some(bad.into());
        assert!(
            cfg.validate().is_err(),
            "bad worker_mtls_secret_name '{bad}' must fail AifmConfigV1::validate"
        );
    }
}

#[tokio::test]
async fn worker_v2_real_tls_suspend_resume_pod2_and_forbidden_audience_preflight() {
    // 1. Forbidden Kubernetes API audience is rejected pre-reservation on worker-v2
    //    (503 SANDBOX_NOT_QUALIFIED, 0 Job created, 0 operation row stored).
    {
        let root = canonical_private_tempdir("aifm023-bad-aud-");
        let state_dir = root.path().join("aifm-state");
        let watched_policy_file = root.path().join("policy.json");
        let aifm_seed_policy = Policy::default_aifm();
        let policy_bytes = serde_json::to_vec_pretty(&aifm_seed_policy).unwrap();
        private_write(&watched_policy_file, &policy_bytes);

        let tenant_id = Uuid::parse_str("00000001-abcd-4abc-8123-000000000001").unwrap();
        let installation_id = Uuid::parse_str("00000004-abcd-4abc-8123-000000000001").unwrap();
        let op_token = "aifm023-op-badaud-0000000000000000000001".to_owned();
        let op_token_file = root.path().join("op.token");
        private_write(&op_token_file, format!("{op_token}\n").as_bytes());

        let pki = TestPki::create().await;
        let k8s = MockK8sServer::start(&pki).await;
        k8s.set_runtime_class("gvisor", "runsc");
        let clock = ManualClock::new(BASE_NOW);
        let credentials = vec![AifmMachineCredentialConfig {
            credential_id: "cred-op".into(),
            principal_id: Uuid::parse_str("00000012-abcd-4abc-8123-000000000001").unwrap(),
            tenant_id,
            installation_id,
            role: AifmMachineRole::MissionOperator,
            token_file: op_token_file,
            mtls_allowed_identities: Vec::new(),
        }];
        let options = AifmServiceRuntimeOptions {
            tenant_id,
            installation_id,
            max_active_missions: 2,
            policy_freshness_window_seconds: 30,
            watched_policy_file: Some(watched_policy_file),
            worker_service_account: WORKER_SA.into(),
            workload_issuer: WORKLOAD_ISSUER.into(),
            projected_token_audience: "https://kubernetes.default.svc:443".into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: Some("unleash.worker.mtls".into()),
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        };
        let (service, _, redactor) = AifmService::new(
            &state_dir,
            options,
            &credentials,
            aifm_seed_policy,
            &policy_bytes,
            k8s.backend(&pki),
            Arc::clone(&clock) as Arc<dyn AifmClock>,
            &Redactor::new(vec![]),
        )
        .expect("construct service");
        let store = Arc::new(
            Store::open(
                &root.path().join("mode1.sqlite"),
                Redactor::new(vec![]),
                1000,
            )
            .unwrap(),
        );
        let router = gateway_router(
            GatewayState::new(
                store,
                "runner-standalone-token-00000000000001".into(),
                "viewer-standalone-token-000000000001".into(),
                Policy::default(),
                None,
                Redactor::new(vec![]),
            )
            .with_aifm(Arc::clone(&service), redactor)
            .unwrap(),
        );
        let policy_sha = canonical_policy_sha256(&policy_bytes);
        let op_id = Uuid::new_v4();
        let req = MissionOperationRequestV1 {
            schema_version: MISSION_OPERATION_REQUEST_V1.into(),
            operation_id: op_id,
            mission: MissionAssignmentV1 {
                mission_id: Uuid::new_v4(),
                tenant_id,
                project_id: Uuid::new_v4(),
                run_id: Uuid::new_v4(),
                attempt_id: Uuid::new_v4(),
                generation: 1,
                workflow: "workflow_run".into(),
                revision: 1,
                installation_id,
                policy_digest: policy_sha,
                image_digest: IMAGE_DIGEST.into(),
                expires_at: BASE_NOW + 600,
                data_workspace_id: None,
                data_workspace_slug: None,
            },
            workflow_digest: ABC_V7_SHA256.into(),
            expected_policy_generation: 1,
            profile: "worker-v2".into(),
            source_commit: SOURCE_COMMIT.into(),
        };
        let http_req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/api/v1/installations/{installation_id}/mission-operations"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&req).unwrap()))
            .unwrap();
        let resp = router.oneshot(http_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let err: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(err["code"], "SANDBOX_NOT_QUALIFIED");
        assert_eq!(k8s.job_create_calls(), 0);
        assert!(
            service
                .store()
                .get_operation(installation_id, tenant_id, op_id)
                .unwrap()
                .is_none(),
            "forbidden audience preflight must refuse BEFORE persisting a mission row"
        );
    }

    // 2. Full real-TLS HTTP worker-v2 suspend-for-approval -> Pod 1 destruction + quota release
    //    -> Pod 2 resume with JobResumeContextV1 + dotted Secret mount + distinct Pod 2 UID
    //    -> forced pod_uid_reused_across_resume auto-cleanup.
    let h = TestHarness::new_configured(
        1,
        Some(("gvisor", "runsc")),
        Some(("gvisor", "runsc")),
        Some("unleash.worker.mtls"),
    )
    .await;
    h.aifm_service
        .attach_egress_policy(test_c12_egress_policy())
        .unwrap();
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    let mission_id = Uuid::new_v4();
    let attempt1_id = Uuid::new_v4();
    let op1_id = Uuid::new_v4();
    let req1 = h.mission_request(
        op1_id,
        mission_id,
        attempt1_id,
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2",
        BASE_NOW + 600,
    );
    let (st1, obs1) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st1, StatusCode::ACCEPTED, "worker-v2 op1 failed: {obs1}");
    let job1_name = obs1["job_name"].as_str().unwrap().to_owned();
    let job1_uid = obs1["job_uid"].as_str().unwrap().to_owned();

    // Enroll Pod 1 and observe it over GET /mission-operations/{op1}.
    let pod1_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{job1_name}-pod1"),
        namespace: K8S_NAMESPACE.into(),
        uid: pod1_uid.clone(),
        owner_job_name: job1_name.clone(),
        owner_job_uid: job1_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-08T20:00:00Z".into()),
    });
    h.clock.advance(5);
    let op1_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1_id}",
        h.installation_id
    );
    let (st_get1, get1) = h
        .call(Method::GET, &op1_uri, Some(&h.read_token), None)
        .await;
    assert_eq!(st_get1, StatusCode::OK);
    assert_eq!(get1["state"], "pod_observed");
    assert_eq!(get1["pod_uid"], pod1_uid);

    // Quota max_active_missions=1 is held while Pod 1 is active.
    let quota_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2",
        BASE_NOW + 600,
    );
    let (st_q, err_q) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&quota_req).unwrap()),
        )
        .await;
    assert_eq!(st_q, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err_q["code"], "QUOTA_EXCEEDED");

    // Suspend for approval -> Job 1 & Pod 1 destroyed immediately, quota freed!
    let approval_req_id = "appr_v1_0123456789abcdef0123456789abcdef";
    let approval_digest = format!("sha256:{}", "a".repeat(64));
    let ckpt_sha = format!("sha256:{}", "c".repeat(64));
    let suspend_req = MissionSuspendForApprovalRequestV1 {
        schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(job1_uid),
        pod_uid: Some(pod1_uid.clone()),
        approval_request_id: approval_req_id.into(),
        approval_digest: approval_digest.clone(),
        checkpoint_sha256: ckpt_sha.clone(),
        checkpoint_generation: 1,
        approval_expires_at: Some(BASE_NOW + 300),
        reason: Some("require_approval".into()),
        data_workspace_id: None,
    };
    let suspend_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1_id}/suspend-for-approval",
        h.installation_id
    );
    let (st_susp, obs_susp) = h
        .call(
            Method::POST,
            &suspend_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&suspend_req).unwrap()),
        )
        .await;
    assert_eq!(st_susp, StatusCode::OK, "suspend failed: {obs_susp}");
    assert_eq!(obs_susp["state"], "suspended_for_approval");
    assert_eq!(obs_susp["cleanup_confirmed"], true);
    assert_eq!(obs_susp["resources_absent"], true);
    assert_eq!(h.k8s.remaining_pod_count(), 0);

    // Resume onto brand-new Pod 2 using the freed quota slot!
    let op2_id = Uuid::new_v4();
    let attempt2_id = Uuid::new_v4();
    let resume_req = MissionResumeRequestV1 {
        schema_version: MISSION_RESUME_REQUEST_V1.into(),
        resume_operation_id: op2_id,
        resume_attempt_id: attempt2_id,
        expected_generation: 1,
        expected_policy_generation: policy_obs.policy_generation,
        policy_digest: policy_obs.content_sha256.clone(),
        approval_request_id: approval_req_id.into(),
        approval_digest,
        approval_id: "appr_res_0001".into(),
        approver_id: "human-approver-1".into(),
        approved_at: BASE_NOW + 10,
        checkpoint_sha256: ckpt_sha.clone(),
        checkpoint_generation: 1,
        expires_at: BASE_NOW + 600,
        data_workspace_id: None,
    };
    let resume_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1_id}/resume",
        h.installation_id
    );
    let (st_res, obs_res) = h
        .call(
            Method::POST,
            &resume_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&resume_req).unwrap()),
        )
        .await;
    assert_eq!(st_res, StatusCode::ACCEPTED, "resume failed: {obs_res}");
    let job2_name = obs_res["job_name"].as_str().unwrap().to_owned();
    let job2_uid = obs_res["job_uid"].as_str().unwrap().to_owned();
    assert_eq!(obs_res["previous_pod_uid"], pod1_uid);

    // Inspect Job 2 manifest: carries BOTH worker-v2 projected token + dotted mTLS Secret AND
    // JobResumeContextV1 labels/annotations/env vars with zero secrets.
    let job2_manifest = h.k8s.get_job_manifest(&job2_name).unwrap();
    assert_eq!(
        job2_manifest["metadata"]["labels"]["ai-guard.ovpt.io/profile"],
        "worker-v2"
    );
    assert_eq!(
        job2_manifest["metadata"]["labels"]["ai-guard.ovpt.io/execution-mode"],
        "resume"
    );
    assert_eq!(
        job2_manifest["metadata"]["labels"]["ai-guard.ovpt.io/resumed-from-operation-id"],
        op1_id.to_string()
    );
    assert_eq!(
        job2_manifest["metadata"]["annotations"]["ai-guard.ovpt.io/checkpoint-sha256"],
        ckpt_sha
    );
    let pod2_spec = &job2_manifest["spec"]["template"]["spec"];
    assert!(pod2_spec.get("initContainers").is_none());
    let mtls_vol = pod2_spec["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "identite-mtls-worker")
        .expect("worker mTLS Secret volume present on Pod 2");
    assert_eq!(mtls_vol["secret"]["secretName"], "unleash.worker.mtls");
    let worker2_env = pod2_spec["containers"][0]["env"].as_array().unwrap();
    assert!(worker2_env.iter().any(|e| {
        e["name"] == "AIGUARD_BEARER_TOKEN_PATH" && e["value"] == "/run/aifm/identity/token"
    }));
    // CDX-SYS-005: Verify non-secret tenant, audience, and Downward API Pod UID env vars.
    assert!(
        worker2_env
            .iter()
            .any(|e| { e["name"] == "AIGUARD_TENANT_ID" && e["value"] == h.tenant_id.to_string() })
    );
    assert!(worker2_env.iter().any(|e| {
        e["name"] == "AIGUARD_TOKEN_AUDIENCE" && e["value"].as_str().is_some_and(|s| !s.is_empty())
    }));
    assert!(worker2_env.iter().any(|e| {
        e["name"] == "AIGUARD_POD_UID" && e["valueFrom"]["fieldRef"]["fieldPath"] == "metadata.uid"
    }));
    assert!(
        worker2_env
            .iter()
            .any(|e| e["name"] == "AIGUARD_EXECUTION_MODE" && e["value"] == "resume")
    );
    assert!(
        worker2_env
            .iter()
            .any(|e| e["name"] == "AIGUARD_CHECKPOINT_SHA256" && e["value"] == ckpt_sha)
    );

    // Force reuse of pod1_uid on Job 2 -> must auto-fail closed and auto-cleanup Job 2!
    h.k8s.add_pod(MockK8sPod {
        name: format!("{job2_name}-reused-pod"),
        namespace: K8S_NAMESPACE.into(),
        uid: pod1_uid.clone(),
        owner_job_name: job2_name.clone(),
        owner_job_uid: job2_uid,
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-08T20:01:00Z".into()),
    });
    h.clock.advance(5);
    let op2_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op2_id}",
        h.installation_id
    );
    let (st_reuse, obs_reuse) = h
        .call(Method::GET, &op2_uri, Some(&h.read_token), None)
        .await;
    assert_eq!(st_reuse, StatusCode::OK);
    assert_eq!(obs_reuse["state"], "failed");
    assert_eq!(obs_reuse["accepted"], false);
    assert_eq!(
        obs_reuse["revocation_reason"],
        "pod_uid_reused_across_resume"
    );
    assert_eq!(obs_reuse["cleanup_confirmed"], true);
    assert_eq!(obs_reuse["resources_absent"], true);
    assert_eq!(h.k8s.remaining_pod_count(), 0);
}

/// CDX-GUARD-010, CDX-GUARD-023 & CDX-GUARD-024:
/// - Suspending an operation whose `job_uid` is unknown (lost CREATE) MUST NOT confirm destruction
///   or release quota (`202 ACCEPTED`, `quota_held == 1`).
/// - Reserving a mission against a stale policy generation/digest inside SQLite fails closed (`409`).
/// - Browser egress permits support `GET /{permit_id}`, cursor/limit pagination, exact idempotent
///   replay (`200 OK`), divergent replay conflict (`409`), and `policy_admin` `403`.
#[tokio::test]
async fn cdx_guard_010_023_024_suspend_unknown_uid_policy_seal_and_permit_api() {
    let h = TestHarness::new_configured(
        4,
        Some(("gvisor", "runsc")),
        Some(("gvisor", "runsc")),
        Some("unleash-worker-mtls"),
    )
    .await;
    h.k8s
        .set_network_policies(vec![default_deny_all_egress_network_policy()]);
    let policy = h.observe_policy().await;

    // 1. CDX-GUARD-010: Simulate lost CREATE (job_uid remains None) -> suspend MUST NOT release quota!
    let lost_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy.content_sha256,
        policy.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    h.k8s.state.lock().unwrap().next_create_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    let (st_lost, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&lost_req).unwrap()),
        )
        .await;
    assert_eq!(st_lost, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    let suspend_req = MissionSuspendForApprovalRequestV1 {
        schema_version: MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: None,
        pod_uid: None,
        approval_request_id: format!("appr_v1_{}", "1".repeat(32)),
        approval_digest: format!("sha256:{}", "1".repeat(64)),
        checkpoint_sha256: format!("sha256:{}", "2".repeat(64)),
        checkpoint_generation: 1,
        approval_expires_at: Some(BASE_NOW + 300),
        reason: Some("approval_required_while_create_unknown".into()),
        data_workspace_id: None,
    };
    let (st_susp, susp_obs) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{}/suspend-for-approval",
                h.installation_id, lost_req.operation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&suspend_req).unwrap()),
        )
        .await;
    assert_eq!(
        st_susp,
        StatusCode::ACCEPTED,
        "CDX-GUARD-010: suspend with unknown job_uid must return 202 ACCEPTED, never confirmed 200"
    );
    assert_ne!(susp_obs["state"], "suspended_for_approval");
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1,
        "CDX-GUARD-010: quota MUST stay held when job_uid is unknown"
    );

    // 2. CDX-GUARD-023: Stale policy generation/digest inside reserve_mission_operation fails closed!
    let stale_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy.content_sha256,
        policy.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let stale_hash = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(canonical_ascii_json(
            &serde_json::to_value(&stale_req).unwrap()
        )))
    );
    let stale_res = h.aifm_service.store().reserve_mission_operation(
        h.installation_id,
        h.tenant_id,
        "operator",
        &stale_req,
        &stale_hash,
        policy.policy_generation + 99,
        "cluster",
        K8S_NAMESPACE,
        &deterministic_job_name(
            stale_req.mission.mission_id,
            stale_req.mission.attempt_id,
            1,
        ),
        4,
        None,
        BASE_NOW,
    );
    assert!(
        matches!(
            stale_res,
            Err(agentsandbox::aifm::AifmStoreError::Conflict(_))
        ),
        "CDX-GUARD-023: stale policy generation MUST be rejected inside reservation tx"
    );

    // 3. CDX-GUARD-024 + OPUS-031 (G4): Browser permit GET /{permit_id}, cursor pagination, idempotency, RBAC.
    // OPUS-031 (G4): permits require an active `worker-v2-web` operation (non-web profiles return 403).
    let egress_policy: agentsandbox::aifm::AifmServerEgressPolicyV1 =
        serde_json::from_value(json!({
            "c12_control_endpoint": {
                "host": "aifm-c12.aifm-system.svc.cluster.local",
                "port": 8443,
                "require_mtls": true,
                "pinned_ca_sha256": "a".repeat(64),
                "allowed_channels": ["llm_relay_c14"],
                "zero_llm_keys_in_worker": true,
                "pinned_ips": ["10.244.0.10"]
            },
            "allow_http_port_80": false,
            "max_redirect_hops": 3,
            "max_browser_permit_ttl_seconds": 3600,
            "web_egress_mediator": {
                "proxy_url": "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128",
                "token_audience": "ai-guard-web-egress"
            }
        }))
        .unwrap();
    h.aifm_service.attach_egress_policy(egress_policy).unwrap();
    let active_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy.content_sha256,
        policy.policy_generation,
        "worker-v2-web",
        BASE_NOW + 600,
    );
    let (st_ok, active_obs) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&active_req).unwrap()),
        )
        .await;
    assert_eq!(st_ok, StatusCode::ACCEPTED);
    let permits_base = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    // CDX-GUARD-009: Before the Pod is actually observed/accepted, permit issuance MUST fail closed (409).
    let (st_pre_pod, _) = h
        .call(
            Method::POST,
            &permits_base,
            Some(&h.operator_token),
            Some(json!({
                "permit_id": Uuid::new_v4().to_string(),
                "mission_id": active_req.mission.mission_id,
                "attempt_id": active_req.mission.attempt_id,
                "mission_kind": "web_research",
                "host": "early.example.org",
                "port": 443,
                "not_before_ms": BASE_NOW * 1000,
                "expires_at_ms": (BASE_NOW + 300) * 1000
            })),
        )
        .await;
    assert_eq!(
        st_pre_pod,
        StatusCode::CONFLICT,
        "CDX-GUARD-009: browser permit must be refused before Pod launch is observed/accepted"
    );

    // Observe the running Pod so the attempt is genuinely active & accepted.
    let active_job_name = active_obs["job_name"].as_str().unwrap().to_owned();
    let active_job_uid = active_obs["job_uid"].as_str().unwrap().to_owned();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{active_job_name}-pod"),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: active_job_name,
        owner_job_uid: active_job_uid,
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-08T20:00:00Z".into()),
    });
    let (st_obs, obs_pod) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{}",
                h.installation_id, active_req.operation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_obs, StatusCode::OK);
    assert_eq!(obs_pod["state"], "pod_observed");
    let mut created_ids = Vec::new();
    for idx in 1..=3 {
        let pid = Uuid::new_v4().to_string();
        let body = json!({
            "permit_id": pid,
            "mission_id": active_req.mission.mission_id,
            "attempt_id": active_req.mission.attempt_id,
            "mission_kind": "web_research",
            "host": format!("docs{idx}.example.org"),
            "port": 443,
            "not_before_ms": BASE_NOW * 1000,
            "expires_at_ms": (BASE_NOW + 300) * 1000
        });
        let (st_c, p_c) = h
            .call(
                Method::POST,
                &permits_base,
                Some(&h.operator_token),
                Some(body.clone()),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED);
        assert_eq!(p_c["permit_id"], pid);

        // Exact idempotent replay -> 200 OK with identical audit_seq & audit_hash!
        let (st_r, p_r) = h
            .call(
                Method::POST,
                &permits_base,
                Some(&h.operator_token),
                Some(body),
            )
            .await;
        assert_eq!(st_r, StatusCode::OK);
        assert_eq!(p_r["audit_seq"], p_c["audit_seq"]);
        assert_eq!(p_r["audit_hash"], p_c["audit_hash"]);

        // Divergent payload on same permit_id -> 409 CONFLICT!
        let div_body = json!({
            "permit_id": pid,
            "mission_id": active_req.mission.mission_id,
            "attempt_id": active_req.mission.attempt_id,
            "mission_kind": "web_research",
            "host": "different.example.org",
            "port": 443,
            "not_before_ms": BASE_NOW * 1000,
            "expires_at_ms": (BASE_NOW + 300) * 1000
        });
        let (st_div, _) = h
            .call(
                Method::POST,
                &permits_base,
                Some(&h.operator_token),
                Some(div_body),
            )
            .await;
        assert_eq!(st_div, StatusCode::CONFLICT);
        created_ids.push(pid);
    }

    // GET single permit by ID (Read role allowed; PolicyAdmin role -> 403 Forbidden!)
    let detail_uri = format!("{permits_base}/{}", created_ids[0]);
    let (st_get, got) = h
        .call(Method::GET, &detail_uri, Some(&h.read_token), None)
        .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(got["permit_id"], created_ids[0]);
    let (st_pa_get, _) = h
        .call(Method::GET, &detail_uri, Some(&h.admin_token), None)
        .await;
    assert_eq!(st_pa_get, StatusCode::FORBIDDEN);
    let (st_pa_list, _) = h
        .call(Method::GET, &permits_base, Some(&h.admin_token), None)
        .await;
    assert_eq!(st_pa_list, StatusCode::FORBIDDEN);

    // Cursor pagination: limit=2 returns 2 items + next_cursor, next page returns remaining 1 item!
    let (st_p1, page1) = h
        .call(
            Method::GET,
            &format!("{permits_base}?limit=2"),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_p1, StatusCode::OK);
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("next_cursor must be present");
    let (st_p2, page2) = h
        .call(
            Method::GET,
            &format!("{permits_base}?limit=2&cursor={cursor}"),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_p2, StatusCode::OK);
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert!(page2.get("next_cursor").is_none() || page2["next_cursor"].is_null());
}

/// HYP-GRD-001 (Couture C2 Annulation AIFM <-> AI-Guard):
/// Verify the complete `POST /cancel` (`202` fresh / `200` exact replay / `409` divergent / `404`
/// unknown) -> intermediate `GET` while owned Pod is still `Running` (`state=pod_observed`,
/// `terminal=false`, `resources_absent=false`, `quota_held=1` — matching AIFM
/// `AI_GUARD_CANCEL_PENDING`) -> terminal `GET` after Pod disappears (`state=cancelled`,
/// `terminal=true`, `resources_absent=true`, `cleanup_confirmed=false`, `quota_held=1`) ->
/// `POST /remove` + `GET` (`state=removed`, `resources_absent=true`, `cleanup_confirmed=true`,
/// `quota_held=0`) lifecycle.
#[tokio::test]
async fn hyp_grd_001_cancel_202_get_pending_then_terminal_remove_quota_and_replay() {
    let h = TestHarness::new(1, true).await;
    let pol = h.observe_policy().await;

    let op1 = Uuid::new_v4();
    let req1 = h.mission_request(
        op1,
        Uuid::new_v4(),
        Uuid::new_v4(),
        &pol.content_sha256,
        pol.policy_generation,
        "bootstrap-abc-v1",
        BASE_NOW + 600,
    );
    let (st_submit, submit_val) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&req1).unwrap()),
        )
        .await;
    assert_eq!(st_submit, StatusCode::ACCEPTED);
    let submit_obs: MissionObservationV1 = serde_json::from_value(submit_val).unwrap();
    let job_uid = submit_obs.job_uid.clone().expect("job_uid recorded");

    // Attach a running owned Pod and keep Pods alive after Job DELETE (Background propagation).
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", submit_obs.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: submit_obs.job_name.clone(),
        owner_job_uid: job_uid.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-03T06:00:01Z".into()),
    });
    h.k8s.state.lock().unwrap().delete_removes_pods = false;

    // Observe running Pod so initial state is `pod_observed` with 1 held quota slot.
    let (st_obs0, obs0_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_obs0, StatusCode::OK);
    let obs0: MissionObservationV1 = serde_json::from_value(obs0_val).unwrap();
    assert_eq!(obs0.state, MissionOperationStateV1::PodObserved);
    assert!(obs0.accepted);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // 1. Fresh POST /cancel -> 202 Accepted (`state=accepted`, `accepted=false`), Job deleted
    //    (Background propagation) while owned Pod STILL lingers in Running phase!
    let cancel_req = MissionMutationRequestV1 {
        schema_version: MISSION_CANCEL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(job_uid.clone()),
        pod_uid: None,
        reason: Some("aifm_c2_cancel_probe".into()),
        data_workspace_id: None,
    };
    let cancel_uri = format!(
        "/api/v1/installations/{}/mission-operations/{op1}/cancel",
        h.installation_id
    );
    let (st_cancel, cancel_val) = h
        .call(
            Method::POST,
            &cancel_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel_req).unwrap()),
        )
        .await;
    assert_eq!(st_cancel, StatusCode::ACCEPTED);
    let cancel_ack: MissionObservationV1 = serde_json::from_value(cancel_val).unwrap();
    assert_eq!(cancel_ack.operation_id, op1);
    assert_eq!(cancel_ack.installation_id, h.installation_id);
    assert_eq!(cancel_ack.generation, 1);
    assert_eq!(cancel_ack.state, MissionOperationStateV1::Accepted);
    assert!(!cancel_ack.accepted);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // 2. Exact replay POST /cancel (same request_id) -> 200 OK with same `state=accepted`, `accepted=false`.
    let (st_replay, replay_val) = h
        .call(
            Method::POST,
            &cancel_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel_req).unwrap()),
        )
        .await;
    assert_eq!(st_replay, StatusCode::OK);
    let replay_ack: MissionObservationV1 = serde_json::from_value(replay_val).unwrap();
    assert_eq!(replay_ack.state, MissionOperationStateV1::Accepted);
    assert!(!replay_ack.accepted);

    // 3. Discordant replay (same request_id, different reason) -> 409 CONFLICT; unknown op -> 404.
    let mut discordant_req = cancel_req.clone();
    discordant_req.reason = Some("divergent_reason".into());
    let (st_conflict, _) = h
        .call(
            Method::POST,
            &cancel_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&discordant_req).unwrap()),
        )
        .await;
    assert_eq!(st_conflict, StatusCode::CONFLICT);
    let (st_unknown, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{}/cancel",
                h.installation_id,
                Uuid::new_v4()
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel_req).unwrap()),
        )
        .await;
    assert_eq!(st_unknown, StatusCode::NOT_FOUND);

    // 4. Intermediate GET while Job is gone (Background delete) but owned Pod is STILL Running:
    //    MUST report non-terminal `pod_observed` (`terminal=false`, `resources_absent=false`,
    //    `cleanup_confirmed=false`, `quota_held=1`) so AIFM receives `AI_GUARD_CANCEL_PENDING`
    //    instead of premature `cancelled`!
    h.clock.advance(3);
    let (st_pending, pending_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_pending, StatusCode::OK);
    let pending: MissionObservationV1 = serde_json::from_value(pending_val).unwrap();
    assert_eq!(pending.state, MissionOperationStateV1::PodObserved);
    assert!(!pending.accepted);
    assert!(!pending.terminal);
    assert!(!pending.resources_absent);
    assert!(!pending.cleanup_confirmed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // 5. Once owned Pod disappears -> GET confirms terminal `cancelled` with `resources_absent=true`,
    //    while quota stays held until `POST /remove` confirms cleanup.
    h.k8s.clear_pods();
    h.clock.advance(3);
    let (st_cancelled, cancelled_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_cancelled, StatusCode::OK);
    let cancelled: MissionObservationV1 = serde_json::from_value(cancelled_val).unwrap();
    assert_eq!(cancelled.state, MissionOperationStateV1::Cancelled);
    assert!(!cancelled.accepted);
    assert!(cancelled.terminal);
    assert!(cancelled.resources_absent);
    assert!(!cancelled.cleanup_confirmed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        1
    );

    // 6. POST /remove + GET confirms `removed` + `resources_absent=true` + `cleanup_confirmed=true`
    //    and releases quota (`quota_held=0`) ONLY now!
    let remove_req = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(job_uid),
        pod_uid: None,
        reason: Some("aifm_c2_remove_probe".into()),
        data_workspace_id: None,
    };
    let (st_rm, _) = h
        .call(
            Method::POST,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}/remove",
                h.installation_id
            ),
            Some(&h.operator_token),
            Some(serde_json::to_value(&remove_req).unwrap()),
        )
        .await;
    assert_eq!(st_rm, StatusCode::ACCEPTED);
    h.clock.advance(3);
    let (st_removed, removed_val) = h
        .call(
            Method::GET,
            &format!(
                "/api/v1/installations/{}/mission-operations/{op1}",
                h.installation_id
            ),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_removed, StatusCode::OK);
    let removed: MissionObservationV1 = serde_json::from_value(removed_val).unwrap();
    assert_eq!(removed.state, MissionOperationStateV1::Removed);
    assert!(removed.terminal);
    assert!(removed.resources_absent);
    assert!(removed.cleanup_confirmed);
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0
    );
}

fn test_c12_egress_policy() -> agentsandbox::aifm::AifmServerEgressPolicyV1 {
    serde_json::from_value(json!({
        "c12_control_endpoint": {
            "host": "aifm-c12.aifm-system.svc.cluster.local",
            "port": 8443,
            "require_mtls": true,
            "pinned_ca_sha256": "a".repeat(64),
            "allowed_channels": ["llm_relay_c14"],
            "zero_llm_keys_in_worker": true,
            "pinned_ips": ["10.244.0.10"]
        },
        "allow_http_port_80": false,
        "max_redirect_hops": 3,
        "max_browser_permit_ttl_seconds": 3600
    }))
    .unwrap()
}

/// OPUS-031 : aucun composant déployé n'applique permits, révocation, kill-switch WorkerEgress
/// ni anti-SSRF à l'egress Web de worker-v2-web. Sans médiateur, refus fail-closed, 0 Job.
#[tokio::test]
async fn opus_031_worker_v2_web_refused_without_web_egress_mediator() {
    let h = TestHarness::new_configured(
        8,
        Some(("kata-containers", "kata-qemu")),
        Some(("kata-containers", "kata-qemu")),
        Some("unleash-worker-mtls"),
    )
    .await;
    h.aifm_service
        .attach_egress_policy(test_c12_egress_policy())
        .unwrap();
    h.k8s.set_network_policies(vec![
        default_deny_all_egress_network_policy(),
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "allow-aifm-c12-mtls", "namespace": K8S_NAMESPACE },
            "spec": {
                "podSelector": { "matchExpressions": [{
                    "key": "ai-guard.ovpt.io/egress-mode",
                    "operator": "In",
                    "values": ["c12-only", "c12-and-web-permits"]
                }] },
                "policyTypes": ["Egress"],
                "egress": [{
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "aifm-system" } },
                        "podSelector": { "matchLabels": { "app": "aifm-c12" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8443 }]
                }]
            }
        }),
    ]);
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let submit = |profile: &'static str| {
        h.mission_request(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &policy_obs.content_sha256,
            policy_obs.policy_generation,
            profile,
            BASE_NOW + 600,
        )
    };
    let web = submit("worker-v2-web");
    let (st, err) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&web).unwrap()),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "worker-v2-web sans médiateur : {err}"
    );
    assert_eq!(err["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h.k8s.job_create_calls(), 0);
    // Témoin : worker-v2 (c12-only) reste admis sur la même passerelle.
    let c12 = submit("worker-v2");
    let (st_c12, val_c12) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&c12).unwrap()),
        )
        .await;
    assert_eq!(st_c12, StatusCode::ACCEPTED, "{val_c12}");
    assert_eq!(h.k8s.job_create_calls(), 1);
}

/// OPUS-027 : sans `egress_policy.c12_control_endpoint`, `worker-v2*` échoue fermé
/// (`503 SANDBOX_NOT_QUALIFIED`, 0 Job) au lieu de lancer un Pod sans `AIGUARD_C12_BASE_URL`.
#[tokio::test]
async fn opus_027_worker_v2_without_c12_endpoint_is_refused_before_job() {
    let h = TestHarness::new_configured(
        4,
        Some(("gvisor", "runsc")),
        Some(("gvisor", "runsc")),
        Some("unleash-worker-mtls"),
    )
    .await;
    h.k8s
        .set_network_policies(vec![default_deny_all_egress_network_policy()]);
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2",
        BASE_NOW + 600,
    );
    let (st, err) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&req).unwrap()),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "worker-v2 sans endpoint C12 : {err}"
    );
    assert_eq!(err["code"], "SANDBOX_NOT_QUALIFIED");
    assert_eq!(h.k8s.job_create_calls(), 0);
}

/// OPUS-031 (G3): with `egress_policy.web_egress_mediator` configured, `worker-v2-web`
/// is accepted (202 ACCEPTED) and emits HTTPS_PROXY/HTTP_PROXY/NO_PROXY on the Job manifest.
#[tokio::test]
async fn opus_031_g3_worker_v2_web_accepted_when_mediator_configured() {
    let h = TestHarness::new_configured(
        8,
        Some(("kata-containers", "kata-qemu")),
        Some(("kata-containers", "kata-qemu")),
        Some("unleash-worker-mtls"),
    )
    .await;
    let mut policy = test_c12_egress_policy();
    policy.web_egress_mediator = Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
        proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
        token_audience: "ai-guard-web-egress".into(),
    });
    h.aifm_service.attach_egress_policy(policy).unwrap();
    h.k8s
        .set_network_policies(vec![default_deny_all_egress_network_policy()]);
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let web = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2-web",
        BASE_NOW + 600,
    );
    let (st, val) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&web).unwrap()),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "worker-v2-web with mediator: {val}"
    );
    assert_eq!(h.k8s.job_create_calls(), 1);
}

/// OPUS-031 (G4, G5a, G5b):
/// - G4: browser permit issuance on a non-`worker-v2-web` active operation returns 403.
/// - G5a: `egress_mediator` gets 403 on mission mutations and requires matching `pod_uid`.
/// - G5b: `POST /egress/mediated-connect` derives mission/attempt/profile/permits server-side
///   from `pod_uid`, enforces anti-SSRF, permit revocation, and `WorkerEgress` kill-switch.
#[tokio::test]
async fn opus_031_g4_g5a_g5b_mediated_connect_and_role_isolation() {
    let h = TestHarness::new_configured(
        8,
        Some(("kata-containers", "kata-qemu")),
        Some(("kata-containers", "kata-qemu")),
        Some("unleash-worker-mtls"),
    )
    .await;
    let mut policy = test_c12_egress_policy();
    policy.web_egress_mediator = Some(agentsandbox::aifm::WebEgressMediatorConfigV1 {
        proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
        token_audience: "ai-guard-web-egress".into(),
    });
    h.aifm_service.attach_egress_policy(policy).unwrap();
    h.k8s
        .set_network_policies(vec![default_deny_all_egress_network_policy()]);
    let policy_obs = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );
    let permits_uri = format!(
        "/api/v1/installations/{}/egress/browser-permits",
        h.installation_id
    );
    let mediated_uri = format!(
        "/api/v1/installations/{}/egress/mediated-connect",
        h.installation_id
    );

    // G5a: `egress_mediator` MUST be refused (403) on POST /mission-operations.
    let probe_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "readiness-probe",
        BASE_NOW + 600,
    );
    let (st_med_mut, _) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.mediator_token),
            Some(serde_json::to_value(&probe_req).unwrap()),
        )
        .await;
    assert_eq!(st_med_mut, StatusCode::FORBIDDEN);

    // G4: Active `readiness-probe` operation MUST NOT be allowed to receive a browser permit (403).
    let (st_probe, probe_obs) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&probe_req).unwrap()),
        )
        .await;
    assert_eq!(st_probe, StatusCode::ACCEPTED);
    let probe_pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", probe_obs["job_name"].as_str().unwrap()),
        namespace: K8S_NAMESPACE.into(),
        uid: probe_pod_uid.clone(),
        owner_job_name: probe_obs["job_name"].as_str().unwrap().into(),
        owner_job_uid: probe_obs["job_uid"].as_str().unwrap().into(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-16T12:00:00Z".into()),
    });
    let _ = h
        .call(
            Method::GET,
            &format!("{submit_uri}/{}", probe_req.operation_id),
            Some(&h.read_token),
            None,
        )
        .await;
    let (st_g4_forbid, _) = h
        .call(
            Method::POST,
            &permits_uri,
            Some(&h.operator_token),
            Some(json!({
                "permit_id": Uuid::new_v4().to_string(),
                "mission_id": probe_req.mission.mission_id,
                "attempt_id": probe_req.mission.attempt_id,
                "mission_kind": "web_research",
                "host": "docs.example.org",
                "port": 443,
                "not_before_ms": BASE_NOW * 1000,
                "expires_at_ms": (BASE_NOW + 300) * 1000
            })),
        )
        .await;
    assert_eq!(
        st_g4_forbid,
        StatusCode::FORBIDDEN,
        "G4: non-worker-v2-web operation must get 403 on browser permit issuance"
    );

    // Launch real `worker-v2-web` operation and observe its running Pod UID.
    let web_req = h.mission_request(
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        &policy_obs.content_sha256,
        policy_obs.policy_generation,
        "worker-v2-web",
        BASE_NOW + 600,
    );
    let (st_web, web_obs) = h
        .call(
            Method::POST,
            &submit_uri,
            Some(&h.operator_token),
            Some(serde_json::to_value(&web_req).unwrap()),
        )
        .await;
    assert_eq!(st_web, StatusCode::ACCEPTED);
    let web_pod_uid = Uuid::new_v4().to_string();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", web_obs["job_name"].as_str().unwrap()),
        namespace: K8S_NAMESPACE.into(),
        uid: web_pod_uid.clone(),
        owner_job_name: web_obs["job_name"].as_str().unwrap().into(),
        owner_job_uid: web_obs["job_uid"].as_str().unwrap().into(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-16T12:00:00Z".into()),
    });
    let (st_obs, obs_body) = h
        .call(
            Method::GET,
            &format!("{submit_uri}/{}", web_req.operation_id),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_obs, StatusCode::OK);
    assert_eq!(obs_body["pod_uid"], web_pod_uid);

    // Issue permit for docs.example.org:443 on `worker-v2-web`
    let permit_id = Uuid::new_v4().to_string();
    let (st_p, _) = h
        .call(
            Method::POST,
            &permits_uri,
            Some(&h.operator_token),
            Some(json!({
                "permit_id": permit_id,
                "mission_id": web_req.mission.mission_id,
                "attempt_id": web_req.mission.attempt_id,
                "mission_kind": "web_research",
                "host": "docs.example.org",
                "port": 443,
                "not_before_ms": BASE_NOW * 1000,
                "expires_at_ms": (BASE_NOW + 300) * 1000
            })),
        )
        .await;
    assert_eq!(st_p, StatusCode::CREATED);

    // G5b: Unknown pod_uid -> 403; non-web pod_uid -> 403
    for bad_uid in [
        "00000000-0000-4000-8000-ffffffffffff",
        probe_pod_uid.as_str(),
    ] {
        let (st_bad, _) = h
            .call(
                Method::POST,
                &mediated_uri,
                Some(&h.mediator_token),
                Some(json!({
                    "pod_uid": bad_uid,
                    "target_url": "https://docs.example.org:443/",
                    "resolved_ips": ["93.184.216.34"]
                })),
            )
            .await;
        assert_eq!(st_bad, StatusCode::FORBIDDEN);
    }

    // G5b: Valid `worker-v2-web` pod_uid + public IP -> allowed=true + pinned_resolved_ips
    let (st_allow, allow_body) = h
        .call(
            Method::POST,
            &mediated_uri,
            Some(&h.mediator_token),
            Some(json!({
                "pod_uid": web_pod_uid,
                "target_url": "https://docs.example.org:443/",
                "resolved_ips": ["93.184.216.34"]
            })),
        )
        .await;
    assert_eq!(st_allow, StatusCode::OK, "{allow_body}");
    assert_eq!(allow_body["allowed"], true);
    assert_eq!(allow_body["pinned_resolved_ips"], json!(["93.184.216.34"]));
    assert_eq!(allow_body["permit_expires_at_ms"], (BASE_NOW + 300) * 1000);

    // G5b: Private resolved IP -> denied (SSRF)
    let (st_ssrf, ssrf_body) = h
        .call(
            Method::POST,
            &mediated_uri,
            Some(&h.mediator_token),
            Some(json!({
                "pod_uid": web_pod_uid,
                "target_url": "https://docs.example.org:443/",
                "resolved_ips": ["10.0.0.1"]
            })),
        )
        .await;
    assert_eq!(st_ssrf, StatusCode::OK);
    assert_eq!(ssrf_body["allowed"], false);

    // G5b: Revoke permit -> mediated-connect denies immediately
    let (st_rev, _) = h
        .call(
            Method::DELETE,
            &format!("{permits_uri}/{permit_id}"),
            Some(&h.operator_token),
            None,
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);
    let (st_after_rev, after_rev_body) = h
        .call(
            Method::POST,
            &mediated_uri,
            Some(&h.mediator_token),
            Some(json!({
                "pod_uid": web_pod_uid,
                "target_url": "https://docs.example.org:443/",
                "resolved_ips": ["93.184.216.34"]
            })),
        )
        .await;
    assert_eq!(st_after_rev, StatusCode::OK);
    assert_eq!(after_rev_body["allowed"], false);
}

/// M183 Bug #2 regression:
/// - Fast-failing (`Failed`), succeeded (`Succeeded`), vanished (`404 NotFound`), expired,
///   and already-cancelled-and-absent Jobs MUST release `quota_held = 0` via startup/periodic
///   background maintenance AND on-demand before rejecting `429 QuotaExceeded`.
/// - Genuinely active Jobs (`max_active_missions` reached) and unreachable K8s API (`503`)
///   MUST remain fail-closed (`429 TOO_MANY_REQUESTS`, active Jobs untouched).
#[tokio::test]
async fn m183_quota_reconciliation_releases_terminal_and_absent_jobs_while_preserving_active_429() {
    let h = TestHarness::new(2, true).await;
    let pol = h.observe_policy().await;
    let submit_uri = format!(
        "/api/v1/installations/{}/mission-operations",
        h.installation_id
    );

    async fn submit_mission(
        h: &TestHarness,
        submit_uri: &str,
        pol: &PolicyObservationV1,
        expires_at: i64,
    ) -> (StatusCode, Uuid, Value) {
        let req = h.mission_request(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            &pol.content_sha256,
            pol.policy_generation,
            "bootstrap-abc-v1",
            expires_at,
        );
        let (st, val) = h
            .call(
                Method::POST,
                submit_uri,
                Some(&h.operator_token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await;
        (st, req.operation_id, val)
    }

    // 1. Fast-failing Job (Pod phase=Failed, Job failed=1 active=0) + Succeeded Job
    //    both hold quota until background maintenance tick reconciles, deletes finished Jobs,
    //    and releases `quota_held = 0` while preserving terminal reasons.
    let (st1, op_fail, val1) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st1, StatusCode::ACCEPTED);
    let obs_fail: MissionObservationV1 = serde_json::from_value(val1).unwrap();
    let uid_fail = obs_fail.job_uid.clone().unwrap();

    let (st2, op_ok, val2) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st2, StatusCode::ACCEPTED);
    let obs_ok: MissionObservationV1 = serde_json::from_value(val2).unwrap();
    let uid_ok = obs_ok.job_uid.clone().unwrap();

    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        2
    );

    // Mark op_fail as Failed and op_ok as Succeeded in MockK8s.
    {
        let mut st = h.k8s.state.lock().unwrap();
        let j1 = st.jobs.get_mut(&obs_fail.job_name).unwrap();
        j1.active = 0;
        j1.failed = 1;
        j1.conditions = vec![json!({
            "type": "Failed",
            "status": "True",
            "reason": "BackoffLimitExceeded"
        })];
        let j2 = st.jobs.get_mut(&obs_ok.job_name).unwrap();
        j2.active = 0;
        j2.succeeded = 1;
        j2.conditions = vec![json!({
            "type": "Complete",
            "status": "True"
        })];
    }
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", obs_fail.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs_fail.job_name.clone(),
        owner_job_uid: uid_fail.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Failed".into(),
        reason: None,
        oom_killed: false,
        exit_code: Some(1),
        started_at: Some("2026-12-25T14:00:00Z".into()),
    });
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", obs_ok.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs_ok.job_name.clone(),
        owner_job_uid: uid_ok.clone(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Succeeded".into(),
        reason: None,
        oom_killed: false,
        exit_code: Some(0),
        started_at: Some("2026-12-25T14:00:00Z".into()),
    });

    h.gw_state.run_background_maintenance_tick().await;

    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0,
        "terminal Failed and Succeeded Jobs must release quota_held=0 after maintenance tick"
    );
    assert!(
        h.k8s.state.lock().unwrap().jobs.is_empty(),
        "finished terminal Jobs must be deleted from K8s by UID"
    );
    let row_fail = h
        .aifm_service
        .store()
        .get_operation(h.installation_id, h.tenant_id, op_fail)
        .unwrap()
        .unwrap();
    assert_eq!(row_fail.state, MissionOperationStateV1::Failed);
    assert!(row_fail.terminal && row_fail.resources_absent && row_fail.cleanup_confirmed);
    assert!(!row_fail.quota_held);
    let row_ok = h
        .aifm_service
        .store()
        .get_operation(h.installation_id, h.tenant_id, op_ok)
        .unwrap()
        .unwrap();
    assert!(row_ok.terminal && row_ok.resources_absent && row_ok.cleanup_confirmed);
    assert_eq!(row_ok.terminal_reason.as_deref(), Some("succeeded"));
    assert!(!row_ok.quota_held);

    // 2. Orphaned vanished Job (404 NotFound, 0 Pods) + Cancelled-without-remove Job (live Airgap
    //    leak classes) MUST both release quota_held=0 during maintenance tick, and subsequent
    //    POST /remove on the cancelled op still transitions cleanly to Removed.
    let (st3, op_vanished, val3) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st3, StatusCode::ACCEPTED);
    let obs_vanished: MissionObservationV1 = serde_json::from_value(val3).unwrap();

    let (st4, op_cancelled, val4) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st4, StatusCode::ACCEPTED);
    let obs_cancelled: MissionObservationV1 = serde_json::from_value(val4).unwrap();
    let uid_cancelled = obs_cancelled.job_uid.clone().unwrap();

    // Vanish op_vanished directly from K8s without /cancel or /remove (404 NotFound).
    h.k8s
        .state
        .lock()
        .unwrap()
        .jobs
        .remove(&obs_vanished.job_name);

    // Cancel op_cancelled (without calling /remove), matching ovpt-aifm's real cancel flow.
    let cancel_req = MissionMutationRequestV1 {
        schema_version: MISSION_CANCEL_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(uid_cancelled.clone()),
        pod_uid: None,
        reason: Some("run_cancelled_by_caller".into()),
        data_workspace_id: None,
    };
    let (st_c, _) = h
        .call(
            Method::POST,
            &format!("{submit_uri}/{op_cancelled}/cancel"),
            Some(&h.operator_token),
            Some(serde_json::to_value(&cancel_req).unwrap()),
        )
        .await;
    assert_eq!(st_c, StatusCode::ACCEPTED);

    h.gw_state.run_background_maintenance_tick().await;

    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0,
        "404-absent and cancelled-absent Jobs must release quota_held=0"
    );
    let row_vanished = h
        .aifm_service
        .store()
        .get_operation(h.installation_id, h.tenant_id, op_vanished)
        .unwrap()
        .unwrap();
    assert_eq!(row_vanished.state, MissionOperationStateV1::Failed);
    assert_eq!(
        row_vanished.terminal_reason.as_deref(),
        Some("job_not_found")
    );
    assert!(
        row_vanished.terminal && row_vanished.resources_absent && row_vanished.cleanup_confirmed
    );
    assert!(!row_vanished.quota_held);

    let row_cancelled = h
        .aifm_service
        .store()
        .get_operation(h.installation_id, h.tenant_id, op_cancelled)
        .unwrap()
        .unwrap();
    assert_eq!(row_cancelled.state, MissionOperationStateV1::Cancelled);
    assert!(
        row_cancelled.terminal && row_cancelled.resources_absent && row_cancelled.cleanup_confirmed
    );
    assert!(!row_cancelled.quota_held);

    // Subsequent POST /remove + GET on already-reconciled cancelled op still yields Removed.
    let rm_req = MissionMutationRequestV1 {
        schema_version: MISSION_REMOVE_REQUEST_V1.into(),
        request_id: Uuid::new_v4(),
        expected_generation: 1,
        job_uid: Some(uid_cancelled),
        pod_uid: None,
        reason: Some("late_remove".into()),
        data_workspace_id: None,
    };
    let (st_rm, _) = h
        .call(
            Method::POST,
            &format!("{submit_uri}/{op_cancelled}/remove"),
            Some(&h.operator_token),
            Some(serde_json::to_value(&rm_req).unwrap()),
        )
        .await;
    assert_eq!(st_rm, StatusCode::ACCEPTED);
    let (st_rm_get, rm_get_val) = h
        .call(
            Method::GET,
            &format!("{submit_uri}/{op_cancelled}"),
            Some(&h.read_token),
            None,
        )
        .await;
    assert_eq!(st_rm_get, StatusCode::OK);
    assert_eq!(rm_get_val["state"], "removed");

    // 3. On-demand pre-429 reconciliation during bursts (WITHOUT periodic tick):
    //    Fill both quota slots; vanish 1 Job (404) while keeping the other Active/Running.
    //    Submitting a 3rd mission MUST succeed (202) instead of false 429!
    let (st_a1, _op_a1, val_a1) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st_a1, StatusCode::ACCEPTED);
    let obs_a1: MissionObservationV1 = serde_json::from_value(val_a1).unwrap();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", obs_a1.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs_a1.job_name.clone(),
        owner_job_uid: obs_a1.job_uid.clone().unwrap(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-25T14:00:00Z".into()),
    });

    let (st_dead, _op_dead, val_dead) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(st_dead, StatusCode::ACCEPTED);
    let obs_dead: MissionObservationV1 = serde_json::from_value(val_dead).unwrap();
    // Simulate disappeared Job WITHOUT triggering background maintenance tick.
    h.k8s.state.lock().unwrap().jobs.remove(&obs_dead.job_name);

    let (st_a2, _op_a2, val_a2) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
    assert_eq!(
        st_a2,
        StatusCode::ACCEPTED,
        "pre-429 reconciliation must reclaim vanished slot before rejecting"
    );
    let obs_a2: MissionObservationV1 = serde_json::from_value(val_a2).unwrap();
    h.k8s.add_pod(MockK8sPod {
        name: format!("{}-pod", obs_a2.job_name),
        namespace: K8S_NAMESPACE.into(),
        uid: Uuid::new_v4().to_string(),
        owner_job_name: obs_a2.job_name.clone(),
        owner_job_uid: obs_a2.job_uid.clone().unwrap(),
        owner_controller: true,
        service_account: WORKER_SA.into(),
        image: IMAGE_REF.into(),
        phase: "Running".into(),
        reason: None,
        oom_killed: false,
        exit_code: None,
        started_at: Some("2026-12-25T14:00:00Z".into()),
    });

    // 4. True active saturation (`2/2` genuinely Running Jobs) MUST still fail closed with 429!
    let (st_full, err_full) = {
        let (st, _, v) = submit_mission(&h, &submit_uri, &pol, BASE_NOW + 600).await;
        (st, v)
    };
    assert_eq!(st_full, StatusCode::TOO_MANY_REQUESTS, "body={err_full}");
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        2
    );
    assert_eq!(h.k8s.state.lock().unwrap().jobs.len(), 2);

    // 5. K8s outage during reconciliation MUST fail closed (never release quota on 503!).
    h.k8s.state.lock().unwrap().get_job_error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
    h.gw_state.run_background_maintenance_tick().await;
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        2,
        "unreachable K8s API must never release quota"
    );
    h.k8s.state.lock().unwrap().get_job_error_status = None;

    // 6. Advancing clock past expires_at causes background maintenance tick to reap expired
    //    Jobs and release their held quota slots cleanly.
    h.clock.advance(601);
    h.gw_state.run_background_maintenance_tick().await;
    assert_eq!(
        h.aifm_service
            .store()
            .active_quota_count(h.installation_id, h.tenant_id)
            .unwrap(),
        0,
        "expired Jobs must be reaped and release quota_held=0"
    );
    assert!(h.k8s.state.lock().unwrap().jobs.is_empty());
}
