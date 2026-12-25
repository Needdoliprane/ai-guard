//! OPUS-031 Phase 2 (G8): CLI runner & closed configuration for
//! `agentsandbox web-egress-mediator`.
//!
//! Enforces `deny_unknown_fields`, mandatory pinned HTTPS + mTLS to the gateway
//! (`POST /api/v1/installations/{id}/egress/mediated-connect`), `0600`/`0400`
//! `PrivateFile` credential loading for the `egress_mediator` token, and bounded
//! concurrency over `WebEgressMediator`.

use crate::aifm::{MediatedConnectDecisionV1, MediatedConnectRequestV1};
use crate::control_fs::PrivateFile;
use crate::egress::web_mediator::{
    BoxFuture, DEFAULT_WEB_EGRESS_AUDIENCE, Evaluator, MediatorConfig, MediatorError, SystemClock,
    TcpPinnedDialer, TokioDnsResolver, WebEgressMediator,
};
use crate::runtime::kubernetes::KubernetesTokenReviewClient;
use crate::secret_reload::{HotSecretFile, SecretFilePolicy, read_secret_file};
use anyhow::{Context, Result, ensure};
use clap::Args;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_CERT_BYTES: u64 = 256 * 1024;
const MAX_TOKEN_BYTES: u64 = 8192;
const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;
/// Maximum simultaneous connections (pre-auth included) per source IP (CLD-039).
const MAX_CONNECTIONS_PER_SOURCE_IP: usize = 16;
/// New connections a source IP may open at once, then one per interval (CLD-068): each one
/// costs a TokenReview, a gateway evaluation and a durable audit row.
const NEW_CONNECTION_BURST: u32 = 32;
const NEW_CONNECTION_INTERVAL: Duration = Duration::from_millis(250);

type IpConnections = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// RAII slot for one connection of a source IP; released on drop.
struct IpConnGuard(IpConnections, IpAddr);

impl IpConnGuard {
    fn acquire(conns: &IpConnections, ip: IpAddr) -> Option<Self> {
        let mut map = conns.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(ip).or_default();
        if *count >= MAX_CONNECTIONS_PER_SOURCE_IP {
            return None;
        }
        *count += 1;
        Some(Self(Arc::clone(conns), ip))
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.1);
            }
        }
    }
}

/// Rate budget per source IP (GCRA): `full_at[ip]` is when that IP's budget is full again; each
/// admitted connection pushes it one interval later, at most `NEW_CONNECTION_BURST` ahead.
fn admit_new_connection(full_at: &mut HashMap<IpAddr, Instant>, ip: IpAddr, now: Instant) -> bool {
    full_at.retain(|_, at| *at > now);
    let at = full_at.entry(ip).or_insert(now);
    let next = (*at).max(now) + NEW_CONNECTION_INTERVAL;
    if next > now + NEW_CONNECTION_INTERVAL * NEW_CONNECTION_BURST {
        return false;
    }
    *at = next;
    true
}

#[derive(Args, Debug, Clone)]
pub struct WebEgressMediatorArgs {
    /// Path to the closed JSON configuration file (`deny_unknown_fields`).
    #[arg(long)]
    pub config: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebEgressMediatorConfigFileV1 {
    pub listen_addr: String,
    pub gateway_url: String,
    pub installation_id: Uuid,
    pub credential_token_file: PathBuf,
    pub gateway_ca_cert: PathBuf,
    pub gateway_client_cert: PathBuf,
    pub gateway_client_key: PathBuf,
    pub k8s_api_endpoint: String,
    pub k8s_ca_cert: PathBuf,
    pub k8s_token_file: PathBuf,
    #[serde(default = "default_token_audience")]
    pub token_audience: String,
    #[serde(default = "default_reeval_interval_seconds")]
    pub reeval_interval_seconds: u64,
}

fn default_token_audience() -> String {
    DEFAULT_WEB_EGRESS_AUDIENCE.to_string()
}

fn default_reeval_interval_seconds() -> u64 {
    30
}

/// Validated runtime bundle ready to bind and serve CONNECT tunnels.
pub struct PreparedWebEgressMediator {
    pub listen_addr: SocketAddr,
    pub mediator: WebEgressMediator<
        KubernetesTokenReviewClient,
        TokioDnsResolver,
        GatewayMediatedConnectEvaluator,
        TcpPinnedDialer,
        SystemClock,
    >,
}

/// CLD-068 R2: Bounded gateway evaluation concurrency per mediator replica (global + per-pod)
/// so bursty CONNECTs from one pod queue cleanly instead of tripping 429 cascade on the gateway.
const MAX_MEDIATOR_GATEWAY_EVAL_INFLIGHT: usize = 16;
const MAX_MEDIATOR_GATEWAY_EVAL_PER_POD: usize = 4;
const MEDIATOR_GATEWAY_EVAL_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

fn parse_mediator_credential_token(bytes: &[u8]) -> Result<Zeroizing<String>> {
    let token = std::str::from_utf8(bytes)
        .context("egress_mediator token must be UTF-8")?
        .trim();
    ensure!(
        (16..=8192).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)),
        "egress_mediator credential token has invalid format"
    );
    Ok(Zeroizing::new(token.to_owned()))
}

/// Production `Evaluator` calling `POST /api/v1/installations/{id}/egress/mediated-connect`
/// over pinned HTTPS + mTLS with a hot-reloading `egress_mediator` bearer token.
pub struct GatewayMediatedConnectEvaluator {
    client: reqwest::Client,
    endpoint: String,
    credential: Arc<HotSecretFile<Zeroizing<String>>>,
    global_eval_slots: Arc<tokio::sync::Semaphore>,
    per_pod_eval_slots:
        std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Semaphore>>>,
}

impl fmt::Debug for GatewayMediatedConnectEvaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayMediatedConnectEvaluator")
            .field("endpoint", &self.endpoint)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl GatewayMediatedConnectEvaluator {
    pub fn build(
        gateway_url: &str,
        installation_id: Uuid,
        ca_file: &PrivateFile,
        client_cert: &PrivateFile,
        client_key: &PrivateFile,
        credential_file: PrivateFile,
    ) -> Result<Self> {
        Self::build_from_paths(
            gateway_url,
            installation_id,
            ca_file.bytes(),
            client_cert.bytes(),
            client_key.bytes(),
            credential_file.path(),
        )
    }

    pub fn build_from_paths(
        gateway_url: &str,
        installation_id: Uuid,
        ca_bytes: &[u8],
        client_cert_bytes: &[u8],
        client_key_bytes: &[u8],
        credential_token_file: &Path,
    ) -> Result<Self> {
        ensure!(!installation_id.is_nil(), "installation_id must be non-nil");
        let parsed = reqwest::Url::parse(gateway_url).context("invalid gateway_url")?;
        ensure!(
            parsed.scheme() == "https",
            "gateway_url must use https:// with pinned mTLS"
        );
        ensure!(
            parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "gateway_url must be a clean https origin"
        );

        let credential = Arc::new(HotSecretFile::open(
            "egress-mediator-token",
            credential_token_file,
            MAX_TOKEN_BYTES,
            SecretFilePolicy::PrivateOrK8sAtomicData,
            parse_mediator_credential_token,
        )?);

        let ca_certs = crate::tls::certificates(ca_bytes).context("invalid gateway_ca_cert PEM")?;
        crate::tls::ServerIdentity::from_pem(client_cert_bytes, client_key_bytes)
            .context("gateway_client_cert and gateway_client_key do not match")?;

        let mut pem = client_cert_bytes.to_vec();
        pem.push(b'\n');
        pem.extend_from_slice(client_key_bytes);
        let identity =
            reqwest::Identity::from_pem(&pem).context("failed to load mTLS client identity")?;

        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .identity(identity);
        for cert in ca_certs {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_der(cert.as_ref())
                    .context("invalid DER certificate in gateway_ca_cert")?,
            );
        }

        let client = builder
            .build()
            .context("failed to construct pinned mTLS gateway client")?;

        let endpoint = format!(
            "{}/api/v1/installations/{installation_id}/egress/mediated-connect",
            gateway_url.trim_end_matches('/')
        );
        Ok(Self {
            client,
            endpoint,
            credential,
            global_eval_slots: Arc::new(tokio::sync::Semaphore::new(
                MAX_MEDIATOR_GATEWAY_EVAL_INFLIGHT,
            )),
            per_pod_eval_slots: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Explicitly verify and reload `egress-mediator.token` fail-closed.
    pub fn reload_credential(&self) -> Result<bool> {
        self.credential.reload_now()
    }

    fn pod_eval_semaphore(&self, pod_uid: &str) -> Arc<tokio::sync::Semaphore> {
        let mut map = self
            .per_pod_eval_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() > 256 {
            map.retain(|_, sem| Arc::strong_count(sem) > 1);
        }
        Arc::clone(map.entry(pod_uid.to_owned()).or_insert_with(|| {
            Arc::new(tokio::sync::Semaphore::new(
                MAX_MEDIATOR_GATEWAY_EVAL_PER_POD,
            ))
        }))
    }
}

impl Evaluator for GatewayMediatedConnectEvaluator {
    fn evaluate<'a>(
        &'a self,
        pod_uid: &'a str,
        target_url: &'a str,
        resolved_ips: &'a [IpAddr],
    ) -> BoxFuture<'a, Result<MediatedConnectDecisionV1, MediatorError>> {
        let req_body = MediatedConnectRequestV1 {
            pod_uid: pod_uid.to_string(),
            target_url: target_url.to_string(),
            resolved_ips: resolved_ips.to_vec(),
        };
        let pod_sem = self.pod_eval_semaphore(pod_uid);
        let global_sem = Arc::clone(&self.global_eval_slots);
        Box::pin(async move {
            let _pod_permit =
                tokio::time::timeout(MEDIATOR_GATEWAY_EVAL_QUEUE_TIMEOUT, pod_sem.acquire_owned())
                    .await
                    .map_err(|_| {
                        MediatorError::Evaluation("per-pod gateway eval queue saturated".into())
                    })?
                    .map_err(|_| {
                        MediatorError::Evaluation("per-pod gateway eval limiter closed".into())
                    })?;
            let _global_permit = tokio::time::timeout(
                MEDIATOR_GATEWAY_EVAL_QUEUE_TIMEOUT,
                global_sem.acquire_owned(),
            )
            .await
            .map_err(|_| MediatorError::Evaluation("global gateway eval queue saturated".into()))?
            .map_err(|_| MediatorError::Evaluation("global gateway eval limiter closed".into()))?;
            let token = self.credential.get();
            let mut auth_val = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .map_err(|_| MediatorError::Evaluation("invalid credential header".into()))?;
            auth_val.set_sensitive(true);
            let resp = self
                .client
                .post(&self.endpoint)
                .header(AUTHORIZATION, auth_val)
                .json(&req_body)
                .send()
                .await
                .map_err(|_| MediatorError::Evaluation("gateway request failed".into()))?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(MediatorError::Evaluation(format!(
                    "gateway returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            resp.json::<MediatedConnectDecisionV1>()
                .await
                .map_err(|_| MediatorError::Evaluation("invalid gateway decision JSON".into()))
        })
    }
}

/// Loads and validates `WebEgressMediatorConfigFileV1` strictly fail-closed.
pub fn load_and_prepare(config_path: &Path) -> Result<PreparedWebEgressMediator> {
    let config_read = read_secret_file(
        config_path,
        MAX_CONFIG_BYTES,
        SecretFilePolicy::PrivateOrK8sAtomicData,
    )
    .with_context(|| {
        format!(
            "failed to open private mediator config {}",
            config_path.display()
        )
    })?;
    let cfg: WebEgressMediatorConfigFileV1 = serde_json::from_slice(config_read.bytes())
        .context("invalid web-egress-mediator JSON config")?;
    prepare_from_config(&cfg)
}

pub fn prepare_from_config(
    cfg: &WebEgressMediatorConfigFileV1,
) -> Result<PreparedWebEgressMediator> {
    let listen_addr: SocketAddr = cfg
        .listen_addr
        .parse()
        .context("listen_addr must be a valid host:port socket address")?;
    ensure!(
        (1..=30).contains(&cfg.reeval_interval_seconds),
        "reeval_interval_seconds must be within 1..=30"
    );
    ensure!(
        !cfg.token_audience.trim().is_empty() && cfg.token_audience.len() <= 256,
        "token_audience must be non-empty"
    );

    // Gateway mTLS & credential files MUST satisfy strict 0600 private or verified K8s ..data rules.
    let gateway_ca = read_secret_file(
        &cfg.gateway_ca_cert,
        MAX_CERT_BYTES,
        SecretFilePolicy::PrivateOrK8sAtomicData,
    )
    .context(
        "gateway_ca_cert must be a private regular file or verified Kubernetes ..data projection",
    )?;
    let gateway_cert = read_secret_file(
        &cfg.gateway_client_cert,
        MAX_CERT_BYTES,
        SecretFilePolicy::PrivateOrK8sAtomicData,
    )
    .context("gateway_client_cert must be a private regular file or verified Kubernetes ..data projection")?;
    let gateway_key = read_secret_file(
        &cfg.gateway_client_key,
        MAX_CERT_BYTES,
        SecretFilePolicy::PrivateOrK8sAtomicData,
    )
    .context("gateway_client_key must be a private regular file or verified Kubernetes ..data projection")?;

    let evaluator = GatewayMediatedConnectEvaluator::build_from_paths(
        &cfg.gateway_url,
        cfg.installation_id,
        gateway_ca.bytes(),
        gateway_cert.bytes(),
        gateway_key.bytes(),
        &cfg.credential_token_file,
    )?;

    // Kubernetes ServiceAccount CA & token may be mounted by kubelet (projected symlinks).
    let k8s_ca_bytes = std::fs::read(&cfg.k8s_ca_cert).context("failed to read k8s_ca_cert")?;
    ensure!(
        !k8s_ca_bytes.is_empty() && (k8s_ca_bytes.len() as u64) <= MAX_CERT_BYTES,
        "k8s_ca_cert exceeds size bounds"
    );
    let k8s_token_raw =
        std::fs::read_to_string(&cfg.k8s_token_file).context("failed to read k8s_token_file")?;
    ensure!(
        (k8s_token_raw.len() as u64) <= MAX_TOKEN_BYTES,
        "k8s_token_file exceeds size bounds"
    );
    let reviewer = KubernetesTokenReviewClient::connect(
        &cfg.k8s_api_endpoint,
        &k8s_ca_bytes,
        k8s_token_raw.trim(),
        cfg.token_audience.clone(),
    )
    .map_err(|err| {
        anyhow::anyhow!("failed to initialize Kubernetes TokenReview client: {err:?}")
    })?;

    let mediator = WebEgressMediator::new(
        Arc::new(reviewer),
        Arc::new(TokioDnsResolver),
        Arc::new(evaluator),
        Arc::new(TcpPinnedDialer),
        Arc::new(SystemClock),
        MediatorConfig::with_reeval_interval_ms(cfg.reeval_interval_seconds * 1_000),
    );
    Ok(PreparedWebEgressMediator {
        listen_addr,
        mediator,
    })
}

fn log_listening(bound: SocketAddr) {
    crate::observability::log_service_event(
        crate::observability::SERVICE_WEB_EGRESS_MEDIATOR,
        "info",
        "service.listening",
        &[
            ("component", serde_json::json!("web-egress-mediator")),
            ("event", serde_json::json!("listening")),
            ("addr", serde_json::json!(bound.to_string())),
        ],
    );
}

/// Entrypoint for `agentsandbox web-egress-mediator --config <path>`.
pub async fn run_cli(args: WebEgressMediatorArgs) -> Result<()> {
    let prepared = load_and_prepare(&args.config)?;
    let listener = TcpListener::bind(prepared.listen_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind web-egress-mediator on {}",
                prepared.listen_addr
            )
        })?;
    let bound = listener.local_addr()?;
    log_listening(bound);
    serve_listener(listener, prepared.mediator).await
}

async fn serve_listener(
    listener: TcpListener,
    mediator: WebEgressMediator<
        KubernetesTokenReviewClient,
        TokioDnsResolver,
        GatewayMediatedConnectEvaluator,
        TcpPinnedDialer,
        SystemClock,
    >,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_CONNECTIONS));
    let ip_conns: IpConnections = Arc::default();
    let mut ip_budgets = HashMap::new();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                // Per-source-IP caps first (live connections, then new-connection rate), so one
                // client can neither drain the global pool nor flood TokenReview and the gateway.
                let Some(ip_guard) = IpConnGuard::acquire(&ip_conns, peer.ip()) else {
                    drop(stream);
                    continue;
                };
                if !admit_new_connection(&mut ip_budgets, peer.ip(), Instant::now()) {
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let m = mediator.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ip_guard = ip_guard;
                    let _ = m.handle_connection(stream).await;
                });
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runtime::kubernetes::session_test_peer::SessionTestPeer;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn write_private(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[tokio::test]
    async fn opus_031_g8_closed_config_enforces_deny_unknown_fields_mtls_and_0600_credential() {
        let peer = SessionTestPeer::start().await;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root_buf = dir.path().canonicalize().unwrap();
        let root = root_buf.as_path();

        // Reuse SessionTestPeer's generated CA + matching cert/key for mTLS config verification.
        let ca_bytes = fs::read(peer.ca()).unwrap();
        let cert_bytes = fs::read(peer.certificate()).unwrap();
        let key_bytes = fs::read(peer.key()).unwrap();
        let ca_path = write_private(root, "ca.crt", &ca_bytes, 0o600);
        let cert_path = write_private(root, "client.crt", &cert_bytes, 0o600);
        let key_path = write_private(root, "client.key", &key_bytes, 0o600);
        let cred_ok = write_private(
            root,
            "mediator.token",
            b"egress-mediator-token-0123456789abcdef",
            0o600,
        );
        let cred_world = write_private(
            root,
            "mediator-bad.token",
            b"egress-mediator-token-0123456789abcdef",
            0o644,
        );
        let k8s_tok = write_private(
            root,
            "k8s.token",
            b"k8s-sa-token-012345678901234567890123456789",
            0o600,
        );

        // 1. deny_unknown_fields rejects unknown key.
        let bad_unknown = json!({
            "listen_addr": "127.0.0.1:0",
            "gateway_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "installation_id": Uuid::new_v4(),
            "credential_token_file": cred_ok,
            "gateway_ca_cert": ca_path,
            "gateway_client_cert": cert_path,
            "gateway_client_key": key_path,
            "k8s_api_endpoint": peer.endpoint(),
            "k8s_ca_cert": ca_path,
            "k8s_token_file": k8s_tok,
            "unexpected_extra": true
        });
        assert!(
            serde_json::from_value::<WebEgressMediatorConfigFileV1>(bad_unknown).is_err(),
            "deny_unknown_fields must reject unknown keys"
        );

        // 2. Plaintext http:// gateway_url refused fail-closed.
        let http_cfg: WebEgressMediatorConfigFileV1 = serde_json::from_value(json!({
            "listen_addr": "127.0.0.1:0",
            "gateway_url": "http://gateway.ai-guard.svc.cluster.local:8787",
            "installation_id": Uuid::new_v4(),
            "credential_token_file": cred_ok,
            "gateway_ca_cert": ca_path,
            "gateway_client_cert": cert_path,
            "gateway_client_key": key_path,
            "k8s_api_endpoint": peer.endpoint(),
            "k8s_ca_cert": ca_path,
            "k8s_token_file": k8s_tok
        }))
        .unwrap();
        assert!(
            prepare_from_config(&http_cfg).is_err(),
            "plaintext gateway_url must be refused"
        );

        // 3. Non-0600 credential file refused fail-closed.
        let bad_mode_cfg: WebEgressMediatorConfigFileV1 = serde_json::from_value(json!({
            "listen_addr": "127.0.0.1:0",
            "gateway_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "installation_id": Uuid::new_v4(),
            "credential_token_file": cred_world,
            "gateway_ca_cert": ca_path,
            "gateway_client_cert": cert_path,
            "gateway_client_key": key_path,
            "k8s_api_endpoint": peer.endpoint(),
            "k8s_ca_cert": ca_path,
            "k8s_token_file": k8s_tok
        }))
        .unwrap();
        assert!(
            prepare_from_config(&bad_mode_cfg).is_err(),
            "mode 0644 credential_token_file must be refused"
        );

        // 4. Valid closed config prepares & binds 127.0.0.1:0 cleanly.
        let valid_cfg_path = write_private(
            root,
            "web-egress-mediator.json",
            &serde_json::to_vec(&json!({
                "listen_addr": "127.0.0.1:0",
                "gateway_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
                "installation_id": Uuid::new_v4(),
                "credential_token_file": cred_ok,
                "gateway_ca_cert": ca_path,
                "gateway_client_cert": cert_path,
                "gateway_client_key": key_path,
                "k8s_api_endpoint": peer.endpoint(),
                "k8s_ca_cert": ca_path,
                "k8s_token_file": k8s_tok
            }))
            .unwrap(),
            0o600,
        );
        let prepared = load_and_prepare(&valid_cfg_path).unwrap();
        let listener = TcpListener::bind(prepared.listen_addr).await.unwrap();
        let bound = listener.local_addr().unwrap();
        assert!(bound.port() > 0);

        // 5. Startup listening log conforms strictly to OVPT NDJSON contract.
        let capture = crate::observability::LogCaptureGuard::install();
        log_listening(bound);
        let lines = capture.snapshot();
        assert_eq!(lines.len(), 1);
        let entry: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(entry["level"], "info");
        assert_eq!(
            entry["service"],
            crate::observability::SERVICE_WEB_EGRESS_MEDIATOR
        );
        assert_eq!(entry["message"], "service.listening");
        assert_eq!(entry["component"], "web-egress-mediator");
        assert_eq!(entry["event"], "listening");
        assert_eq!(entry["addr"], bound.to_string());
        let ts = entry["timestamp"].as_str().unwrap();
        assert!(
            ts.ends_with('Z') && ts.contains('T'),
            "RFC 3339 UTC timestamp: {ts}"
        );
    }
    #[tokio::test]
    async fn cld_039_per_source_ip_preauth_cap_rejects_17th_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let peer = SessionTestPeer::start().await;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ca = write_private(&root, "ca.crt", &fs::read(peer.ca()).unwrap(), 0o600);
        let cert = write_private(
            &root,
            "c.crt",
            &fs::read(peer.certificate()).unwrap(),
            0o600,
        );
        let key = write_private(&root, "c.key", &fs::read(peer.key()).unwrap(), 0o600);
        let cred = write_private(
            &root,
            "m.token",
            b"egress-mediator-token-0123456789abcdef",
            0o600,
        );
        let k8s = write_private(
            &root,
            "k8s.token",
            b"k8s-sa-token-012345678901234567890123456789",
            0o600,
        );
        let cfg: WebEgressMediatorConfigFileV1 = serde_json::from_value(json!({
            "listen_addr": "127.0.0.1:0",
            "gateway_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "installation_id": Uuid::new_v4(),
            "credential_token_file": cred, "gateway_ca_cert": ca, "gateway_client_cert": cert,
            "gateway_client_key": key, "k8s_api_endpoint": peer.endpoint(), "k8s_ca_cert": ca,
            "k8s_token_file": k8s
        }))
        .unwrap();
        let prepared = prepare_from_config(&cfg).unwrap();
        let listener = TcpListener::bind(prepared.listen_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_listener(listener, prepared.mediator));

        // 16 unauthenticated clients from one IP hold incomplete CONNECT heads.
        let mut held = Vec::new();
        for _ in 0..16 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"CONNECT docs.example.org:443 HTTP/1.1\r\n")
                .await
                .unwrap();
            held.push(s);
        }
        // The 17th from the same IP must be closed at once (well before the 5 s head deadline).
        let mut s17 = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_secs(2), s17.read(&mut buf)).await;
        assert!(
            matches!(r, Ok(Ok(0)) | Ok(Err(_))),
            "17th pre-auth connection from the same IP must be rejected: {r:?}"
        );
        server.abort();
    }
    #[test]
    fn cld_039_ip_conn_guard_caps_per_ip_releases_on_drop_and_isolates_ips() {
        let conns: IpConnections = Arc::default();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let held: Vec<_> = (0..MAX_CONNECTIONS_PER_SOURCE_IP)
            .map(|_| IpConnGuard::acquire(&conns, a).expect("under cap"))
            .collect();
        assert!(
            IpConnGuard::acquire(&conns, a).is_none(),
            "17th for same IP"
        );
        assert!(
            IpConnGuard::acquire(&conns, b).is_some(),
            "other IP still served"
        );
        drop(held);
        assert!(
            IpConnGuard::acquire(&conns, a).is_some(),
            "released on drop"
        );
    }

    /// Mediator whose TokenReview peer rejects every token: `peer.requests()` counts the reviews.
    fn forged_token_mediator(
        peer: &SessionTestPeer,
    ) -> (tempfile::TempDir, PreparedWebEgressMediator) {
        use crate::runtime::kubernetes::session_test_peer::PeerReply;
        peer.respond(|_| PeerReply::json(201, &json!({"status": {"authenticated": false}})));
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ca = write_private(&root, "ca.crt", &fs::read(peer.ca()).unwrap(), 0o600);
        let pem = |p: &Path| fs::read(p).unwrap();
        let cert = write_private(&root, "c.crt", &pem(peer.certificate()), 0o600);
        let key = write_private(&root, "c.key", &pem(peer.key()), 0o600);
        let cred = write_private(&root, "m.token", b"egress-mediator-token-0123456789", 0o600);
        let k8s = write_private(
            &root,
            "k.token",
            b"k8s-sa-token-0123456789012345678901234",
            0o600,
        );
        let cfg: WebEgressMediatorConfigFileV1 = serde_json::from_value(json!({
            "listen_addr": "127.0.0.1:0",
            "gateway_url": "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            "installation_id": Uuid::new_v4(),
            "credential_token_file": cred, "gateway_ca_cert": ca, "gateway_client_cert": cert,
            "gateway_client_key": key, "k8s_api_endpoint": peer.endpoint(), "k8s_ca_cert": ca,
            "k8s_token_file": k8s
        }))
        .unwrap();
        (dir, prepare_from_config(&cfg).unwrap())
    }

    /// One CONNECT with a forged token, read until the mediator closes; false without TCP.
    async fn forged_connect(addr: SocketAddr) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
            return false;
        };
        let _ = s
            .write_all(b"CONNECT docs.example.org:443 HTTP/1.1\r\nHost: docs.example.org:443\r\nProxy-Authorization: Bearer forged-token-0123456789\r\n\r\n")
            .await;
        let _ = s.read_to_end(&mut Vec::new()).await;
        true
    }

    /// CLD-068: a CONNECT flood from one source IP must not cost one TokenReview each (then one
    /// gateway evaluation and one durable audit row); the budget is a burst of 32, then 1 per 250 ms.
    #[tokio::test]
    async fn cld_068_one_source_ip_cannot_drive_unbounded_token_reviews() {
        let peer = SessionTestPeer::start().await;
        let (_dir, prepared) = forged_token_mediator(&peer);
        let listener = TcpListener::bind(prepared.listen_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_listener(listener, prepared.mediator));

        let start = std::time::Instant::now();
        for _ in 0..100 {
            assert!(forged_connect(addr).await);
        }
        let reviews = peer.requests().len();
        let budget = 32 + start.elapsed().as_millis() as usize / 250 + 1;
        assert!(
            reviews <= budget && budget < 100,
            "CLD-068: 100 back-to-back CONNECTs from one IP cost {reviews} TokenReviews (budget {budget})"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(forged_connect(addr).await);
        assert_eq!(peer.requests().len(), reviews + 1, "the budget refills");
        server.abort();
    }

    /// CLD-068: the listener keeps one budget per source IP, closed at accept when spent. A
    /// dual-stack listener sees 127.0.0.1 as ::ffff:127.0.0.1, another IP than ::1.
    #[tokio::test]
    async fn cld_068_listener_keeps_one_budget_per_source_ip() {
        use tokio::io::AsyncReadExt;
        let skip =
            |why: &str| eprintln!("SKIP cld_068_listener_keeps_one_budget_per_source_ip: {why}");
        let peer = SessionTestPeer::start().await;
        let (_dir, prepared) = forged_token_mediator(&peer);
        let Ok(listener) = TcpListener::bind("[::]:0").await else {
            return skip("no IPv6 listener");
        };
        let port = listener.local_addr().unwrap().port();
        let v4 = SocketAddr::from(([127, 0, 0, 1], port));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
        let server = tokio::spawn(serve_listener(listener, prepared.mediator));
        if !forged_connect(v4).await {
            return skip("IPv6-only listener");
        }
        for _ in 1..60 {
            forged_connect(v4).await;
        }
        let spent = peer.requests().len();
        assert!(
            (NEW_CONNECTION_BURST as usize..60).contains(&spent),
            "127.0.0.1 spends its budget: {spent} TokenReviews"
        );
        if !forged_connect(v6).await {
            return skip("no ::1");
        }
        assert_eq!(
            peer.requests().len(),
            spent + 1,
            "CLD-068: ::1 must keep its own budget once 127.0.0.1 has spent its"
        );
        // Over budget, a silent connection is closed at once, not after the 5 s head deadline.
        let silent: Vec<_> = (0..5)
            .map(|_| {
                tokio::spawn(async move {
                    let started = Instant::now();
                    let mut s = tokio::net::TcpStream::connect(v4).await.unwrap();
                    let _ = s.read_to_end(&mut Vec::new()).await;
                    started.elapsed() < Duration::from_secs(1)
                })
            })
            .collect();
        let mut quick = 0;
        for task in silent {
            quick += usize::from(task.await.unwrap());
        }
        assert!(
            quick >= 4,
            "closed at accept: {quick}/5 (one may take a refill)"
        );
        server.abort();
    }

    #[test]
    fn cld_068_new_connection_budget_is_per_source_ip_and_refills() {
        let mut budgets = HashMap::new();
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let t0 = Instant::now();
        for _ in 0..NEW_CONNECTION_BURST {
            assert!(admit_new_connection(&mut budgets, a, t0), "burst");
        }
        assert!(!admit_new_connection(&mut budgets, a, t0), "spent budget");
        assert!(
            admit_new_connection(&mut budgets, b, t0),
            "other IP still served"
        );
        let t1 = t0 + NEW_CONNECTION_INTERVAL;
        assert!(
            admit_new_connection(&mut budgets, a, t1),
            "one refill per interval"
        );
        assert!(!admit_new_connection(&mut budgets, a, t1), "only one");
    }
}
