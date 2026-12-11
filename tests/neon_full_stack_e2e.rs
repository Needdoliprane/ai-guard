//! Full No-Mock E2E Campaign (Mandat Agent Neon):
//! 1. `e2e_unleash_github_persistent_container_vs_live_ai_guard_mtls_guardport_v1_1`:
//!    Real Docker `agentsandbox-control:neon` gateway (TLS 1.3 + strict mTLS + HMAC RFC 8785 JCS +
//!    GuardPort v1.1 + `approval_v1`) + real hardened persistent Docker container
//!    `agentsandbox-unleash-worker:ea71f553` (built from GitHub `ea71f553`) on an `--internal`
//!    Docker network (zero internet route). Exercises `probe`, `allow` (+ persistent `/workspace`
//!    state), `deny` (+ signed `GET /v1/audit/{ref}`), `require_approval` (`approval_v1` Phase 1 ->
//!    human approval Phase 2 -> at-most-once replay block), Egress Control negative oracle, and
//!    live `POST /v1/revocations` + persistent container kill-switch destruction.
//! 2. `e2e_ovtp_ops_oidc_real_stack_web_cli_rbac_cross_realm_refresh_logout`:
//!    Real `deploy/docker/compose.ovtp-sso.yaml` stack (`setup` -> `gateway` + `dashboard` +
//!    `ingress`) wired to live mutualized `ovtp-ops` Keycloak (`https://sso.ovpt.test:18440/realms/ai-guard`,
//!    network `ovtp-identity`, `:ro` volume `ovtp_ops_public_ca`). Exercises real Web & CLI
//!    Authorization Code + PKCE S256 login (`admin-ai-guard`, `user-1`, `user-2`), RBAC (`200` vs
//!    `403`), Web refresh token rotation, cross-realm token rejection (`401`), logout revocation,
//!    and Mode 1 non-regression (`404` without `Allow` on disabled `/v1/*`).

#![cfg(unix)]

use agentsandbox::guard_v1::kill_switch::{
    KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope,
};
use agentsandbox::persistent_session::{
    CliContainerRuntime, ContainerEngineKind, KillSwitchWatcherConfig,
    PersistentContainerHardeningV1, PersistentContainerRuntime, PersistentEgressModeV1,
    PersistentRevocationSource, PersistentSessionCreateRequestV1, PersistentSessionError,
    PersistentSessionManager, PersistentSessionPolicyV1, PersistentSessionQuotaV1,
    PersistentSessionStateV1,
};
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use uuid::Uuid;

fn unleash_image() -> String {
    std::env::var("AI_GUARD_UNLEASH_IMAGE")
        .unwrap_or_else(|_| "agentsandbox-unleash-worker:local".to_owned())
}

fn control_image() -> String {
    std::env::var("AI_GUARD_CONTROL_IMAGE")
        .unwrap_or_else(|_| "agentsandbox-control:local".to_owned())
}

fn free_loopback_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral loopback port")
        .local_addr()
        .expect("ephemeral local addr")
        .port()
}

struct LiveGatewayRevocationSource {
    handle: tokio::runtime::Handle,
    client: reqwest::Client,
    endpoint: String,
    bearer: String,
    tenant_id: String,
    mission_id: Uuid,
    revocation_id: String,
}

impl PersistentRevocationSource for LiveGatewayRevocationSource {
    fn list_active_revocations(&self) -> Result<Vec<KillSwitchRecord>, PersistentSessionError> {
        let url = format!("{}/v1/revocations/{}", self.endpoint, self.revocation_id);
        let client = self.client.clone();
        let bearer = self.bearer.clone();
        let (status, body) = self.handle.block_on(async move {
            let resp = client
                .get(&url)
                .bearer_auth(&bearer)
                .header("x-unleash-guard-contract", "unleash.guard.v1.1")
                .send()
                .await
                .map_err(|err| PersistentSessionError::Store(format!("poll revocation: {err}")))?;
            let status = resp.status();
            if status.as_u16() == 404 {
                return Ok((status, Value::Null));
            }
            if !status.is_success() {
                return Err(PersistentSessionError::Store(format!(
                    "unexpected revocation poll status: {status}"
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|err| PersistentSessionError::Store(format!("parse revocation: {err}")))?;
            Ok((status, body))
        })?;
        if status.as_u16() == 404 {
            return Ok(Vec::new());
        }
        let actor_id = body["actor_id"]
            .as_str()
            .unwrap_or("user:secops")
            .to_owned();
        let reason = body["reason"].as_str().unwrap_or("revoked").to_owned();
        Ok(vec![KillSwitchRecord {
            revocation_id: self.revocation_id.clone(),
            scope: KillSwitchScope::Mission {
                tenant_id: self.tenant_id.clone(),
                mission_id: self.mission_id,
            },
            reason,
            actor_id,
            revoked_at_ms: now_ms(),
        }])
    }
}

fn private_tempdir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .prefix(prefix)
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir"))
        .expect("private tempdir")
}

fn run_ok(program: &str, args: &[&str]) -> String {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("spawn {program} {args:?}: {e}"));
    assert!(
        out.status.success(),
        "{program} {args:?} failed (rc={:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn copy_dir_to_docker_volume(src_dir: &Path, volume_name: &str) {
    run_ok("docker", &["volume", "create", volume_name]);
    let mut tar = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .args(["-C", &src_dir.to_string_lossy(), "-cf", "-", "."])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn tar");
    let tar_stdout = tar.stdout.take().unwrap();
    let unleash_img = unleash_image();
    let loader = Command::new("docker")
        .args([
            "run",
            "--rm",
            "-i",
            "--network=none",
            "--user",
            "0:0",
            "--mount",
            &format!("type=volume,source={volume_name},target=/dst"),
            "--entrypoint",
            "sh",
            &unleash_img,
            "-c",
            "tar -xf - -C /dst",
        ])
        .stdin(Stdio::from(tar_stdout))
        .output()
        .expect("load docker volume");
    let tar_st = tar.wait().unwrap();
    assert!(tar_st.success(), "tar producer failed");
    assert!(
        loader.status.success(),
        "docker volume loader failed: {}",
        String::from_utf8_lossy(&loader.stderr)
    );
}

fn generate_mtls_pki(pki_dir: &Path) {
    // 1. CA key & cert
    run_ok(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &pki_dir.join("ca.key").to_string_lossy(),
            "-out",
            &pki_dir.join("ca.crt").to_string_lossy(),
            "-days",
            "2",
            "-subj",
            "/CN=ai-guard-neon-e2e-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    // 2. Server key, CSR & cert (SAN: DNS:aig-gp-gw,DNS:localhost,IP:127.0.0.1)
    let srv_ext = pki_dir.join("server.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:aig-gp-gw,DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_ok(
        "openssl",
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &pki_dir.join("server.key").to_string_lossy(),
            "-out",
            &pki_dir.join("server.csr").to_string_lossy(),
            "-subj",
            "/CN=aig-gp-gw",
        ],
    );
    run_ok(
        "openssl",
        &[
            "x509",
            "-req",
            "-in",
            &pki_dir.join("server.csr").to_string_lossy(),
            "-CA",
            &pki_dir.join("ca.crt").to_string_lossy(),
            "-CAkey",
            &pki_dir.join("ca.key").to_string_lossy(),
            "-CAcreateserial",
            "-out",
            &pki_dir.join("server.crt").to_string_lossy(),
            "-days",
            "2",
            "-extfile",
            &srv_ext.to_string_lossy(),
        ],
    );
    // 3. Client key, CSR & cert (CN=unleash-neon-e2e)
    let cli_ext = pki_dir.join("client.ext");
    fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:unleash-neon-e2e\n",
    )
    .unwrap();
    run_ok(
        "openssl",
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &pki_dir.join("client.key").to_string_lossy(),
            "-out",
            &pki_dir.join("client.csr").to_string_lossy(),
            "-subj",
            "/CN=unleash-neon-e2e",
        ],
    );
    run_ok(
        "openssl",
        &[
            "x509",
            "-req",
            "-in",
            &pki_dir.join("client.csr").to_string_lossy(),
            "-CA",
            &pki_dir.join("ca.crt").to_string_lossy(),
            "-CAkey",
            &pki_dir.join("ca.key").to_string_lossy(),
            "-CAcreateserial",
            "-out",
            &pki_dir.join("client.crt").to_string_lossy(),
            "-days",
            "2",
            "-extfile",
            &cli_ext.to_string_lossy(),
        ],
    );
    let combined = format!(
        "{}\n{}",
        fs::read_to_string(pki_dir.join("client.crt")).unwrap(),
        fs::read_to_string(pki_dir.join("client.key")).unwrap()
    );
    fs::write(pki_dir.join("client.pem"), combined).unwrap();
    for f in ["ca.key", "server.key", "client.key", "client.pem"] {
        fs::set_permissions(pki_dir.join(f), fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

#[tokio::test]
#[ignore = "requires Docker daemon, agentsandbox-control:neon and agentsandbox-unleash-worker:ea71f553"]
async fn e2e_unleash_github_persistent_container_vs_live_ai_guard_mtls_guardport_v1_1() {
    let dir = private_tempdir("neon-unleash-gp-e2e-");
    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let net_name = format!("aig-neon-gp-net-{tag}");
    let gw_data_vol = format!("aig-neon-gp-data-{tag}");
    let gw_cfg_vol = format!("aig-neon-gp-cfg-{tag}");
    let worker_creds_vol = format!("aig-neon-gp-wcreds-{tag}");
    let gw_container = "aig-gp-gw".to_owned();
    let tenant_id = "tenant-neon-e2e";
    let runner_tok = "neon-e2e-runner-token-0123456789abcdef";
    let viewer_tok = "neon-e2e-viewer-token-0123456789abcdef";
    let hmac_key = "neon-e2e-hmac-secret-key-0123456789abcd";

    // Cleanup any stale `aig-gp-gw` container from an interrupted run.
    let _ = Command::new("docker")
        .args(["rm", "-f", &gw_container])
        .output();

    // 1. Generate private TLS 1.3 + mTLS PKI.
    let pki_dir = dir.path().join("pki");
    fs::create_dir_all(&pki_dir).unwrap();
    generate_mtls_pki(&pki_dir);

    // 2. Stage gateway config + secrets (inside a Docker volume, zero SMB bind mounts).
    let gw_cfg_dir = dir.path().join("gw-cfg");
    fs::create_dir_all(&gw_cfg_dir).unwrap();
    fs::copy(pki_dir.join("ca.crt"), gw_cfg_dir.join("ca.crt")).unwrap();
    fs::copy(pki_dir.join("server.crt"), gw_cfg_dir.join("server.crt")).unwrap();
    fs::copy(pki_dir.join("server.key"), gw_cfg_dir.join("server.key")).unwrap();
    fs::write(gw_cfg_dir.join("runner.token"), runner_tok).unwrap();
    fs::write(gw_cfg_dir.join("viewer.token"), viewer_tok).unwrap();
    fs::write(gw_cfg_dir.join("hmac.key"), hmac_key).unwrap();
    for secret_file in ["server.key", "runner.token", "viewer.token", "hmac.key"] {
        fs::set_permissions(
            gw_cfg_dir.join(secret_file),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let guard_v1_cfg = json!({
        "tenants": {
            tenant_id: {
                "hmac_key_file": "/etc/aig/hmac.key",
                "runner_token_file": "/etc/aig/runner.token",
                "viewer_token_file": "/etc/aig/viewer.token",
                "mtls_allowed_identities": ["unleash-neon-e2e"],
                "rules": {
                    "policy_revision": 12,
                    "profile": "strict",
                    "allowed_workspace_roots": ["/workspace"],
                    "denied_paths": ["/etc"],
                    "allowed_connectors": ["mail"],
                    "denied_connectors": ["shell_escape"],
                    "allowed_egress_hosts": ["api.github.com"],
                    "default_allow_ttl_ms": 60000,
                    "default_approval_ttl_ms": 300000
                }
            }
        }
    });
    fs::write(
        gw_cfg_dir.join("guard-v1.json"),
        serde_json::to_vec_pretty(&guard_v1_cfg).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        gw_cfg_dir.join("guard-v1.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    copy_dir_to_docker_volume(&gw_cfg_dir, &gw_cfg_vol);

    // 3. Stage worker GuardPort client credentials ONLY (ZERO CA private key, ZERO LLM keys!).
    let worker_creds_dir = dir.path().join("worker-creds");
    fs::create_dir_all(&worker_creds_dir).unwrap();
    fs::copy(pki_dir.join("ca.crt"), worker_creds_dir.join("ca.crt")).unwrap();
    fs::copy(
        pki_dir.join("client.pem"),
        worker_creds_dir.join("client.pem"),
    )
    .unwrap();
    fs::write(worker_creds_dir.join("runner.token"), runner_tok).unwrap();
    fs::write(worker_creds_dir.join("hmac.key"), hmac_key).unwrap();
    for f in ["client.pem", "runner.token", "hmac.key"] {
        fs::set_permissions(worker_creds_dir.join(f), fs::Permissions::from_mode(0o400)).unwrap();
    }
    copy_dir_to_docker_volume(&worker_creds_dir, &worker_creds_vol);

    // Ensure clean teardown of ALL Test 2 Docker resources even on panic!
    struct GuardPortCleanup {
        containers: Vec<String>,
        volumes: Vec<String>,
        network: String,
    }
    impl Drop for GuardPortCleanup {
        fn drop(&mut self) {
            for c in &self.containers {
                let _ = Command::new("docker").args(["rm", "-f", c]).output();
            }
            for v in &self.volumes {
                let _ = Command::new("docker")
                    .args(["volume", "rm", "-f", v])
                    .output();
            }
            let _ = Command::new("docker")
                .args(["network", "rm", &self.network])
                .output();
        }
    }
    let mut gp_cleanup = GuardPortCleanup {
        containers: vec![gw_container.clone()],
        volumes: vec![
            gw_cfg_vol.clone(),
            gw_data_vol.clone(),
            worker_creds_vol.clone(),
        ],
        network: net_name.clone(),
    };

    // 4. Create isolated `--internal` Docker network (ZERO internet route!).
    run_ok(
        "docker",
        &[
            "network",
            "create",
            "--internal",
            "--subnet",
            "10.240.30.32/28",
            &net_name,
        ],
    );

    let control_img = control_image();
    let unleash_img = unleash_image();
    // 5. Initialize fresh native Store15 inside `gw_data_vol` and capture the initial operator bearer
    //    so Step 3c exercises authoritative local human approval via `/api/v1/human/approvals/{id}/decide` (AUD-GUARD-001).
    run_ok("docker", &["volume", "create", &gw_data_vol]);
    let init_stdout = run_ok(
        "docker",
        &[
            "run",
            "--rm",
            "--network=none",
            "--user",
            "1000:1000",
            "--mount",
            &format!("type=volume,source={gw_data_vol},target=/data"),
            &control_img,
            "human-sources",
            "initialize-native",
            "--output-dir",
            "/data/native",
            "--tenant-id",
            tenant_id,
            "--initial-operator-name",
            "Neon Operator",
            "--initial-operator-organization",
            "OVPT",
            "--initial-operator-capabilities",
            "read-metadata,read-content,export,read-tenant-metadata,read-configuration,approve-launch",
        ],
    );
    let init_json: Value =
        serde_json::from_str(init_stdout.trim()).expect("initialize-native JSON output");
    let operator_cred_path = init_json["initial_operator"]["credential_file"]
        .as_str()
        .expect("operator credential_file in initialize-native output")
        .to_owned();
    let operator_bearer = run_ok(
        "docker",
        &[
            "run",
            "--rm",
            "--network=none",
            "--user",
            "1000:1000",
            "--mount",
            &format!("type=volume,source={gw_data_vol},target=/data,readonly"),
            "--entrypoint",
            "cat",
            &unleash_img,
            &operator_cred_path,
        ],
    )
    .trim()
    .to_owned();

    // Fix ownership of `/etc/aig` files for UID 1000 inside gw_cfg_vol.
    run_ok(
        "docker",
        &[
            "run",
            "--rm",
            "--network=none",
            "--user",
            "0:0",
            "--mount",
            &format!("type=volume,source={gw_cfg_vol},target=/etc/aig"),
            "--mount",
            &format!("type=volume,source={worker_creds_vol},target=/wcreds"),
            "--entrypoint",
            "sh",
            &unleash_img,
            "-c",
            "chown -R 1000:1000 /etc/aig /wcreds && chmod 0700 /etc/aig /wcreds && chmod 0600 /etc/aig/* /wcreds/*",
        ],
    );

    // 6. Start real `agentsandbox-control:local` gateway with loopback mTLS port + `--internal` network!
    let host_gp_port = free_loopback_port();
    run_ok(
        "docker",
        &[
            "run",
            "-d",
            "--name",
            &gw_container,
            "-p",
            &format!("127.0.0.1:{host_gp_port}:8443"),
            "--user",
            "1000:1000",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
            "--mount",
            &format!("type=volume,source={gw_data_vol},target=/data"),
            "--mount",
            &format!("type=volume,source={gw_cfg_vol},target=/etc/aig,readonly"),
            &control_img,
            "gateway",
            "--listen",
            "0.0.0.0:8443",
            "--container-listen",
            "--human-source-mode",
            "owned_sources",
            "--tenants-file",
            "/data/native/tenants.json",
            "--human-sources-manifest",
            "/data/native/closure/manifest.json",
            "--human-control-config-revision",
            "1",
            "--policy",
            "/app/policies/default.json",
            "--jev-backend",
            "rust-rules",
            "--guard-v1-config",
            "/etc/aig/guard-v1.json",
            "--tls-cert",
            "/etc/aig/server.crt",
            "--tls-key",
            "/etc/aig/server.key",
            "--mtls-ca-cert",
            "/etc/aig/ca.crt",
        ],
    );
    run_ok(
        "docker",
        &[
            "network",
            "connect",
            "--alias",
            &gw_container,
            &net_name,
            &gw_container,
        ],
    );

    // 7. Create a REAL hardened persistent container session running GitHub Unleash with strict operator allowlists
    //    and wire the live `spawn_reconciling_kill_switch_watcher` to the gateway's revocation endpoint!
    let rt = Arc::new(CliContainerRuntime::new(ContainerEngineKind::Docker));
    let ps_policy = PersistentSessionPolicyV1 {
        allowed_guard_creds_volumes: BTreeSet::from([worker_creds_vol.clone()]),
        allowed_public_ca_volumes: BTreeSet::new(),
        allowed_internal_networks: BTreeSet::from([net_name.clone()]),
        allowed_egress_proxy_urls: BTreeSet::new(),
    };
    let mgr = Arc::new(
        PersistentSessionManager::open(
            &dir.path().join("ps-state"),
            Arc::clone(&rt) as _,
            PersistentSessionQuotaV1::default(),
        )
        .unwrap()
        .with_policy(ps_policy)
        .unwrap(),
    );
    let mission_id = Uuid::new_v4();
    let mission_rev_id = format!("rev-neon-mission-{}", Uuid::new_v4().simple());
    let ca_cert =
        reqwest::Certificate::from_pem(&fs::read(pki_dir.join("ca.crt")).unwrap()).unwrap();
    let client_id =
        reqwest::Identity::from_pem(&fs::read(pki_dir.join("client.pem")).unwrap()).unwrap();
    let mtls_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .identity(client_id.clone())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let ks_coord = Arc::new(KillSwitchCoordinator::new());
    let rev_source = Arc::new(LiveGatewayRevocationSource {
        handle: tokio::runtime::Handle::current(),
        client: mtls_client,
        endpoint: format!("https://127.0.0.1:{host_gp_port}"),
        bearer: runner_tok.to_owned(),
        tenant_id: tenant_id.to_owned(),
        mission_id,
        revocation_id: mission_rev_id.clone(),
    });
    let watcher = mgr.spawn_reconciling_kill_switch_watcher(
        &ks_coord,
        rev_source,
        KillSwitchWatcherConfig {
            remove_workspace_volume: true,
            reconcile_interval: Duration::from_millis(150),
            max_removal_retries: 3,
            retry_backoff: Duration::from_millis(50),
        },
    );
    let now = now_ms();
    let rec = mgr
        .create_session(
            PersistentSessionCreateRequestV1 {
                tenant_id: tenant_id.into(),
                owner_principal_id: "user:neon-op".into(),
                mission_id: Some(mission_id),
                image_ref: unleash_img,
                hardening: PersistentContainerHardeningV1::default(),
                egress: PersistentEgressModeV1::ControlledInternal {
                    network_name: net_name.clone(),
                    public_ca_volume: None,
                    egress_proxy_url: None,
                },
                absolute_ttl_secs: 600,
                idle_timeout_secs: 300,
                env: BTreeMap::new(),
                guard_creds_volume: Some(worker_creds_vol.clone()),
            },
            now,
        )
        .expect("create persistent Unleash container");
    gp_cleanup.containers.push(rec.container_name.clone());
    gp_cleanup.volumes.push(rec.workspace_volume.clone());

    // Helper: run `unleash-guard-runner` inside the live persistent container!
    let exec_runner = |extra_args: Vec<String>| {
        let mut argv = vec![
            "unleash-guard-runner".to_owned(),
            "--endpoint".to_owned(),
            "https://aig-gp-gw:8443".to_owned(),
            "--creds-dir".to_owned(),
            "/run/guard-creds".to_owned(),
        ];
        argv.extend(extra_args);
        mgr.exec_in_session(
            rec.session_id,
            tenant_id,
            "user:neon-op",
            &argv,
            "/workspace",
            20,
            now_ms(),
        )
        .expect("exec unleash-guard-runner")
    };

    // Wait for gateway TLS 1.3 + mTLS readiness via real Unleash `HttpGuardAdapter::probe`!
    let mut probe_val: Option<Value> = None;
    for _ in 0..30 {
        let res = exec_runner(vec!["probe".into()]);
        if res.exit_code == 0 {
            probe_val = Some(serde_json::from_str(&res.stdout).unwrap());
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let probe = probe_val.expect("Unleash HttpGuardAdapter mTLS probe must succeed");
    assert_eq!(probe["active_eval_contract"], "unleash.guard.v1.1");
    assert_eq!(probe["capabilities"]["supports_revocation"], true);
    assert_eq!(probe["capabilities"]["supports_remote_approval"], true);
    assert_eq!(probe["capabilities"]["supports_audit_reference"], true);

    // Helper to write a JSON request inside `/workspace` of the persistent container.
    let write_req = |filename: &str, payload: &Value| {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(payload).unwrap());
        let res = mgr
            .exec_in_session(
                rec.session_id,
                tenant_id,
                "user:neon-op",
                &[
                    "sh".into(),
                    "-c".into(),
                    format!("printf '%s' '{encoded}' | base64 -d > /workspace/{filename}"),
                ],
                "/workspace",
                15,
                now_ms(),
            )
            .unwrap();
        assert_eq!(res.exit_code, 0, "write_req stderr: {}", res.stderr);
    };

    let project_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let invocation_id = Uuid::new_v4();
    let attempt_id = Uuid::new_v4();
    let deadline_ms = now_ms() + 120_000;
    let subject_key = format!("agent:{agent_id}");
    let subject_obj = json!({
        "kind": "invocation",
        "principal_id": "user:neon-op",
        "cause_ref": format!("mission:{mission_id}"),
        "invocation_id": invocation_id.to_string(),
        "attempt_id": attempt_id.to_string(),
        "replay_worker_id": null,
        "agent_id": agent_id.to_string(),
        "role_version": null,
        "skill_version": null,
        "mission_id": mission_id.to_string()
    });
    let isolation_obj = json!({
        "mode": "strict",
        "require_process_confinement": true,
        "required_capabilities": ["network_egress_proxy_only"]
    });

    // STEP 1: `ALLOW` action (workspace read/write) -> persists `/workspace/unleash-step1.txt`!
    let allow_action_id = Uuid::new_v4();
    let allow_req = json!({
        "evaluation_id": Uuid::new_v4().to_string(),
        "previous_evaluation_id": null,
        "action_id": allow_action_id.to_string(),
        "subject": subject_obj,
        "project_id": project_id.to_string(),
        "scope_revision": 1,
        "verb": "fs.read",
        "resource_refs": ["/workspace/unleash-step1.txt"],
        "payload_digest": sha256_prefixed(b"step1-allow"),
        "effects_class": "local_read",
        "policy_revision": 12,
        "action_deadline": deadline_ms,
        "isolation_requirements": isolation_obj,
        "approval_resolution": null
    });
    write_req("req-allow.json", &allow_req);
    let r_allow = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-allow.json".into(),
        "--write-workspace-file".into(),
        "/workspace/unleash-step1.txt".into(),
        "--write-content".into(),
        "persisted-after-guardport-allow\n".into(),
    ]);
    assert_eq!(r_allow.exit_code, 0, "allow stderr: {}", r_allow.stderr);
    let v_allow: Value = serde_json::from_str(&r_allow.stdout).unwrap();
    assert_eq!(v_allow["response"]["decision"], "allow");
    assert_eq!(v_allow["workspace_written"], true);

    // Verify persistent state survived across separate `exec` call!
    let check_file = mgr
        .exec_in_session(
            rec.session_id,
            tenant_id,
            "user:neon-op",
            &["cat".into(), "/workspace/unleash-step1.txt".into()],
            "/workspace",
            15,
            now_ms(),
        )
        .unwrap();
    assert_eq!(check_file.stdout, "persisted-after-guardport-allow\n");

    // STEP 2: `DENY` action (outside allowed `/workspace` root) -> fail-closed + signed audit verified!
    let deny_action_id = Uuid::new_v4();
    let deny_req = json!({
        "evaluation_id": Uuid::new_v4().to_string(),
        "previous_evaluation_id": null,
        "action_id": deny_action_id.to_string(),
        "subject": subject_obj,
        "project_id": project_id.to_string(),
        "scope_revision": 1,
        "verb": "fs.write",
        "resource_refs": ["path:/etc/shadow"],
        "payload_digest": sha256_prefixed(b"step2-deny"),
        "effects_class": "local_write",
        "policy_revision": 12,
        "action_deadline": deadline_ms,
        "isolation_requirements": isolation_obj,
        "approval_resolution": null
    });
    write_req("req-deny.json", &deny_req);
    let r_deny = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-deny.json".into(),
        "--write-workspace-file".into(),
        "/workspace/must-not-exist.txt".into(),
        "--write-content".into(),
        "forbidden".into(),
    ]);
    assert_eq!(r_deny.exit_code, 0, "deny stderr: {}", r_deny.stderr);
    let v_deny: Value = serde_json::from_str(&r_deny.stdout).unwrap();
    assert_eq!(v_deny["response"]["decision"], "deny");
    assert_eq!(v_deny["workspace_written"], false);
    let deny_audit_ref = v_deny["audit_ref"]
        .as_str()
        .expect("v1.1 deny must return audit_ref");
    let r_audit = exec_runner(vec![
        "audit".into(),
        "--action-id".into(),
        deny_action_id.to_string(),
        "--decision-ref".into(),
        deny_audit_ref.to_owned(),
    ]);
    assert_eq!(r_audit.exit_code, 0, "audit stderr: {}", r_audit.stderr);
    let v_audit: Value = serde_json::from_str(&r_audit.stdout).unwrap();
    assert!(
        v_audit["audit_id"].as_str().is_some(),
        "audit receipt must contain audit_id: {v_audit}"
    );

    // STEP 3: `REQUIRE_APPROVAL` (`approval_v1` Phase 1 -> Human Approval Phase 2 -> Replay blocked!)
    let appr_action_id = Uuid::new_v4();
    let appr_payload_digest = sha256_prefixed(b"step3-git-push");
    let phase1_req = json!({
        "evaluation_id": Uuid::new_v4().to_string(),
        "previous_evaluation_id": null,
        "action_id": appr_action_id.to_string(),
        "subject": subject_obj,
        "project_id": project_id.to_string(),
        "scope_revision": 1,
        "verb": "git.push",
        "resource_refs": ["git:repo:feat/neon-release"],
        "payload_digest": appr_payload_digest,
        "effects_class": "git_remote",
        "policy_revision": 12,
        "action_deadline": deadline_ms,
        "isolation_requirements": isolation_obj,
        "approval_resolution": null
    });
    write_req("req-appr-p1.json", &phase1_req);
    let r_p1 = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-p1.json".into(),
    ]);
    assert_eq!(r_p1.exit_code, 0, "p1 stderr: {}", r_p1.stderr);
    let v_p1: Value = serde_json::from_str(&r_p1.stdout).unwrap();
    assert_eq!(v_p1["response"]["decision"], "require_approval");
    let prev_eval_id = v_p1["response"]["decision_ref"]
        .as_str()
        .or_else(|| v_p1["response"]["evaluation_id"].as_str())
        .expect("phase 1 evaluation_id")
        .to_owned();

    // 3b. Forged non-canonical approval_digest MUST be refused fail-closed (`APPROVAL_DIGEST_MISMATCH`).
    let approval_id = format!("c15-neon-{}", Uuid::new_v4());
    let decided_at_ms = now_ms();
    let mut forged_req = json!({
        "evaluation_id": Uuid::new_v4().to_string(),
        "previous_evaluation_id": prev_eval_id,
        "action_id": appr_action_id.to_string(),
        "subject": subject_obj,
        "project_id": project_id.to_string(),
        "scope_revision": 1,
        "verb": "git.push",
        "resource_refs": ["git:repo:feat/neon-release"],
        "payload_digest": appr_payload_digest,
        "effects_class": "git_remote",
        "policy_revision": 12,
        "action_deadline": deadline_ms,
        "isolation_requirements": isolation_obj,
        "approval_resolution": {
            "previous_evaluation_id": prev_eval_id,
            "approval_id": approval_id,
            "decision": "approve",
            "actor_id": "user:neon-op",
            "decided_at_ms": decided_at_ms,
            "note": "forged digest probe",
            "approval_digest": "forged-not-sha256"
        }
    });
    write_req("req-appr-p2-forged.json", &forged_req);
    let r_forged = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-p2-forged.json".into(),
    ]);
    let forged_blocked = r_forged.exit_code != 0
        || serde_json::from_str::<Value>(&r_forged.stdout)
            .ok()
            .and_then(|v| v["response"]["decision"].as_str().map(str::to_owned))
            .is_some_and(|d| d != "allow");
    assert!(
        forged_blocked,
        "forged approval_digest must NOT return allow: stdout={} stderr={}",
        r_forged.stdout, r_forged.stderr
    );

    // 3c. AUD-GUARD-001 (A1=A): Compute canonical SHA-256 approval digest, verify premature Phase 2
    //     WITHOUT authoritative local human approval is refused (`APPROVAL_PENDING_LOCAL_HUMAN`),
    //     then record a real human `approve` via `POST /api/v1/human/approvals/{id}/decide` and
    //     submit Phase 2 for single-use `allow`!
    let approval_digest = sha256_prefixed(
        format!("{approval_id}:{prev_eval_id}:approved:user:neon-op:{decided_at_ms}").as_bytes(),
    );
    forged_req["evaluation_id"] = json!(Uuid::new_v4().to_string());
    forged_req["approval_resolution"]["note"] = json!("premature runner-only claim");
    forged_req["approval_resolution"]["approval_digest"] = json!(approval_digest);
    write_req("req-appr-p2-premature.json", &forged_req);
    let r_premature = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-p2-premature.json".into(),
    ]);
    let v_pre: Value = serde_json::from_str(&r_premature.stdout).unwrap();
    assert_eq!(
        v_pre["response"]["decision"], "deny",
        "AUD-GUARD-001: runner self-claimed Phase 2 without local human /decide must deny: {v_pre}"
    );
    assert_eq!(
        v_pre["response"]["reason_code"], "APPROVAL_PENDING_LOCAL_HUMAN",
        "AUD-GUARD-001: expected APPROVAL_PENDING_LOCAL_HUMAN: {v_pre}"
    );

    let human_mtls = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .identity(client_id.clone())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let id_resp: Value = human_mtls
        .get(format!(
            "https://127.0.0.1:{host_gp_port}/api/v1/human/identity"
        ))
        .bearer_auth(&operator_bearer)
        .send()
        .await
        .expect("GET /api/v1/human/identity")
        .error_for_status()
        .expect("human identity 200")
        .json()
        .await
        .unwrap();
    let admin_ctx = id_resp["contexts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mode"] == "administration")
        .expect("administration context")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let encoded_prev = prev_eval_id.replace(':', "%3A");
    let decide_status = human_mtls
        .post(format!(
            "https://127.0.0.1:{host_gp_port}/api/v1/human/approvals/{encoded_prev}/decide"
        ))
        .bearer_auth(&operator_bearer)
        .header("x-aiguard-context", &admin_ctx)
        .json(&json!({
            "version": 1,
            "operation_id": Uuid::new_v4().to_string(),
            "decision": "approve",
            "reason": "human approved in Neon E2E"
        }))
        .send()
        .await
        .expect("POST /api/v1/human/approvals/{id}/decide")
        .status();
    assert_eq!(decide_status, reqwest::StatusCode::OK);

    forged_req["evaluation_id"] = json!(Uuid::new_v4().to_string());
    forged_req["approval_resolution"]["note"] = json!("human approved in Neon E2E");
    let phase2_req = forged_req;
    write_req("req-appr-p2.json", &phase2_req);
    let r_p2 = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-p2.json".into(),
        "--write-workspace-file".into(),
        "/workspace/unleash-approved-once.txt".into(),
        "--write-content".into(),
        "executed-once-after-approval\n".into(),
    ]);
    assert_eq!(r_p2.exit_code, 0, "p2 stderr: {}", r_p2.stderr);
    let v_p2: Value = serde_json::from_str(&r_p2.stdout).unwrap();
    assert_eq!(
        v_p2["response"]["decision"], "allow",
        "Phase 2 approved action must allow: {v_p2}"
    );
    assert_eq!(v_p2["workspace_written"], true);

    // 3d. UNMODIFIED same-payload replay with a fresh `evaluation_id` (same `prev_eval_id`,
    //     same `payload_digest`, same `approval_resolution`) MUST be refused fail-closed
    //     (`APPROVAL_ALREADY_CONSUMED` / `409 Conflict`, never a second `allow`)!
    let mut unmodified_replay_req = phase2_req.clone();
    unmodified_replay_req["evaluation_id"] = json!(Uuid::new_v4().to_string());
    write_req("req-appr-replay-unmodified.json", &unmodified_replay_req);
    let r_unmod_replay = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-replay-unmodified.json".into(),
    ]);
    let unmod_replay_blocked = r_unmod_replay.exit_code != 0
        || serde_json::from_str::<Value>(&r_unmod_replay.stdout)
            .ok()
            .and_then(|v| v["response"]["decision"].as_str().map(str::to_owned))
            .is_some_and(|d| d != "allow");
    assert!(
        unmod_replay_blocked,
        "unmodified Phase 2 approval replay must NOT return allow: stdout={} stderr={}",
        r_unmod_replay.stdout, r_unmod_replay.stderr
    );

    // 3e. Phase 2 tampered replay (reusing `prev_eval_id` + `approval_id` with a mutated `payload_digest`)
    //     MUST also be refused fail-closed!
    let mut replay_req = phase2_req.clone();
    replay_req["evaluation_id"] = json!(Uuid::new_v4().to_string());
    replay_req["payload_digest"] = json!(sha256_prefixed(b"step3-tampered-payload"));
    write_req("req-appr-replay.json", &replay_req);
    let r_replay = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-appr-replay.json".into(),
    ]);
    let replay_blocked = r_replay.exit_code != 0
        || serde_json::from_str::<Value>(&r_replay.stdout)
            .ok()
            .and_then(|v| v["response"]["decision"].as_str().map(str::to_owned))
            .is_some_and(|d| d != "allow");
    assert!(
        replay_blocked,
        "tampered approval replay must NOT return allow: stdout={} stderr={}",
        r_replay.stdout, r_replay.stderr
    );

    // STEP 4: Egress Control negative oracle (no raw internet on `--internal` network!)
    let r_egress = exec_runner(vec![
        "egress-probe".into(),
        "--url".into(),
        "https://1.1.1.1".into(),
    ]);
    assert_eq!(r_egress.exit_code, 0);
    let v_egress: Value = serde_json::from_str(&r_egress.stdout).unwrap();
    assert_eq!(
        v_egress["reachable"], false,
        "direct external egress must be blocked"
    );

    // STEP 5: Live Revocation (`POST /v1/revocations`) -> late `evaluate` DENIED + persistent container destroyed!
    let revoke_req = json!({
        "subject_key": subject_key,
        "project_id": null,
        "reason": "neon_e2e_live_revocation",
        "revision": 1,
        "actor_id": "user:secops",
        "revocation_id": format!("rev-neon-{}", Uuid::new_v4())
    });
    write_req("req-revoke.json", &revoke_req);
    let r_rev = exec_runner(vec![
        "revoke".into(),
        "--request-file".into(),
        "/workspace/req-revoke.json".into(),
    ]);
    assert_eq!(r_rev.exit_code, 0, "revoke stderr: {}", r_rev.stderr);

    let mut late_req = allow_req.clone();
    late_req["evaluation_id"] = json!(Uuid::new_v4().to_string());
    late_req["action_id"] = json!(Uuid::new_v4().to_string());
    write_req("req-late.json", &late_req);
    let r_late = exec_runner(vec![
        "evaluate".into(),
        "--request-file".into(),
        "/workspace/req-late.json".into(),
    ]);
    assert_eq!(r_late.exit_code, 0, "late stderr: {}", r_late.stderr);
    let v_late: Value = serde_json::from_str(&r_late.stdout).unwrap();
    assert_eq!(
        v_late["response"]["decision"], "deny",
        "revoked subject must be denied immediately: {v_late}"
    );

    // Post `POST /v1/revocations` targeting `mission:{mission_id}` -> REAL `spawn_reconciling_kill_switch_watcher`
    // MUST automatically kill & destroy the running persistent container (zero manual `mgr.revoke_session()` call)!
    let mtls_async = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(client_id)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let rev_mission_resp = mtls_async
        .post(format!("https://127.0.0.1:{host_gp_port}/v1/revocations"))
        .bearer_auth(runner_tok)
        .header("x-unleash-guard-contract", "unleash.guard.v1.1")
        .json(&json!({
            "schema_version": "unleash.guard.v1.1",
            "request_id": format!("req-{}", Uuid::new_v4()),
            "revocation_id": mission_rev_id,
            "subject_kind": "mission",
            "subject_key": format!("mission:{mission_id}"),
            "scope": "global",
            "reason": "guardport_automatic_watcher_kill_switch",
            "revision": 2,
            "actor_id": "user:secops"
        }))
        .send()
        .await
        .expect("post mission revocation");
    assert_eq!(rev_mission_resp.status().as_u16(), 200);

    let ks_started = std::time::Instant::now();
    for _ in 0..100 {
        let running = rt.is_container_running(&rec.container_name).unwrap();
        let state = mgr
            .get_session_status(rec.session_id, tenant_id, "user:neon-op", now_ms())
            .unwrap()
            .state;
        if !running && state == PersistentSessionStateV1::Revoked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let ks_elapsed_ms = ks_started.elapsed().as_millis();
    eprintln!(
        "[neon_e2e] automatic kill-switch container+volume+sqlite revocation elapsed={ks_elapsed_ms}ms"
    );
    watcher.abort();
    assert!(
        !rt.is_container_running(&rec.container_name).unwrap(),
        "spawn_reconciling_kill_switch_watcher must automatically destroy container on POST /v1/revocations"
    );
    let final_rec = mgr
        .get_session_status(rec.session_id, tenant_id, "user:neon-op", now_ms())
        .unwrap();
    assert_eq!(final_rec.state, PersistentSessionStateV1::Revoked);
    assert!(mgr.store().verify_audit_chain().unwrap() >= 6);

    // Clean up ephemeral E2E gateway, network, and volumes.
    let _ = Command::new("docker")
        .args(["rm", "-f", &gw_container])
        .output();
    let _ = Command::new("docker")
        .args(["network", "rm", &net_name])
        .output();
    let _ = Command::new("docker")
        .args([
            "volume",
            "rm",
            "-f",
            &gw_data_vol,
            &gw_cfg_vol,
            &worker_creds_vol,
        ])
        .output();
}

/// Real Web & CLI Authorization Code + PKCE S256 login against the LIVE mutualized
/// `ovtp-ops` Keycloak (`https://sso.ovpt.test:18440/realms/ai-guard`) through
/// `deploy/docker/compose.ovtp-sso.yaml` (`agentsandbox-control:neon`).
#[tokio::test]
#[ignore = "requires Docker daemon, agentsandbox-control:neon, and live ovtp-ops Keycloak"]
async fn e2e_ovtp_ops_oidc_real_stack_web_cli_rbac_cross_realm_refresh_logout() {
    let ovtp_root = std::env::var("OVTP_OPS_DIR").unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace parent directory")
            .join("ovtp-ops")
            .to_string_lossy()
            .into_owned()
    });
    let ca_path = Path::new(&ovtp_root).join(".state/public/ca.crt");
    let handoff_path = Path::new(&ovtp_root).join(".state/clients/ai-guard/handoff.json");
    assert!(ca_path.is_file(), "ovtp-ops CA cert missing");
    assert!(handoff_path.is_file(), "ovtp-ops ai-guard handoff missing");

    let ca_pem = fs::read_to_string(&ca_path).unwrap();
    let handoff: Value = serde_json::from_str(&fs::read_to_string(&handoff_path).unwrap()).unwrap();
    let users = handoff["test_users"].as_array().unwrap();
    let find_user = |uname: &str| -> (String, String) {
        let u = users
            .iter()
            .find(|u| u["username"] == uname)
            .unwrap_or_else(|| panic!("missing user {uname}"));
        (
            u["id"].as_str().unwrap().to_owned(),
            u["password"].as_str().unwrap().to_owned(),
        )
    };
    let (admin_sub, admin_pw) = find_user("admin-ai-guard");
    let (user1_sub, user1_pw) = find_user("user-1");
    let (user2_sub, user2_pw) = find_user("user-2");

    // Use a dedicated ephemeral compose project name + ports so we never collide with user stacks.
    let project = format!(
        "ai-guard-ovtp-e2e-{}",
        &Uuid::new_v4().simple().to_string()[..6]
    );
    let free_port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let gw_port = free_port();
    let dash_port = free_port();
    let compose_file = "deploy/docker/compose.ovtp-sso.yaml";

    // Ensure clean teardown even if an assertion fails.
    struct ComposeGuard(String);
    impl Drop for ComposeGuard {
        fn drop(&mut self) {
            let _ = Command::new("docker")
                .args([
                    "compose",
                    "-f",
                    "deploy/docker/compose.ovtp-sso.yaml",
                    "-p",
                    &self.0,
                    "down",
                    "-v",
                    "--remove-orphans",
                ])
                .output();
        }
    }
    let _guard = ComposeGuard(project.clone());

    // 1. Build Setup v2 manifest pointing to live ovtp-ops Keycloak (HTTPS strict + public CA PEM).
    let manifest_tmpl =
        fs::read_to_string("docs/setup/sso/examples/ovtp-ops-manifest.template.json").unwrap();
    let mut manifest: Value = serde_json::from_str(&manifest_tmpl).unwrap();
    manifest["ca_bundle_pem"] = json!(ca_pem);
    manifest["tenants"][0]["identities"][0]["principal"]["subject"] = json!(admin_sub);
    manifest["tenants"][0]["identities"][1]["principal"]["subject"] = json!(user1_sub);
    manifest["tenants"][0]["identities"][2]["principal"]["subject"] = json!(user2_sub);
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    // 2. Run `setup prepare` inside Compose (network_mode: none, zero host SMB bind!).
    let mut setup_child = Command::new("docker")
        .args([
            "compose",
            "-f",
            compose_file,
            "-p",
            &project,
            "--profile",
            "sso-prepare",
            "run",
            "--rm",
            "-T",
            "setup",
        ])
        .env("AI_GUARD_CONTROL_IMAGE", control_image())
        .env("AI_GUARD_GATEWAY_PORT", gw_port.to_string())
        .env("AI_GUARD_DASHBOARD_PORT", dash_port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn compose setup");
    setup_child
        .stdin
        .take()
        .unwrap()
        .write_all(&manifest_bytes)
        .unwrap();
    let setup_out = setup_child.wait_with_output().unwrap();
    assert!(
        setup_out.status.success(),
        "compose setup failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&setup_out.stdout),
        String::from_utf8_lossy(&setup_out.stderr)
    );

    // 3. Start full stack (`gateway` on `ovtp-identity` + `dashboard` + `ingress`)!
    let up_out = Command::new("docker")
        .args([
            "compose",
            "-f",
            compose_file,
            "-p",
            &project,
            "up",
            "-d",
            "--wait",
        ])
        .env("AI_GUARD_CONTROL_IMAGE", control_image())
        .env("AI_GUARD_GATEWAY_PORT", gw_port.to_string())
        .env("AI_GUARD_DASHBOARD_PORT", dash_port.to_string())
        .output()
        .expect("compose up");
    assert!(
        up_out.status.success(),
        "compose up failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&up_out.stdout),
        String::from_utf8_lossy(&up_out.stderr)
    );

    let ca_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let gw_base = format!("http://127.0.0.1:{gw_port}");
    let dash_base = format!("http://127.0.0.1:{dash_port}");
    // Canonical HTTPS web origin registered in `ovtp-ops` `ai-guard-web` client
    // and in `ovtp-ops-manifest.template.json` (`OidcTransportModeV1::HttpsOnly`).
    let web_origin = manifest["gateway"]["web_origin"]
        .as_str()
        .unwrap()
        .to_owned();

    // Strict TLS 1.3 client with ovtp-ops public CA and deterministic SNI resolution
    // `sso.ovpt.test -> 127.0.0.1:18440` (no /etc/hosts modification required).
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(ca_cert)
        .resolve(
            "sso.ovpt.test",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18440),
        )
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 4. Verify CLI profile, Dashboard UI static assets, and Mode 1 non-regression (404 without Allow on /v1/*).
    let cli_prof: Value = client
        .get(format!("{gw_base}/auth/oidc/cli-profile"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cli_prof["enabled"], true);
    assert_eq!(cli_prof["native_admission_available"], true);
    assert_eq!(
        cli_prof["provider"]["issuer"],
        "https://sso.ovpt.test:18440/realms/ai-guard"
    );

    let dash_home = client.get(format!("{dash_base}/")).send().await.unwrap();
    assert_eq!(dash_home.status(), reqwest::StatusCode::OK);

    let v1_closed = client
        .get(format!("{gw_base}/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(v1_closed.status(), reqwest::StatusCode::NOT_FOUND);
    assert!(v1_closed.headers().get("allow").is_none());

    fn collect_cookies(jar: &mut BTreeMap<String, String>, headers: &reqwest::header::HeaderMap) {
        for val in headers.get_all(reqwest::header::SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(nv) = s.split(';').next()
                && let Some((k, v)) = nv.split_once('=')
            {
                jar.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
    }

    fn cookie_header(jar: &BTreeMap<String, String>) -> String {
        jar.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    // Helper performing a FULL real Web Authorization Code + PKCE S256 login against live ovtp-ops Keycloak!
    struct WebOidcSession {
        access_token: String,
        refresh_token: Option<String>,
        authentication_id: String,
        generation: u32,
    }

    async fn web_oidc_login(
        client: &reqwest::Client,
        dash_base: &str,
        web_origin: &str,
        username: &str,
        password: &str,
    ) -> WebOidcSession {
        let mut dash_cookies = BTreeMap::new();
        let mut kc_cookies = BTreeMap::new();

        let start_resp = client
            .post(format!("{dash_base}/auth/oidc/start"))
            .header("Origin", web_origin)
            .json(&json!({ "version": 1 }))
            .send()
            .await
            .unwrap();
        let start_status = start_resp.status();
        collect_cookies(&mut dash_cookies, start_resp.headers());
        let set_cookie_raw: Vec<String> = start_resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let start_text = start_resp.text().await.unwrap();
        assert_eq!(
            start_status,
            reqwest::StatusCode::OK,
            "/auth/oidc/start failed: {start_text}"
        );
        // Verify strict HttpsOnly `__Host-aiguard_oidc` + `Secure` + `HttpOnly` + `SameSite=Lax` cookie!
        assert!(
            set_cookie_raw.iter().any(|c| {
                c.starts_with("__Host-aiguard_oidc=")
                    && c.contains("Secure")
                    && c.contains("HttpOnly")
                    && c.contains("SameSite=Lax")
            }),
            "missing strict __Host-aiguard_oidc Secure cookie: {set_cookie_raw:?}"
        );
        let start_json: Value = serde_json::from_str(&start_text).unwrap();
        let auth_url = start_json["authorization_url"].as_str().unwrap().to_owned();
        let corr_token = start_json["correlation_token"].as_str().unwrap().to_owned();

        // GET Keycloak login page -> capture KC cookies + extract form action URL
        let kc_page = client.get(&auth_url).send().await.unwrap();
        let kc_status = kc_page.status();
        collect_cookies(&mut kc_cookies, kc_page.headers());
        let html = kc_page.text().await.unwrap();
        assert_eq!(
            kc_status,
            reqwest::StatusCode::OK,
            "Keycloak auth page failed ({kc_status}): {html}"
        );
        let action_marker = "action=\"";
        let start_idx = html
            .find(action_marker)
            .expect("Keycloak login form action missing")
            + action_marker.len();
        let end_idx = html[start_idx..].find('"').unwrap() + start_idx;
        let form_action = html[start_idx..end_idx].replace("&amp;", "&");

        // POST real credentials to Keycloak -> expect 302 callback to `web_origin/auth/oidc/callback`
        let post_resp = client
            .post(&form_action)
            .header(reqwest::header::COOKIE, cookie_header(&kc_cookies))
            .form(&[("username", username), ("password", password)])
            .send()
            .await
            .unwrap();
        assert_eq!(
            post_resp.status(),
            reqwest::StatusCode::FOUND,
            "Keycloak login did not redirect for {username}"
        );
        let cb_url = post_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            cb_url.starts_with(&format!("{web_origin}/auth/oidc/callback")),
            "unexpected callback url: {cb_url}"
        );

        // Follow callback to dashboard (TLS-terminated loopback ingress -> local HTTP dashboard)
        // with `__Host-aiguard_oidc` correlation cookie -> gateway exchanges code + PKCE S256 over `ovtp-identity`!
        let local_cb_url = cb_url.replacen(web_origin, dash_base, 1);
        let cb_resp = client
            .get(&local_cb_url)
            .header(reqwest::header::COOKIE, cookie_header(&dash_cookies))
            .send()
            .await
            .unwrap();
        collect_cookies(&mut dash_cookies, cb_resp.headers());
        assert!(
            cb_resp.status().is_redirection() || cb_resp.status().is_success(),
            "callback failed with {}",
            cb_resp.status()
        );

        // Redeem single-use correlation_token for real access_token + refresh_token
        let tok_resp = client
            .post(format!("{dash_base}/auth/oidc/tokens"))
            .header("Origin", web_origin)
            .header(reqwest::header::COOKIE, cookie_header(&dash_cookies))
            .json(&json!({ "version": 1, "correlation_token": corr_token }))
            .send()
            .await
            .unwrap();
        let tok_status = tok_resp.status();
        let tok_text = tok_resp.text().await.unwrap();
        assert_eq!(
            tok_status,
            reqwest::StatusCode::OK,
            "/auth/oidc/tokens failed for {username}: {tok_text}"
        );
        let tok_json: Value = serde_json::from_str(&tok_text).unwrap();
        WebOidcSession {
            access_token: tok_json["access_token"].as_str().unwrap().to_owned(),
            refresh_token: tok_json["refresh_token"].as_str().map(str::to_owned),
            authentication_id: tok_json["authentication_id"].as_str().unwrap().to_owned(),
            generation: tok_json["generation"].as_u64().unwrap() as u32,
        }
    }

    // 5. Real Web Login + RBAC verification for `admin-ai-guard`, `user-1`, and `user-2`!
    let admin_sess = web_oidc_login(
        &client,
        &dash_base,
        &web_origin,
        "admin-ai-guard",
        &admin_pw,
    )
    .await;

    let admin_id_resp = client
        .get(format!("{gw_base}/api/v1/human/identity"))
        .bearer_auth(&admin_sess.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_id_resp.status(), reqwest::StatusCode::OK);
    let admin_id_json: Value = admin_id_resp.json().await.unwrap();
    let admin_ctx_id = admin_id_json["contexts"]
        .as_array()
        .expect("admin contexts array")
        .iter()
        .find(|c| c["mode"] == "administration")
        .unwrap_or_else(|| {
            panic!("admin-ai-guard must expose an administration context: {admin_id_json}")
        })["id"]
        .as_str()
        .expect("admin context id")
        .to_owned();

    let admin_cfg_resp = client
        .get(format!("{gw_base}/api/v1/human/admin/configuration"))
        .bearer_auth(&admin_sess.access_token)
        .header("x-aiguard-context", &admin_ctx_id)
        .send()
        .await
        .unwrap();
    let admin_cfg_status = admin_cfg_resp.status();
    let admin_cfg_text = admin_cfg_resp.text().await.unwrap();
    assert_eq!(
        admin_cfg_status,
        reqwest::StatusCode::OK,
        "admin-ai-guard must access /api/v1/human/admin/configuration: {admin_cfg_text}"
    );

    // User 1 & User 2: valid identity (200), ZERO administration context, and STRICTLY FORBIDDEN (403) on admin configuration!
    for (uname, pw) in [("user-1", &user1_pw), ("user-2", &user2_pw)] {
        let usess = web_oidc_login(&client, &dash_base, &web_origin, uname, pw).await;
        let id_resp = client
            .get(format!("{gw_base}/api/v1/human/identity"))
            .bearer_auth(&usess.access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(id_resp.status(), reqwest::StatusCode::OK);
        let id_json: Value = id_resp.json().await.unwrap();
        let ctxs = id_json["contexts"].as_array().expect("user contexts");
        assert!(
            ctxs.iter().all(|c| c["mode"] != "administration"),
            "{uname} must NOT receive an administration context: {id_json}"
        );
        let u_ctx_id = ctxs[0]["id"].as_str().expect("user context id").to_owned();

        let adm_resp = client
            .get(format!("{gw_base}/api/v1/human/admin/configuration"))
            .bearer_auth(&usess.access_token)
            .header("x-aiguard-context", &u_ctx_id)
            .send()
            .await
            .unwrap();
        assert_eq!(
            adm_resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "{uname} must be refused 403 on admin endpoint"
        );
    }

    // 6. Real Web Refresh Token rotation for `admin-ai-guard`!
    let refresh_tok = admin_sess
        .refresh_token
        .expect("Keycloak must issue refresh_token");
    let ref_resp = client
        .post(format!("{dash_base}/auth/oidc/refresh"))
        .header("Origin", &web_origin)
        .bearer_auth(&admin_sess.access_token)
        .json(&json!({
            "version": 1,
            "authentication_id": admin_sess.authentication_id,
            "generation": admin_sess.generation,
            "refresh_token": refresh_tok
        }))
        .send()
        .await
        .unwrap();
    let ref_status = ref_resp.status();
    let ref_text = ref_resp.text().await.unwrap();
    assert_eq!(
        ref_status,
        reqwest::StatusCode::OK,
        "Web OIDC refresh must succeed: {ref_text}"
    );
    let ref_json: Value = serde_json::from_str(&ref_text).unwrap();
    let refreshed_access = ref_json["access_token"].as_str().unwrap().to_owned();
    let refreshed_auth_id = ref_json["authentication_id"].as_str().unwrap().to_owned();
    let refreshed_gen = ref_json["generation"].as_u64().unwrap() as u32;
    assert_eq!(refreshed_gen, admin_sess.generation + 1);
    assert_eq!(
        client
            .get(format!("{gw_base}/api/v1/human/identity"))
            .bearer_auth(&refreshed_access)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // 7. Cross-realm negative oracle: cryptographically valid RS256-signed JWT
    //    claiming `ovtp-ops` `unleash` realm MUST be rejected fail-closed (`401 Unauthorized`)!
    let xrealm_key_pem = run_ok("openssl", &["genrsa", "-traditional", "2048"]);
    let xrealm_der_b64: String = xrealm_key_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let xrealm_key_der = base64::engine::general_purpose::STANDARD
        .decode(xrealm_der_b64)
        .expect("decode PKCS#1 RSA DER from openssl genrsa -traditional");
    let mut xrealm_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    xrealm_header.kid = Some("unleash-realm-key-1".into());
    let xrealm_claims = json!({
        "iss": "https://sso.ovpt.test:18440/realms/unleash",
        "sub": "user-1",
        "aud": "ai-guard-api",
        "exp": (now_ms() / 1000) + 600,
        "iat": now_ms() / 1000,
    });
    let signed_cross_realm_jwt = jsonwebtoken::encode(
        &xrealm_header,
        &xrealm_claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(&xrealm_key_der),
    )
    .expect("sign cross-realm RS256 JWT");
    let xrealm_resp = client
        .get(format!("{gw_base}/api/v1/human/identity"))
        .bearer_auth(&signed_cross_realm_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        xrealm_resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "signed cross-realm RS256 token must be rejected 401"
    );

    // 8. Real CLI PKCE S256 login (`ai-guard-cli`) + `/auth/oidc/native-intent` + `/auth/oidc/admit`!
    let intent_resp = client
        .post(format!("{gw_base}/auth/oidc/native-intent"))
        .json(&json!({ "version": 1, "action": { "kind": "login" } }))
        .send()
        .await
        .unwrap();
    let intent_status = intent_resp.status();
    let intent_text = intent_resp.text().await.unwrap();
    assert_eq!(
        intent_status,
        reqwest::StatusCode::OK,
        "native-intent failed: {intent_text}"
    );
    let intent_json: Value = serde_json::from_str(&intent_text).unwrap();
    let intent_id = intent_json["intent_id"].as_str().unwrap().to_owned();

    let mut cli_kc_cookies = BTreeMap::new();
    let verifier = "neon-cli-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let cli_redirect = "http://127.0.0.1:18999/oidc/callback";
    let cli_state = Uuid::new_v4().to_string();
    let cli_auth_url = reqwest::Url::parse_with_params(
        "https://sso.ovpt.test:18440/realms/ai-guard/protocol/openid-connect/auth",
        &[
            ("client_id", "ai-guard-cli"),
            ("response_type", "code"),
            ("scope", "openid profile"),
            ("redirect_uri", cli_redirect),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", cli_state.as_str()),
        ],
    )
    .unwrap();
    let cli_page = client.get(cli_auth_url).send().await.unwrap();
    assert_eq!(cli_page.status(), reqwest::StatusCode::OK);
    collect_cookies(&mut cli_kc_cookies, cli_page.headers());
    let cli_html = cli_page.text().await.unwrap();
    let start_idx = cli_html.find("action=\"").unwrap() + 8;
    let end_idx = cli_html[start_idx..].find('"').unwrap() + start_idx;
    let cli_action = cli_html[start_idx..end_idx].replace("&amp;", "&");
    let cli_login = client
        .post(&cli_action)
        .header(reqwest::header::COOKIE, cookie_header(&cli_kc_cookies))
        .form(&[("username", "user-1"), ("password", user1_pw.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(cli_login.status(), reqwest::StatusCode::FOUND);
    let cli_cb = cli_login
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_cb = reqwest::Url::parse(cli_cb).unwrap();
    let code = parsed_cb
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("CLI auth code");
    let cli_tok_resp: Value = client
        .post("https://sso.ovpt.test:18440/realms/ai-guard/protocol/openid-connect/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "ai-guard-cli"),
            ("code", code.as_str()),
            ("redirect_uri", cli_redirect),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cli_access = cli_tok_resp["access_token"]
        .as_str()
        .expect("CLI access_token")
        .to_owned();
    let admit_resp = client
        .post(format!("{gw_base}/auth/oidc/admit"))
        .bearer_auth(&cli_access)
        .json(&json!({ "version": 1, "intent_id": intent_id }))
        .send()
        .await
        .unwrap();
    let admit_status = admit_resp.status();
    let admit_text = admit_resp.text().await.unwrap();
    assert_eq!(
        admit_status,
        reqwest::StatusCode::CREATED,
        "CLI OIDC /auth/oidc/admit failed: {admit_text}"
    );
    let cli_gw_resp = client
        .get(format!("{gw_base}/api/v1/human/identity"))
        .bearer_auth(&cli_access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        cli_gw_resp.status(),
        reqwest::StatusCode::OK,
        "CLI PKCE S256 token must authenticate on ai-guard gateway after admission"
    );

    // 9. Real Logout receipt & immediate session revocation!
    let logout_resp = client
        .post(format!("{dash_base}/auth/oidc/logout"))
        .header("Origin", &web_origin)
        .bearer_auth(&refreshed_access)
        .json(&json!({
            "version": 1,
            "authentication_id": refreshed_auth_id,
            "generation": refreshed_gen
        }))
        .send()
        .await
        .unwrap();
    let logout_status = logout_resp.status();
    let logout_text = logout_resp.text().await.unwrap();
    assert_eq!(
        logout_status,
        reqwest::StatusCode::OK,
        "OIDC logout must return 200 receipt: {logout_text}"
    );
    let post_logout = client
        .get(format!("{gw_base}/api/v1/human/identity"))
        .bearer_auth(&refreshed_access)
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_logout.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "logged-out bearer must be rejected 401"
    );

    // 10. Re-verify `ovtp-ops/scripts/verify.py` stays 100% GREEN!
    let verify_script = Path::new(&ovtp_root).join("scripts/verify.py");
    run_ok("python3", &[&verify_script.to_string_lossy()]);
}
