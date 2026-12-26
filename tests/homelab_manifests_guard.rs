//! AUD-GUARD-002 & AUD-X-002: Structural guard on Homelab Kubernetes manifests
//! and the dedicated mTLS interconnect router (`--interconnect-listen`).
//!
//! Ensures:
//! 1. No Gateway Service exposes a `targetPort` without a matching `containerPort`
//!    and CLI `--*listen` flag on `gateway`.
//! 2. DEV and QA must enable the complete mTLS component, never a standalone Service.
//! 3. `base/gateway-networkpolicy.yaml` explicitly permits internal `ingress` and
//!    `dashboard` traffic to `gateway:8787` and `gateway:8788`.
//! 4. The `components/interconnect-aifm-guardport` component wires
//!    `--interconnect-listen 0.0.0.0:8443` + strict mTLS cert/key/CA mounts matching
//!    `mtls-certificate.yaml` AND preserves internal `ingress`/`dashboard` access in
//!    `mtls-networkpolicy.yaml`.
//! 5. `gateway_interconnect_router` exposes ONLY `/healthz`, GuardPort (`/v1/*`),
//!    and AIFM Mode 2 (`/api/v1/installations/*`), refusing human/OIDC routes with 404.

use agentsandbox::{
    api::{GatewayState, TenantGateway, gateway_interconnect_router},
    audit::Store,
    guard_v1::policy::{GuardV1Config, GuardV1TenantConfig},
    policy::Policy,
    redaction::Redactor,
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tower::ServiceExt;

fn read_manifest(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

#[test]
fn every_gateway_service_port_has_a_listener_and_is_allowed() {
    let base_kustomization = read_manifest("deploy/kubernetes/homelab/base/kustomization.yaml");
    let base_gateway = read_manifest("deploy/kubernetes/homelab/base/gateway.yaml");
    let base_netpol = read_manifest("deploy/kubernetes/homelab/base/gateway-networkpolicy.yaml");
    let dev_kustomization =
        read_manifest("deploy/kubernetes/homelab/overlays/dev/kustomization.yaml");
    let qa_kustomization =
        read_manifest("deploy/kubernetes/homelab/overlays/qa/kustomization.yaml");

    // 1. Base gateway exposes 8787 (http) and 8788 (control) with matching CLI flags & containerPorts.
    for (flag, port) in [("--listen", "8787"), ("--control-listen", "8788")] {
        assert!(
            base_gateway.contains(flag) && base_gateway.contains(&format!("0.0.0.0:{port}")),
            "base/gateway.yaml must bind {flag} 0.0.0.0:{port}"
        );
        assert!(
            base_gateway.contains(&format!("containerPort: {port}")),
            "base/gateway.yaml must declare containerPort: {port}"
        );
    }

    // 2. Base kustomization includes internal gateway NetworkPolicy permitting ingress & dashboard.
    assert!(
        base_kustomization.contains("gateway-networkpolicy.yaml"),
        "base/kustomization.yaml must include gateway-networkpolicy.yaml"
    );
    assert!(
        base_netpol.contains("app: gateway")
            && base_netpol.contains("app: ingress")
            && base_netpol.contains("app: dashboard")
            && base_netpol.contains("port: 8787")
            && base_netpol.contains("port: 8788"),
        "base/gateway-networkpolicy.yaml must allow ingress & dashboard -> gateway:8787/8788"
    );

    // 3. Both deployed profiles need the listener, policy and Service together.
    for (env_name, kust) in [("dev", &dev_kustomization), ("qa", &qa_kustomization)] {
        assert!(
            kust.lines()
                .any(|line| line.trim() == "- ../../components/interconnect-aifm-guardport"),
            "overlays/{env_name} must enable the complete mTLS component"
        );
    }

    // 4. The interconnect component must be self-consistent.
    let ic_kust = read_manifest(
        "deploy/kubernetes/homelab/components/interconnect-aifm-guardport/kustomization.yaml",
    );
    let ic_svc = read_manifest(
        "deploy/kubernetes/homelab/components/interconnect-aifm-guardport/mtls-service.yaml",
    );
    let ic_cert = read_manifest(
        "deploy/kubernetes/homelab/components/interconnect-aifm-guardport/mtls-certificate.yaml",
    );
    let ic_netpol = read_manifest(
        "deploy/kubernetes/homelab/components/interconnect-aifm-guardport/mtls-networkpolicy.yaml",
    );
    let ic_patch = read_manifest(
        "deploy/kubernetes/homelab/components/interconnect-aifm-guardport/gateway-mtls-patch.yaml",
    );

    assert!(
        ic_kust.contains("gateway-mtls-patch.yaml"),
        "interconnect component must apply gateway-mtls-patch.yaml"
    );
    assert!(
        ic_svc.contains("targetPort: 8443") || ic_svc.contains("targetPort: mtls"),
        "mtls-service.yaml must target port 8443/mtls"
    );
    assert!(
        ic_cert.contains("secretName: ai-guard-mtls-server-tls"),
        "mtls-certificate.yaml must issue ai-guard-mtls-server-tls"
    );
    for required in [
        "--interconnect-listen",
        "0.0.0.0:8443",
        "--interconnect-tls-cert",
        "/run/mtls/tls.crt",
        "--interconnect-tls-key",
        "/run/mtls/tls.key",
        "--interconnect-mtls-ca-cert",
        "/run/mtls/ca.crt",
        "--aifm-config",
        "/run/aifm/aifm-config.json",
        "--guard-v1-config",
        "/run/guard-v1/guard-v1-config.json",
        "containerPort: 8443",
        "secretName: ai-guard-mtls-server-tls",
        "secretName: ai-guard-aifm-config",
        "secretName: ai-guard-guard-v1-config",
        "subPath: tls.crt",
        "subPath: tls.key",
        "subPath: ca.crt",
        "subPath: aifm-config.json",
        "subPath: guard-v1-config.json",
        "defaultMode: 288",
        "readOnly: true",
    ] {
        assert!(
            ic_patch.contains(required),
            "gateway-mtls-patch.yaml missing required interconnect setting: {required}"
        );
    }
    // AUD-GUARD-002: Bare directory Secret mount creates `..data/` symlinks rejected with ELOOP by control_fs.
    assert!(
        !ic_patch.lines().any(|l| l.trim() == "mountPath: /run/mtls"),
        "gateway-mtls-patch.yaml must NEVER mount /run/mtls as a bare directory Secret volume (causes ELOOP)"
    );
    // AUD-GUARD-002 & CDX-SYS-004: mtls-networkpolicy MUST NOT break internal dashboard/ingress
    // -> 8787/8788 traffic AND must allow persistent-unleash-workspace pods to reach gateway:8443.
    for required in [
        "app: ingress",
        "app: dashboard",
        "port: 8787",
        "port: 8788",
        "port: 8443",
        "ovpt-aifm",
        "unleash",
        "persistent-unleash-workspace",
    ] {
        assert!(
            ic_netpol.contains(required),
            "mtls-networkpolicy.yaml missing required ingress rule: {required}"
        );
    }

    // 5. PNC-G8: Audit anchor rotation CronJob component must be PSS restricted and invoke advance-anchor.
    let anchor_cj = read_manifest(
        "deploy/kubernetes/homelab/components/audit-anchor-cronjob/audit-anchor-cronjob.yaml",
    );
    for required in [
        "kind: CronJob",
        "ai-guard-audit-checkpoint",
        "advance-anchor",
        "automountServiceAccountToken: false",
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
        "ai-guard-audit-anchor",
    ] {
        assert!(
            anchor_cj.contains(required),
            "audit-anchor-cronjob.yaml missing required PNC-G8 setting: {required}"
        );
    }
}

#[tokio::test]
async fn interconnect_router_exposes_only_machine_surfaces_and_blocks_human_routes() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("tenant-a.sqlite");
    let store =
        Arc::new(Store::open_for_tenant(&db, "tenant-a", Redactor::new(vec![]), 10_000).unwrap());
    let mut cfg = GuardV1Config::default();
    let mut tc = GuardV1TenantConfig::default();
    tc.hmac_key = Some(b"interconnect-test-hmac-key-0123456789".to_vec());
    cfg.tenants.insert("tenant-a".into(), tc);

    let state = GatewayState::for_tenants_with_backend(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store,
            runner_token: "runner-token-ic-0123456789abcdef".into(),
            viewer_token: "viewer-token-ic-0123456789abcdef".into(),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .unwrap();

    let app = gateway_interconnect_router(state);

    // /healthz -> 200 OK
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // GuardPort /v1/health -> reachable (401 without token, proving route is mounted, not 404)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Human & OIDC surfaces MUST NEVER be mounted on the interconnect listener -> 404 Not Found.
    for forbidden_path in [
        "/api/v1/human/approvals",
        "/api/v1/human/overview",
        "/auth/oidc/start",
        "/control/status",
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(forbidden_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "interconnect router must never expose {forbidden_path}"
        );
    }
}

/// AUD-GUARD-002 / AUD-X-002 (A10 Option B): Real runtime proof that Kubernetes
/// directory Secret mounts (`tls.crt -> ..data/tls.crt`) fail closed (`ELOOP`)
/// under `control_fs.rs`, while the `subPath` regular-file projection (`0440`)
/// boots cleanly across `ServerIdentity`, `GuardV1Config`, and `AifmConfigV1`.
#[test]
fn aud_guard_002_subpath_secret_mounts_boot_while_k8s_symlink_dir_fails_closed() {
    use agentsandbox::{aifm::AifmConfigV1, tls::ServerIdentity};
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    // Generate a real self-signed ECDSA P-256 CA + server certificate using openssl.
    let gen_dir = root.join("gen");
    fs::create_dir(&gen_dir).unwrap();
    fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let ca_key = gen_dir.join("ca.key");
    let ca_crt = gen_dir.join("ca.crt");
    let srv_key = gen_dir.join("tls.key");
    let srv_csr = gen_dir.join("tls.csr");
    let srv_crt = gen_dir.join("tls.crt");

    let srv_ext = gen_dir.join("tls.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:gateway-mtls.ai-guard.svc.cluster.local,DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    let st_ca = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=ai-guard-test-ca",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        .expect("openssl req ca");
    assert!(
        st_ca.status.success(),
        "openssl ca failed: {}",
        String::from_utf8_lossy(&st_ca.stderr)
    );
    let st_srv = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
            "-subj",
            "/CN=gateway-mtls.ai-guard.svc.cluster.local",
        ])
        .output()
        .expect("openssl req server");
    assert!(
        st_srv.status.success(),
        "openssl srv csr failed: {}",
        String::from_utf8_lossy(&st_srv.stderr)
    );
    let st_sign = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-extfile",
            srv_ext.to_str().unwrap(),
            "-out",
            srv_crt.to_str().unwrap(),
            "-days",
            "2",
        ])
        .output()
        .expect("openssl x509 sign");
    assert!(
        st_sign.status.success(),
        "openssl sign failed: {}",
        String::from_utf8_lossy(&st_sign.stderr)
    );

    // 1. Simulate Kubernetes directory Secret volume (`..data` symlinks) -> MUST FAIL CLOSED (ELOOP).
    let k8s_dir_mount = root.join("k8s-dir-secret");
    let dot_data = k8s_dir_mount.join("..2026_12_11");
    fs::create_dir_all(&dot_data).unwrap();
    fs::set_permissions(&k8s_dir_mount, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&dot_data, fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["tls.crt", "tls.key", "ca.crt"] {
        let target = dot_data.join(name);
        fs::copy(gen_dir.join(name), &target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o440)).unwrap();
    }
    symlink(&dot_data, k8s_dir_mount.join("..data")).unwrap();
    for name in ["tls.crt", "tls.key", "ca.crt"] {
        symlink(format!("..data/{name}"), k8s_dir_mount.join(name)).unwrap();
    }
    assert!(
        ServerIdentity::from_files_with_client_ca(
            &k8s_dir_mount.join("tls.crt"),
            &k8s_dir_mount.join("tls.key"),
            Some(&k8s_dir_mount.join("ca.crt")),
        )
        .is_err(),
        "Kubernetes bare directory Secret mount (..data symlinks) MUST fail closed under control_fs"
    );

    // 2. Simulate Kubernetes `subPath` regular-file projection (`defaultMode: 288` = 0440) -> MUST BOOT!
    let subpath_mtls = root.join("subpath-mtls");
    let subpath_aifm = root.join("subpath-aifm");
    let subpath_gp = root.join("subpath-gp");
    for d in [&subpath_mtls, &subpath_aifm, &subpath_gp] {
        fs::create_dir(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for name in ["tls.crt", "tls.key", "ca.crt"] {
        let dst = subpath_mtls.join(name);
        fs::copy(gen_dir.join(name), &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o440)).unwrap();
    }
    ServerIdentity::from_files_with_client_ca(
        &subpath_mtls.join("tls.crt"),
        &subpath_mtls.join("tls.key"),
        Some(&subpath_mtls.join("ca.crt")),
    )
    .expect("subPath regular-file mTLS Secret projection (0440) must load cleanly");

    // Verify GuardV1Config & AifmConfigV1 also load cleanly from 0440 subPath regular files
    // (referenced secret key/token files remain strictly 0600 owned by UID 1000 per control_fs).
    let private_secrets = root.join("private-secrets");
    fs::create_dir(&private_secrets).unwrap();
    fs::set_permissions(&private_secrets, fs::Permissions::from_mode(0o700)).unwrap();
    let hmac_file = private_secrets.join("hmac.key");
    let runner_file = private_secrets.join("runner.token");
    fs::write(&hmac_file, "subpath-guard-v1-hmac-key-0123456789abcdef").unwrap();
    fs::write(&runner_file, "subpath-guard-v1-runner-token-0123456789\n").unwrap();
    fs::set_permissions(&hmac_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&runner_file, fs::Permissions::from_mode(0o600)).unwrap();
    let gp_cfg_file = subpath_gp.join("guard-v1-config.json");
    fs::write(
        &gp_cfg_file,
        serde_json::to_vec(&serde_json::json!({
            "tenants": {
                "tenant-a": {
                    "hmac_key_file": hmac_file,
                    "runner_token_file": runner_file
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&gp_cfg_file, fs::Permissions::from_mode(0o440)).unwrap();
    let loaded_gp = GuardV1Config::load_from_file(&gp_cfg_file)
        .expect("GuardV1Config must load cleanly from 0440 subPath projection");
    assert!(loaded_gp.tenants["tenant-a"].require_local_human_approval);

    let aifm_cfg_file = subpath_aifm.join("aifm-config.json");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/examples/aifm-config.example.json"),
        &aifm_cfg_file,
    )
    .unwrap();
    fs::set_permissions(&aifm_cfg_file, fs::Permissions::from_mode(0o440)).unwrap();
    let loaded_aifm = AifmConfigV1::load_private_file(&aifm_cfg_file)
        .expect("AifmConfigV1 must load cleanly from 0440 subPath projection");
    assert!(loaded_aifm.egress_policy.c12_control_endpoint.is_some());
}

#[test]
fn warm_pool_controller_deployment_stages_0600_private_inputs_matching_cli() {
    let raw = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("deploy/kubernetes/homelab/components/warm-pool-controller/deployment.yaml"),
    )
    .expect("read warm-pool-controller deployment");
    assert!(
        raw.contains("name: stage-private-inputs")
            && raw.contains("\"container-init\"")
            && raw.contains("\"stage-files\""),
        "deployment must stage 0600 private files owned by UID 1000 via native container-init stage-files"
    );
    assert!(
        raw.contains("medium: Memory"),
        "staged private inputs (including SA token) must stay in Memory emptyDir"
    );
    for arg in [
        "/run/warm-pool-private/config.json",
        "/run/warm-pool-private/authority.json",
        "/run/warm-pool-private/ca.crt",
        "/run/warm-pool-private/token",
        "--watch",
    ] {
        assert!(
            raw.contains(arg),
            "warm-pool-controller Deployment missing expected CLI arg `{arg}`"
        );
    }
    assert!(
        !raw.contains("defaultMode: 256"),
        "warm-pool-controller Deployment must not keep unreadable 0400 root-owned directory mounts"
    );
    for ha_token in [
        "replicas: 2",
        "type: RollingUpdate",
        "maxUnavailable: 0",
        "topologySpreadConstraints",
        "terminationGracePeriodSeconds: 30",
        "preStop",
        "--lease-name",
        "--lease-holder",
        "$(POD_NAME)",
        "--ready-file",
        "readinessProbe",
    ] {
        assert!(
            raw.contains(ha_token),
            "warm-pool-controller Deployment missing HA token `{ha_token}`"
        );
    }
}

#[test]
fn mandate_23_ha_manifests_enforce_qa_stateless_warmpool_lease_and_mysql_profile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/kubernetes/homelab");

    // 1. QA stateless facades: dashboard + ingress -> replicas: 2, spread, RollingUpdate maxUnavailable: 0, preStop, PDB.
    for file in [
        "overlays/qa/dashboard-patch.yaml",
        "overlays/qa/ingress-ha-patch.yaml",
    ] {
        let raw = fs::read_to_string(root.join(file)).expect(file);
        for token in [
            "replicas: 2",
            "type: RollingUpdate",
            "maxUnavailable: 0",
            "maxSurge: 1",
            "topologySpreadConstraints",
            "topologyKey: kubernetes.io/hostname",
            "terminationGracePeriodSeconds: 30",
            "preStop",
            "sleep:",
            "seconds: 5",
        ] {
            assert!(raw.contains(token), "{file} missing HA token `{token}`");
        }
    }
    let qa_pdb = fs::read_to_string(root.join("overlays/qa/pdb.yaml")).unwrap();
    assert!(qa_pdb.contains("name: dashboard-pdb") && qa_pdb.contains("app: dashboard"));
    assert!(qa_pdb.contains("name: ingress-pdb") && qa_pdb.contains("app: ingress"));
    assert!(qa_pdb.contains("minAvailable: 1"));

    // DEV stays lightweight (replicas: 1, no QA PDB patch).
    let dev_kust = fs::read_to_string(root.join("overlays/dev/kustomization.yaml")).unwrap();
    assert!(!dev_kust.contains("pdb.yaml"));

    // 2. warm-pool-controller RBAC + PDB for Kubernetes coordination.k8s.io/v1 Lease leader election.
    let wp_rbac =
        fs::read_to_string(root.join("components/warm-pool-controller/rbac.yaml")).unwrap();
    assert!(wp_rbac.contains("coordination.k8s.io") && wp_rbac.contains("leases"));
    assert!(wp_rbac.contains("ai-guard-warm-pool-leader"));
    let wp_pdb = fs::read_to_string(root.join("components/warm-pool-controller/pdb.yaml")).unwrap();
    assert!(wp_pdb.contains("minAvailable: 1") && wp_pdb.contains("app: warm-pool-controller"));

    // 3. ha-gateway-mysql opt-in component (HYP-GRD-007: single-writer-per-schema GET_LOCK
    //    invariant forbids `replicas: 2`, `RollingUpdate maxSurge: 1`, and single-replica PDB).
    let gw_ha =
        fs::read_to_string(root.join("components/ha-gateway-mysql/gateway-ha-mysql-patch.yaml"))
            .unwrap();
    let gw_ha_body: String = gw_ha
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for token in [
        "replicas: 1",
        "type: Recreate",
        "terminationGracePeriodSeconds: 45",
        "preStop",
        "startupProbe",
        "readinessProbe",
        "livenessProbe",
        "emptyDir",
    ] {
        assert!(
            gw_ha_body.contains(token),
            "ha-gateway-mysql patch missing warm-recovery token `{token}`"
        );
    }
    for forbidden in ["replicas: 2", "type: RollingUpdate", "maxSurge: 1"] {
        assert!(
            !gw_ha_body.contains(forbidden),
            "ha-gateway-mysql patch must NOT declare `{forbidden}` (violates owned MySQL GET_LOCK single-writer invariant)"
        );
    }
    let gw_kust =
        fs::read_to_string(root.join("components/ha-gateway-mysql/kustomization.yaml")).unwrap();
    assert!(
        !gw_kust.contains("pdb.yaml"),
        "ha-gateway-mysql must not attach a minAvailable: 1 PDB to a single-replica gateway"
    );
    assert!(
        !root.join("components/ha-gateway-mysql/pdb.yaml").exists(),
        "stale components/ha-gateway-mysql/pdb.yaml must be removed"
    );
}

/// OPUS-112: every Pod without an explicit identity runs as the namespace `default`
/// ServiceAccount, so no homelab binding may target it. The persistent-workspaces manager role
/// belongs to the gateway's API identity, and no Role may list or watch every Secret.
#[test]
fn opus_112_homelab_rbac_never_binds_the_default_service_account_nor_lists_secrets() {
    fn subjects(doc: &str) -> Vec<&str> {
        doc.lines()
            .skip_while(|line| *line != "subjects:")
            .skip(1)
            .take_while(|line| line.starts_with([' ', '-']))
            .map(|line| line.trim().trim_start_matches("- "))
            .collect()
    }
    fn yaml_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                yaml_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "yaml") {
                out.push(path);
            }
        }
    }

    let rbac = read_manifest(
        "deploy/kubernetes/homelab/components/persistent-unleash-workspaces/rbac.yaml",
    );
    let binding = rbac
        .split("\n---")
        .find(|doc| doc.contains("kind: RoleBinding"))
        .expect("persistent-workspaces RoleBinding");
    assert_eq!(
        subjects(binding),
        [
            "kind: ServiceAccount",
            "name: ai-guard-gateway",
            "namespace: ai-guard"
        ],
        "OPUS-112: bind the workspace manager role to the gateway identity, never to default"
    );

    let mut files = Vec::new();
    yaml_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/kubernetes/homelab"),
        &mut files,
    );
    let mut secret_rules = 0;
    for file in &files {
        for doc in fs::read_to_string(file).unwrap().split("\n---") {
            assert!(
                !subjects(doc).contains(&"name: default"),
                "OPUS-112: {} binds a role to ServiceAccount/default",
                file.display()
            );
            for pair in doc.lines().collect::<Vec<_>>().windows(2) {
                let (resources, verbs) = (pair[0].trim(), pair[1].trim());
                if resources.starts_with("resources:") && resources.contains("\"secrets\"") {
                    secret_rules += 1;
                    assert!(
                        !verbs.contains("\"list\"") && !verbs.contains("\"watch\""),
                        "OPUS-112: {} lets a role list or watch every Secret: {verbs}",
                        file.display()
                    );
                }
            }
        }
    }
    assert!(
        secret_rules > 0,
        "OPUS-112: no Secret rule in the homelab manifests"
    );
}

/// OPUS-028: behind Traefik -> ingress -> dashboard the gateway sees one TCP
/// peer for every browser. Each hop must name the client to the next one.
#[test]
fn opus_028_browser_path_names_the_client_to_the_gateway() {
    let manifest = |rel: &str| read_manifest(&format!("deploy/kubernetes/homelab/{rel}"));
    for rel in [
        "base/gateway.yaml",
        "components/interconnect-aifm-guardport/gateway-mtls-patch.yaml",
    ] {
        assert!(
            manifest(rel).contains("\"--oidc-trust-relay-client-key\""),
            "{rel}: the gateway must key anonymous OIDC starts on the relayed client"
        );
    }
    for rel in ["base/dashboard.yaml", "overlays/qa/dashboard-patch.yaml"] {
        assert!(
            manifest(rel).contains("\"--trust-ingress-client-key\""),
            "{rel}: the dashboard must relay the ingress client key"
        );
    }
    assert!(manifest("base/kustomization.yaml").contains("- dashboard-networkpolicy.yaml"));
    let netpol = manifest("base/dashboard-networkpolicy.yaml");
    assert!(
        netpol.contains("app: dashboard")
            && netpol.contains("app: ingress")
            && netpol.contains("port: 4000"),
        "only the ai-guard ingress may reach the dashboard"
    );
    for overlay in ["dev", "qa"] {
        let patch = manifest(&format!(
            "overlays/{overlay}/ingress-trusted-forwarder-patch.yaml"
        ));
        assert!(
            patch.contains("--trusted-forwarder") && patch.contains(".0/24"),
            "{overlay}: the ingress must trust Traefik's PodCIDRs only"
        );
        assert!(
            manifest(&format!("overlays/{overlay}/kustomization.yaml"))
                .contains("ingress-trusted-forwarder-patch.yaml")
        );
    }
}

/// OPUS-033 C8: persistent workspace UI component routes wildcard workspace hosts
/// directly from Traefik to `gateway:8787` with wildcard TLS and Traefik NetworkPolicy.
#[test]
fn opus_033_workspace_ui_component_routes_wildcard_host_directly_to_gateway() {
    let base_dir = "deploy/kubernetes/homelab/components/persistent-unleash-workspaces";
    let kustomization = read_manifest(&format!("{base_dir}/kustomization.yaml"));
    assert!(
        kustomization.contains("ingress.yaml"),
        "OPUS-033: persistent-unleash-workspaces kustomization must include ingress.yaml"
    );
    let ingress = read_manifest(&format!("{base_dir}/ingress.yaml"));
    for required in [
        "kind: Ingress",
        "ingressClassName: traefik",
        "cert-manager.io/cluster-issuer: homelab-ca",
        "*.ws.ai-guard.",
        "secretName: ai-guard-ws-ui-tls",
        "name: gateway",
        "number: 8787",
    ] {
        assert!(
            ingress.contains(required),
            "OPUS-033: workspace UI ingress.yaml missing required setting: {required}"
        );
    }
    let netpol = read_manifest(&format!("{base_dir}/networkpolicy.yaml"));
    assert!(
        netpol.contains("kubernetes.io/metadata.name: traefik") && netpol.contains("port: 8787"),
        "OPUS-033: workspace UI networkpolicy.yaml must allow Traefik -> gateway:8787"
    );
}

/// OPUS-031 (G9a/G9b) & M80 Cilium kube-apiserver fix:
/// Verifies the dedicated `web-egress-mediator` component in both DEV and QA overlays,
/// minimal `create tokenreviews` RBAC, worker-v2-web -> mediator:3128 policy (zero public ipBlock),
/// mediator RFC1918/link-local/CGNAT exclusions, and Cilium `toEntities: [kube-apiserver]` TCP 443/6443
/// policies for both `app: gateway` and `app.kubernetes.io/name: ai-guard-web-egress`.
#[test]
fn opus_031_g9a_g9b_web_egress_mediator_and_cilium_kube_apiserver_manifests() {
    let manifest = |rel: &str| read_manifest(&format!("deploy/kubernetes/homelab/{rel}"));

    for overlay in ["dev", "qa"] {
        let kust = manifest(&format!("overlays/{overlay}/kustomization.yaml"));
        assert!(
            kust.lines()
                .any(|l| l.trim() == "- ../../components/web-egress-mediator"),
            "OPUS-031 G9a: overlays/{overlay} must include components/web-egress-mediator"
        );
    }

    let comp_dir = "components/web-egress-mediator";
    let comp_kust = manifest(&format!("{comp_dir}/kustomization.yaml"));
    for res in [
        "serviceaccount.yaml",
        "rbac.yaml",
        "deployment.yaml",
        "service.yaml",
        "networkpolicies.yaml",
        "cilium-kube-apiserver-egress.yaml",
    ] {
        assert!(
            comp_kust.contains(res),
            "OPUS-031 G9a: web-egress-mediator kustomization missing {res}"
        );
    }

    // SA automount only on ai-guard-web-egress; gateway remains false.
    let sa = manifest(&format!("{comp_dir}/serviceaccount.yaml"));
    assert!(
        sa.contains("name: ai-guard-web-egress")
            && sa.contains("automountServiceAccountToken: true"),
        "OPUS-031 G9a: mediator SA must enable automountServiceAccountToken for TokenReview"
    );
    let base_gw = manifest("base/gateway.yaml");
    assert!(
        base_gw.contains("automountServiceAccountToken: false"),
        "OPUS-031 G9a: gateway Deployment must keep automountServiceAccountToken: false"
    );

    // RBAC strictly `create tokenreviews` on `authentication.k8s.io` only.
    let rbac = manifest(&format!("{comp_dir}/rbac.yaml"));
    for required in [
        "kind: ClusterRole",
        "kind: ClusterRoleBinding",
        "authentication.k8s.io",
        "tokenreviews",
        "\"create\"",
        "name: ai-guard-web-egress",
    ] {
        assert!(
            rbac.contains(required),
            "OPUS-031 G9a: rbac.yaml missing {required}"
        );
    }
    for forbidden in ["secrets", "pods", "\"*\"", "list", "watch", "delete"] {
        assert!(
            !rbac.contains(forbidden),
            "OPUS-031 G9a: rbac.yaml must not grant broad access ({forbidden})"
        );
    }

    // Deployment runs `web-egress-mediator` in PSS restricted without egress-mode label.
    let deploy = manifest(&format!("{comp_dir}/deployment.yaml"));
    for required in [
        "web-egress-mediator",
        "/run/mediator/web-egress-mediator.json",
        "serviceAccountName: ai-guard-web-egress",
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "containerPort: 3128",
        "defaultMode: 288",
    ] {
        assert!(
            deploy.contains(required),
            "OPUS-031 G9a: deployment.yaml missing {required}"
        );
    }
    assert!(
        !deploy.contains("ai-guard.ovpt.io/egress-mode"),
        "OPUS-031 G9b: mediator Pod must not carry ai-guard.ovpt.io/egress-mode label"
    );

    // Service exposes TCP 3128 ClusterIP.
    let svc = manifest(&format!("{comp_dir}/service.yaml"));
    assert!(
        svc.contains("name: ai-guard-web-egress")
            && svc.contains("type: ClusterIP")
            && svc.contains("port: 3128"),
        "OPUS-031 G9a: service.yaml must expose ClusterIP :3128"
    );

    // Mediator NetworkPolicies: worker-v2-web ingress only + gateway:8443 + public 443 w/ RFC1918/link-local/CGNAT except.
    let med_np = manifest(&format!("{comp_dir}/networkpolicies.yaml"));
    for required in [
        "ai-guard.ovpt.io/egress-mode: c12-and-web-permits",
        "port: 3128",
        "app: gateway",
        "port: 8443",
        "cidr: 0.0.0.0/0",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "port: 443",
    ] {
        assert!(
            med_np.contains(required),
            "OPUS-031 G9b: mediator networkpolicies.yaml missing {required}"
        );
    }

    // Worker-v2-web egress NetworkPolicy allows mediator:3128 with ZERO ipBlock.
    let worker_np = manifest("components/aifm-worker-v2-egress/networkpolicies.yaml");
    assert!(
        worker_np.contains("ai-guard-web-egress") && worker_np.contains("3128"),
        "OPUS-031 G9b: worker-v2-web NetworkPolicy must allow egress to ai-guard-web-egress:3128"
    );
    assert!(
        !worker_np.contains("ipBlock"),
        "OPUS-031 G1/G9b: worker-v2* NetworkPolicy must never contain any ipBlock"
    );

    // M80 CiliumNetworkPolicy: explicit `toEntities: [kube-apiserver]` TCP 443 & 6443
    // for BOTH `app: gateway` and `app.kubernetes.io/name: ai-guard-web-egress`.
    let cilium_np = manifest(&format!("{comp_dir}/cilium-kube-apiserver-egress.yaml"));
    for required in [
        "apiVersion: cilium.io/v2",
        "kind: CiliumNetworkPolicy",
        "name: ai-guard-gateway-kube-apiserver-egress",
        "name: ai-guard-web-egress-kube-apiserver-egress",
        "app: gateway",
        "app.kubernetes.io/name: ai-guard-web-egress",
        "toEntities:",
        "- kube-apiserver",
        "port: \"443\"",
        "port: \"6443\"",
    ] {
        assert!(
            cilium_np.contains(required),
            "M80 Cilium fix: cilium-kube-apiserver-egress.yaml missing {required}"
        );
    }
}

/// Mandat 88 (Stack 2 Airgap B2B): verifies `components/airgap-local-llm` and both
/// `overlays/homelab-{dev,qa}-airgap` stay strictly isolated from Stack 1 Cloud,
/// forbid public egress CIDRs / cloud Jev / `:latest`, pin `@sha256:...`, mount
/// `ovtp-local-llm-client-tls` strictly inside `gateway` via regular `subPath` (0440),
/// and satisfy `OPUS-028` / `OPUS-033` / `OPUS-112` / `PodSecurity restricted`.
#[test]
fn mandate_88_airgap_stack2_overlays_are_isolated_mtls_and_zero_internet() {
    let manifest = |rel: &str| read_manifest(&format!("deploy/kubernetes/homelab/{rel}"));
    let strip_comments = |raw: &str| -> String {
        raw.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };

    for (env_name, host, ws_host, registry_prefix) in [
        (
            "dev",
            "ai-guard-airgap.dev.k8s.home.arpa",
            "ws-ai-guard-airgap.dev.k8s.home.arpa",
            "registry.k8s.home.arpa/dev/ai-guard-control",
        ),
        (
            "qa",
            "ai-guard-airgap.qa.k8s.home.arpa",
            "ws-ai-guard-airgap.qa.k8s.home.arpa",
            "docker.io/dolicorp/ai-guard-control",
        ),
    ] {
        let overlay = format!("overlays/homelab-{env_name}-airgap");
        let kust = strip_comments(&manifest(&format!("{overlay}/kustomization.yaml")));
        assert!(kust.contains("namespace: ai-guard-airgap"));
        assert!(kust.contains("- ../../components/airgap-local-llm"));
        assert!(!kust.contains("web-egress-mediator"));
        assert!(!kust.contains("interconnect-aifm-guardport"));
        assert!(!kust.contains("aifm-worker-v2-egress"));
        assert!(kust.contains(registry_prefix));
        assert!(kust.contains("digest: sha256:"));
        assert!(!kust.contains(":latest"));
        assert!(kust.contains("ingress-trusted-forwarder-patch.yaml"));

        let dash = strip_comments(&manifest(&format!("{overlay}/dashboard-patch.yaml")));
        assert!(dash.contains(&format!("https://{host}")));
        assert!(dash.contains("\"--trust-ingress-client-key\""));
        let ing = strip_comments(&manifest(&format!("{overlay}/ingress-patch.yaml")));
        assert!(ing.contains(host));
        let ui_proxy = strip_comments(&manifest(&format!("{overlay}/ui-proxy.yaml")));
        assert!(ui_proxy.contains(ws_host));
        assert!(ui_proxy.contains("kind: IngressRoute"));
        assert!(ui_proxy.contains("kind: Certificate"));
    }

    let gw_init = strip_comments(&manifest(
        "components/airgap-local-llm/gateway-init-append-patch.yaml",
    ));
    assert!(gw_init.contains("path: /spec/template/spec/initContainers/-"));
    assert!(gw_init.contains("name: interconnect-prepare"));

    let gw_patch = strip_comments(&manifest(
        "components/airgap-local-llm/gateway-airgap-patch.yaml",
    ));
    for required in [
        "serviceAccountName: ai-guard-gateway",
        "subPath: client-ca.crt",
        "value: \"local-openai\"",
        "https://local-llm.ovtp-local-llm.svc.cluster.local:8443/v1/chat/completions",
        "nvidia/NVIDIA-Nemotron-3.5-Bolt-E2B-2GB",
        "\"--jev-local-disable-thinking\"",
        "\"--ai-assistant-url\"",
        "\"--ai-assistant-disable-thinking\"",
        "\"--oidc-trust-relay-client-key\"",
        "JEV_CA_FILE",
        "JEV_CLIENT_CERT_FILE",
        "JEV_CLIENT_KEY_FILE",
        "AI_GUARD_AI_ASSISTANT_CA_FILE",
        "AI_GUARD_AI_ASSISTANT_CLIENT_CERT_FILE",
        "AI_GUARD_AI_ASSISTANT_CLIENT_KEY_FILE",
        "secretName: ovtp-local-llm-client-tls",
        "mountPath: /run/local-llm/ca.crt",
        "mountPath: /run/local-llm/tls.crt",
        "mountPath: /run/local-llm/tls.key",
        "defaultMode: 288",
        "$patch: delete",
    ] {
        assert!(
            gw_patch.contains(required),
            "airgap gateway patch missing {required}"
        );
    }
    assert!(
        !gw_patch
            .lines()
            .any(|l| l.trim() == "mountPath: /run/local-llm"),
        "gateway-airgap-patch must never mount /run/local-llm as a bare directory Secret volume"
    );

    let netpol = strip_comments(&manifest(
        "components/airgap-local-llm/networkpolicies.yaml",
    ));
    for required in [
        "kubernetes.io/metadata.name: ovpt-aifm-airgap",
        "kubernetes.io/metadata.name: unleash-airgap",
        "kubernetes.io/metadata.name: ovtp-local-llm",
        "app.kubernetes.io/name: c12-orchestrator",
        "ai-guard.ovpt.io/egress-mode: c12-only",
        "ai-guard.ovpt.io/egress-mode: c12-and-web-permits",
        "egress: []",
    ] {
        assert!(
            netpol.contains(required),
            "airgap netpol missing {required}"
        );
    }
    for forbidden in [
        "0.0.0.0/0",
        "::/0",
        "api.typesafe.ai",
        "toEntities:",
        "world",
        "kubernetes.io/metadata.name: ovpt-aifm\n",
        "kubernetes.io/metadata.name: unleash\n",
        "kubernetes.io/metadata.name: ai-guard\n",
    ] {
        assert!(
            !format!("{netpol}\n").contains(forbidden),
            "airgap netpol must not contain {forbidden:?}"
        );
    }
    assert!(
        !netpol.contains("ipBlock"),
        "airgap component networkpolicies must never declare ipBlock"
    );
    // Worker-v2-c12-only must never reach ovtp-local-llm directly (ARB-1).
    let worker_doc = netpol
        .split("---")
        .find(|d| d.contains("name: ai-guard-worker-v2-c12-only-egress"))
        .expect("worker-v2-c12-only-egress");
    assert!(!worker_doc.contains("ovtp-local-llm"));
    assert!(!worker_doc.contains("8443"));

    let cilium = strip_comments(&manifest(
        "components/airgap-local-llm/cilium-kube-apiserver-egress.yaml",
    ));
    assert!(cilium.contains("kube-apiserver"));
    assert!(!cilium.contains("world"));

    // Cert DNS names must match ai-guard-airgap, never Stack 1 ai-guard.
    let cert = strip_comments(&manifest(
        "components/airgap-local-llm/mtls-certificate.yaml",
    ));
    assert!(cert.contains("gateway-mtls.ai-guard-airgap.svc.cluster.local"));
    assert!(!cert.contains("gateway-mtls.ai-guard.svc"));

    // Cluster-read RBAC must stay scoped to kube-system + ai-guard-airgap (never Stack 1 ai-guard
    // and never any Secret access at cluster scope).
    let rbac = strip_comments(&manifest("components/airgap-local-llm/rbac.yaml"));
    let cluster_role_doc = rbac
        .split("\n---")
        .find(|doc| doc.contains("kind: ClusterRole\n"))
        .expect("airgap ClusterRole");
    assert!(cluster_role_doc.contains("name: ai-guard-airgap-gateway-cluster-read"));
    assert!(cluster_role_doc.contains("resourceNames: [\"kube-system\", \"ai-guard-airgap\"]"));
    assert!(!cluster_role_doc.contains("\"secrets\""));
}

/// Mini-Mandat 101 (`AIGUARD-PERSISTENT-WS-503`): all four Homelab overlays (DEV/QA × Cloud/Airgap)
/// enable `components/persistent-unleash-workspaces`, complete least-privilege namespace-scoped RBAC
/// on `Role/ai-guard-gateway-missions` (zero cluster elevation, zero `secrets` list/watch), and
/// keep Stack 2 Airgap peers/Ingress/RoleBinding strictly isolated from Stack 1 Cloud.
#[test]
fn mandate_101_persistent_unleash_workspaces_enabled_in_all_four_homelab_overlays() {
    let manifest = |rel: &str| read_manifest(&format!("deploy/kubernetes/homelab/{rel}"));
    let strip_comments = |raw: &str| -> String {
        raw.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };

    for overlay in ["dev", "qa", "homelab-dev-airgap", "homelab-qa-airgap"] {
        let kust = strip_comments(&manifest(&format!("overlays/{overlay}/kustomization.yaml")));
        assert!(
            kust.lines()
                .any(|l| l.trim() == "- ../../components/persistent-unleash-workspaces"),
            "M101: overlays/{overlay}/kustomization.yaml must include components/persistent-unleash-workspaces"
        );
    }

    for rel in [
        "components/interconnect-aifm-guardport/rbac.yaml",
        "components/airgap-local-llm/rbac.yaml",
    ] {
        let rbac = strip_comments(&manifest(rel));
        let role_doc = rbac
            .split("\n---")
            .find(|doc| {
                doc.contains("kind: Role\n") && doc.contains("name: ai-guard-gateway-missions")
            })
            .unwrap_or_else(|| panic!("{rel} missing Role/ai-guard-gateway-missions"));
        for required in [
            "\"pods\", \"persistentvolumeclaims\"",
            "\"get\", \"list\", \"watch\", \"create\", \"patch\", \"delete\"",
            "\"secrets\"",
            "\"get\", \"create\", \"patch\", \"delete\"",
            "\"pods/exec\"",
            "\"jobs\"",
            "\"networkpolicies\"",
        ] {
            assert!(
                role_doc.contains(required),
                "M101: {rel} Role/ai-guard-gateway-missions missing {required}"
            );
        }
        assert!(
            !role_doc.contains("kind: ClusterRole"),
            "M101: Role/ai-guard-gateway-missions must remain namespace-scoped"
        );
    }

    let qa_ing = strip_comments(&manifest("overlays/qa/workspace-ui-ingress-patch.yaml"));
    assert!(qa_ing.contains("*.ws.ai-guard.qa.k8s.home.arpa"));

    for (env_name, expected_host) in [
        ("dev", "*.ws.ai-guard-airgap.dev.k8s.home.arpa"),
        ("qa", "*.ws.ai-guard-airgap.qa.k8s.home.arpa"),
    ] {
        let patch = strip_comments(&manifest(&format!(
            "overlays/homelab-{env_name}-airgap/persistent-workspaces-patch.yaml"
        )));
        for required in [
            "kind: RoleBinding",
            "namespace: ai-guard-airgap",
            "kubernetes.io/metadata.name: ai-guard-airgap",
            "kubernetes.io/metadata.name: ovpt-aifm-airgap",
            expected_host,
        ] {
            assert!(
                patch.contains(required),
                "M101: homelab-{env_name}-airgap/persistent-workspaces-patch.yaml missing {required}"
            );
        }
        assert!(!patch.contains("kubernetes.io/metadata.name: ai-guard\n"));
        assert!(!patch.contains("kubernetes.io/metadata.name: ovpt-aifm\n"));
    }
}

/// Mandat 113 (`CLD-011`): Stack 2 Airgap NetworkPolicies MUST NOT declare L4 port 53
/// egress rules (which would union-bypass `CiliumClusterwideNetworkPolicy/ovtp-airgap-dns-l7`
/// into wildcard recursive DNS), while Stack 1 Cloud manifests keep their explicit CoreDNS rules.
#[test]
fn mandate_113_cld_011_airgap_networkpolicies_omit_l4_dns_port_53_while_cloud_keeps_it() {
    let manifest = |rel: &str| read_manifest(&format!("deploy/kubernetes/homelab/{rel}"));
    let strip_comments = |raw: &str| -> String {
        raw.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };

    for airgap_file in [
        "components/airgap-local-llm/networkpolicies.yaml",
        "overlays/homelab-dev-airgap/persistent-workspaces-patch.yaml",
        "overlays/homelab-qa-airgap/persistent-workspaces-patch.yaml",
    ] {
        let body = strip_comments(&manifest(airgap_file));
        assert!(
            !body.contains("port: 53") && !body.contains("kube-dns"),
            "CLD-011: Airgap manifest {airgap_file} must not declare L4 DNS port 53 / kube-dns"
        );
    }

    for cloud_file in [
        "components/aifm-worker-v2-egress/networkpolicies.yaml",
        "components/persistent-unleash-workspaces/networkpolicy.yaml",
        "components/web-egress-mediator/networkpolicies.yaml",
    ] {
        let body = strip_comments(&manifest(cloud_file));
        assert!(
            body.contains("kube-dns")
                && (body.contains("port: 53") || body.contains("\"port\": 53")),
            "CLD-011: Stack 1 Cloud manifest {cloud_file} must preserve its CoreDNS rule"
        );
    }
}

/// Mandat 151 (clôture M108 Phase 14 · `CLD-011`): directly exercises the Rust `NetworkPolicy`
/// generator (`build_kubernetes_workspace_network_policy{,_for_peers}`) alongside the static
/// Airgap overlay manifests so any regression re-introducing L4 DNS port 53, `kube-dns`,
/// `ipBlock`, `0.0.0.0/0`, `::/0`, or cross-stack selectors fails immediately.
#[test]
fn mandate_151_cld_011_rust_netpol_generator_enforces_airgap_zero_l4_dns_and_strict_selectors() {
    use agentsandbox::aifm::{
        PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceC14RelayConfigV1,
        PersistentWorkspaceRecordV1, PersistentWorkspaceResourcesV1,
        PersistentWorkspaceRuntimeKindV1, PersistentWorkspaceStateV1,
        build_kubernetes_workspace_network_policy,
        build_kubernetes_workspace_network_policy_for_peers,
    };
    use serde_json::{Value, json};
    use uuid::Uuid;

    fn assert_tree_clean(value: &Value, path: &str, forbid_dns: bool) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    assert!(
                        !matches!(k.as_str(), "ipBlock" | "cidr" | "toEntities" | "toFQDNs"),
                        "CLD-011: generated NetworkPolicy contains forbidden key `{k}` at {path}"
                    );
                    assert_tree_clean(v, &format!("{path}.{k}"), forbid_dns);
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    assert_tree_clean(item, &format!("{path}[{idx}]"), forbid_dns);
                }
            }
            Value::String(s) => {
                assert!(
                    !s.contains("0.0.0.0/0") && !s.contains("::/0") && s != "world",
                    "CLD-011: generated NetworkPolicy contains wildcard CIDR/entity `{s}` at {path}"
                );
                if forbid_dns {
                    assert!(
                        !s.contains("kube-dns") && !s.contains("kube-system"),
                        "CLD-011: Airgap generated NetworkPolicy references `{s}` at {path}"
                    );
                }
            }
            _ => {}
        }
    }

    fn assert_airgap_egress(np: &Value, gw_ns: &str, aifm_ns: &str) {
        let egress = np["spec"]["egress"]
            .as_array()
            .expect("spec.egress must be a JSON array");
        for (idx, rule) in egress.iter().enumerate() {
            let ports = rule["ports"]
                .as_array()
                .expect("egress rule must declare ports");
            assert!(!ports.is_empty(), "egress rule {idx} must not omit ports");
            for port in ports {
                assert_eq!(
                    port["protocol"].as_str(),
                    Some("TCP"),
                    "CLD-011: Airgap egress rule {idx} must allow TCP only, found {port}"
                );
                let is_port_53 = port["port"].as_u64() == Some(53)
                    || port["port"].as_i64() == Some(53)
                    || port["port"].as_str().is_some_and(|p| {
                        p == "53"
                            || p.eq_ignore_ascii_case("dns")
                            || p.eq_ignore_ascii_case("domain")
                    });
                assert!(
                    !is_port_53 && port.get("endPort").is_none(),
                    "CLD-011: Airgap egress rule {idx} must not open L4 DNS port 53 ({port})"
                );
            }
        }
        assert_eq!(
            np["spec"]["egress"],
            json!([
                {
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": gw_ns } },
                        "podSelector": { "matchLabels": { "app": "gateway" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8443 }]
                },
                {
                    "to": [{
                        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": aifm_ns } },
                        "podSelector": { "matchLabels": { "app.kubernetes.io/name": "engine-v1" } }
                    }],
                    "ports": [{ "protocol": "TCP", "port": 8447 }]
                }
            ]),
            "CLD-011: Airgap egress rules must strictly match GuardPort:8443 + engine-v1:8447"
        );
        assert_tree_clean(np, "airgap_netpol", true);
    }

    let ws_id = Uuid::new_v4();
    let dws_id = Uuid::new_v4();
    let rec = PersistentWorkspaceRecordV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id: ws_id,
        installation_id: Uuid::new_v4(),
        tenant_id: Uuid::new_v4(),
        data_workspace_id: Some(dws_id),
        data_workspace_slug: Some("airgap-guard".into()),
        owner_principal_id: "alice@asterive".into(),
        owner_display_name: "Alice Martin".into(),
        label: "M151 CLD-011 Guard".into(),
        state: PersistentWorkspaceStateV1::Stopped,
        generation: 1,
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
        image_digest: format!("sha256:{}", "e".repeat(64)),
        image_ref: "registry.k8s.home.arpa/dev/unleash@sha256:eeee".into(),
        volume_name: "aig-pw-vol-m151".into(),
        workload_name: "aig-pw-ws-m151".into(),
        internal_ui_endpoint: None,
        ui_base_path: format!("/ui-proxy/workspaces/{ws_id}"),
        resources: PersistentWorkspaceResourcesV1::default(),
        idle_sleep_secs: 600,
        ttl_secs: 3600,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://engine-v1.ovpt-aifm-airgap.svc.cluster.local:8447".into(),
            model_profile_id: "local-nemotron".into(),
            mtls_secret_name: Some("unleash-worker-mtls".into()),
            guardport_url: "https://gateway-mtls.ai-guard-airgap.svc.cluster.local:8443".into(),
            return_url: None,
            internal_ui_port: 3000,
        },
        latest_checkpoint_sha256: None,
        latest_checkpoint_bytes: None,
        storage_bytes_used: 0,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        last_active_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        killed_at: None,
        kill_reason: None,
    };

    // Full Stack 2 Airgap + every individual `-airgap` trigger.
    let full_airgap = build_kubernetes_workspace_network_policy_for_peers(
        "ai-guard-airgap",
        &rec,
        "ai-guard-airgap",
        "ovpt-aifm-airgap",
    );
    assert_eq!(full_airgap["metadata"]["namespace"], "ai-guard-airgap");
    assert_eq!(
        full_airgap["spec"]
            .as_object()
            .expect("spec must be an object")
            .len(),
        4,
        "CLD-011: NetworkPolicy spec must only declare podSelector, policyTypes, ingress, egress"
    );
    assert_eq!(
        full_airgap["spec"]["podSelector"],
        json!({ "matchLabels": { "ai-guard.ovpt.io/workspace-id": ws_id.to_string() } })
    );
    assert_eq!(
        full_airgap["spec"]["policyTypes"],
        json!(["Ingress", "Egress"])
    );
    assert_eq!(
        full_airgap["spec"]["ingress"],
        json!([{
            "from": [{
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "ai-guard-airgap" } },
                "podSelector": { "matchLabels": { "app": "gateway" } }
            }],
            "ports": [{ "protocol": "TCP", "port": 3000 }]
        }])
    );
    assert_airgap_egress(&full_airgap, "ai-guard-airgap", "ovpt-aifm-airgap");
    let raw = full_airgap.to_string();
    assert!(!raw.contains("\"kubernetes.io/metadata.name\":\"ai-guard\""));
    assert!(!raw.contains("\"kubernetes.io/metadata.name\":\"ovpt-aifm\""));

    for (ns, gw_ns, aifm_ns) in [
        ("ai-guard-airgap", "ai-guard", "ovpt-aifm"),
        ("tenant-x-airgap", "ai-guard", "ovpt-aifm"),
        ("ws-confined", "ai-guard-airgap", "ovpt-aifm"),
        ("ws-confined", "ai-guard", "ovpt-aifm-airgap"),
    ] {
        let np = build_kubernetes_workspace_network_policy_for_peers(ns, &rec, gw_ns, aifm_ns);
        assert_airgap_egress(&np, gw_ns, aifm_ns);
    }
    let wrapper_airgap = build_kubernetes_workspace_network_policy("ai-guard-airgap", &rec);
    assert_airgap_egress(&wrapper_airgap, "ai-guard", "ovpt-aifm");

    // Parity with static DEV/QA Airgap overlay NetworkPolicy patches.
    for overlay in ["homelab-dev-airgap", "homelab-qa-airgap"] {
        let patch = read_manifest(&format!(
            "deploy/kubernetes/homelab/overlays/{overlay}/persistent-workspaces-patch.yaml"
        ));
        let body: String = patch
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in ["port: 53", "kube-dns", "ipBlock", "0.0.0.0/0", "::/0"] {
            assert!(
                !body.contains(forbidden),
                "CLD-011: static overlay {overlay} must not contain `{forbidden}`"
            );
        }
        for required in [
            "kubernetes.io/metadata.name: ai-guard-airgap",
            "kubernetes.io/metadata.name: ovpt-aifm-airgap",
            "port: 8443",
            "port: 8447",
            "port: 3000",
        ] {
            assert!(
                body.contains(required),
                "CLD-011: static overlay {overlay} missing `{required}`"
            );
        }
    }

    // Stack 1 Cloud preserves explicit CoreDNS L4 rule (OPUS-107) and zero ipBlock/CIDR.
    let cloud_np = build_kubernetes_workspace_network_policy("ai-guard", &rec);
    assert_tree_clean(&cloud_np, "cloud_netpol", false);
    assert_eq!(cloud_np["spec"]["egress"].as_array().unwrap().len(), 3);
    assert_eq!(
        cloud_np["spec"]["egress"][2],
        json!({
            "to": [{
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "kube-system" } },
                "podSelector": { "matchLabels": { "k8s-app": "kube-dns" } }
            }],
            "ports": [
                { "protocol": "UDP", "port": 53 },
                { "protocol": "TCP", "port": 53 }
            ]
        })
    );
}

/// M183 (`V1D-FIX-AIGUARD`): Kubernetes 1.30+ WebSocket `pods/exec` (`GET .../pods/{pod}/exec`)
/// requires BOTH `get` and `create` on `pods/exec` for every Role that grants exec access.
/// At the same time, every Homelab RBAC Role/ClusterRole must stay free of `*` wildcards and
/// keep `pods/exec` strictly namespace-scoped to `ai-guard` / `ai-guard-airgap`.
#[test]
fn m183_pods_exec_rbac_grants_get_and_create_without_wildcards() {
    use std::collections::BTreeSet;

    fn collect_yaml_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                collect_yaml_files(&path, out);
            } else if path
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
            {
                out.push(path);
            }
        }
    }

    fn parse_inline_yaml_list(line: &str) -> Vec<String> {
        let after_colon = line
            .split_once(':')
            .map(|(_, rhs)| rhs.trim())
            .unwrap_or("");
        let inner = after_colon
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or_else(|| panic!("expected inline YAML array in `{line}`"));
        inner
            .split(',')
            .map(|item| item.trim().trim_matches('"').trim_matches('\'').to_owned())
            .collect()
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/kubernetes/homelab");
    let mut files = Vec::new();
    collect_yaml_files(&root, &mut files);

    let mut matched_files: BTreeSet<String> = BTreeSet::new();
    let mut pods_exec_rules = 0usize;

    for file in &files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let raw = fs::read_to_string(file).unwrap();
        let stripped: String = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");

        for doc in stripped.split("\n---") {
            let is_role = doc.lines().any(|l| l.trim() == "kind: Role");
            let is_cluster_role = doc.lines().any(|l| l.trim() == "kind: ClusterRole");
            if !is_role && !is_cluster_role {
                continue;
            }

            // Reject any wildcard '*' in apiGroups, resources, or verbs across all RBAC docs.
            for line in doc.lines() {
                let t = line.trim();
                if t.starts_with("apiGroups:")
                    || t.starts_with("resources:")
                    || t.starts_with("verbs:")
                {
                    assert!(
                        !t.contains('*'),
                        "M183 RBAC guard: wildcard `*` forbidden in {rel}: `{t}`"
                    );
                } else if t == "- *" || t == "- \"*\"" || t == "- '*'" {
                    panic!("M183 RBAC guard: wildcard list item `*` forbidden in {rel}");
                }
            }

            if is_cluster_role {
                assert!(
                    !doc.contains("pods/exec"),
                    "M183 RBAC guard: ClusterRole in {rel} must NEVER grant pods/exec"
                );
                continue;
            }

            let namespace = doc
                .lines()
                .map(str::trim)
                .find_map(|l| l.strip_prefix("namespace:"))
                .map(str::trim)
                .unwrap_or("");

            let lines: Vec<&str> = doc.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if t.starts_with("resources:") && t.contains("pods/exec") {
                    pods_exec_rules += 1;
                    matched_files.insert(rel.clone());

                    assert!(
                        matches!(namespace, "ai-guard" | "ai-guard-airgap"),
                        "M183 RBAC guard: {rel} pods/exec Role must target ai-guard or ai-guard-airgap, got `{namespace}`"
                    );

                    let api_groups_line = lines
                        .get(idx.saturating_sub(1))
                        .map(|l| l.trim())
                        .unwrap_or("");
                    assert!(
                        api_groups_line.contains("apiGroups: [\"\"]"),
                        "M183 RBAC guard: {rel} pods/exec rule must pin core apiGroup [\"\"], got `{api_groups_line}`"
                    );

                    let resources = parse_inline_yaml_list(t);
                    assert_eq!(
                        resources,
                        vec!["pods/exec".to_owned()],
                        "M183 RBAC guard: {rel} pods/exec rule must not widen to other resources"
                    );

                    let verbs_line = lines.get(idx + 1).map(|l| l.trim()).unwrap_or_else(|| {
                        panic!("M183 RBAC guard: {rel} missing verbs line after pods/exec")
                    });
                    assert!(
                        verbs_line.starts_with("verbs:"),
                        "M183 RBAC guard: {rel} expected verbs after pods/exec, got `{verbs_line}`"
                    );
                    let verbs: BTreeSet<String> =
                        parse_inline_yaml_list(verbs_line).into_iter().collect();
                    let expected_verbs: BTreeSet<String> = ["get".to_owned(), "create".to_owned()]
                        .into_iter()
                        .collect();
                    assert_eq!(
                        verbs, expected_verbs,
                        "M183 RBAC guard: {rel} pods/exec must grant exact verbs [\"get\", \"create\"] for K8s 1.30+ WebSocket exec, got {verbs:?}"
                    );
                }
            }
        }
    }

    let expected_files: BTreeSet<String> = [
        "components/airgap-local-llm/rbac.yaml".to_owned(),
        "components/interconnect-aifm-guardport/rbac.yaml".to_owned(),
        "components/persistent-unleash-workspaces/rbac.yaml".to_owned(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        matched_files, expected_files,
        "M183 RBAC guard: expected pods/exec in the 3 exact homelab RBAC manifests"
    );
    assert_eq!(
        pods_exec_rules, 3,
        "M183 RBAC guard: expected exactly 3 pods/exec RBAC rules across homelab manifests"
    );
}

#[test]
fn m173_qa_demo_public_overlays_preserve_lan_routes_hardening_and_airgap_isolation() {
    fn strip_comments(raw: &str) -> String {
        raw.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    }

    let cases = [
        (
            "deploy/kubernetes/homelab/overlays/qa-demo",
            "../qa",
            "ai-guard",
            "ai-guard.cloud.demo.ovpt.ai",
            false,
        ),
        (
            "deploy/kubernetes/homelab/overlays/homelab-qa-airgap-demo",
            "../homelab-qa-airgap",
            "ai-guard-airgap",
            "ai-guard.airgap.demo.ovpt.ai",
            true,
        ),
    ];

    for (dir, parent, expected_ns, demo_host, is_airgap) in cases {
        let kust = strip_comments(&read_manifest(&format!("{dir}/kustomization.yaml")));
        assert!(
            kust.contains(&format!("namespace: {expected_ns}")),
            "{dir}: must pin namespace {expected_ns}"
        );
        assert!(
            kust.contains(&format!("- {parent}")),
            "{dir}: must inherit parent QA overlay `{parent}` to preserve @sha256: digests and LAN routes"
        );
        assert!(
            kust.contains("- demo-routing.yaml"),
            "{dir}: must include additive demo-routing.yaml"
        );
        assert!(
            !kust.contains(":latest"),
            "{dir}: mutable :latest tag forbidden"
        );

        let routing = strip_comments(&read_manifest(&format!("{dir}/demo-routing.yaml")));
        assert!(
            routing.contains("kind: Certificate")
                && routing.contains("name: ai-guard-demo-dashboard-tls")
                && routing.contains("name: homelab-ca")
                && routing.contains("kind: ClusterIssuer")
                && routing.contains(&format!("commonName: {demo_host}"))
                && routing.contains(&format!("- {demo_host}"))
                && routing.contains("secretName: ai-guard-demo-dashboard-tls"),
            "{dir}/demo-routing.yaml must define homelab-ca Certificate with exact SAN `{demo_host}`"
        );
        assert!(
            routing.contains("apiVersion: traefik.io/v1alpha1")
                && routing.contains("kind: IngressRoute")
                && routing.contains("name: ai-guard-demo-dashboard")
                && routing.contains("- websecure")
                && routing.contains("- demo-websecure")
                && routing.contains(&format!("match: Host(`{demo_host}`)"))
                && routing.contains("name: ingress")
                && routing.contains("port: 4000")
                && routing.contains("secretName: ai-guard-demo-dashboard-tls"),
            "{dir}/demo-routing.yaml must route `{demo_host}` on [websecure, demo-websecure] to ingress:4000 with matching TLS secret"
        );
        assert!(
            !routing.contains("qa.k8s.home.arpa"),
            "{dir}/demo-routing.yaml must never attach internal *.qa.k8s.home.arpa hosts to demo-websecure"
        );

        let dash = strip_comments(&read_manifest(&format!("{dir}/dashboard-demo-patch.yaml")));
        assert!(
            dash.contains(&format!("\"https://{demo_host}\""))
                && dash.contains("\"--oidc-web-origin\"")
                && dash.contains("\"--trust-ingress-client-key\"")
                && dash.contains("name: ovtp-demo-identity-config")
                && dash.contains("key: DEMO_PUBLIC_URL")
                && dash.contains("key: OIDC_ISSUER")
                && dash.contains("key: OIDC_CLIENT_ID")
                && dash.contains("key: OIDC_REALM")
                && dash.contains("enableServiceLinks: false")
                && dash.contains("ephemeral-storage:"),
            "{dir}/dashboard-demo-patch.yaml must set demo --oidc-web-origin, OPUS-028 relay trust, ovtp-demo-identity-config refs, and VAP hardening"
        );

        let gw = strip_comments(&read_manifest(&format!("{dir}/gateway-demo-patch.yaml")));
        assert!(
            gw.contains("name: ovtp-demo-identity-config")
                && gw.contains("secretName: ai-guard-demo-setup-manifest")
                && gw.contains("enableServiceLinks: false")
                && gw.contains("ephemeral-storage:"),
            "{dir}/gateway-demo-patch.yaml must wire ovtp-demo-identity-config, dedicated ai-guard-demo-setup-manifest, and VAP hardening"
        );

        let hardening = strip_comments(&read_manifest(&format!("{dir}/pod-hardening-patch.yaml")));
        assert!(
            hardening.contains("enableServiceLinks: false")
                && hardening.contains("ephemeral-storage:"),
            "{dir}/pod-hardening-patch.yaml must satisfy ovpt-pod-runtime-hardening"
        );

        // Public PKCE client `ai-guard-web`: NEVER reference the intentionally absent
        // `ovtp-demo-identity-oidc-secret` or expose `console.demo.ovpt.ai`.
        let combined = format!("{kust}\n{routing}\n{dash}\n{gw}\n{hardening}");
        assert!(
            !combined.contains("ovtp-demo-identity-oidc-secret"),
            "{dir}: public PKCE client must NEVER reference ovtp-demo-identity-oidc-secret"
        );
        assert!(
            !combined.contains("console.demo.ovpt.ai"),
            "{dir}: must NEVER expose ovtp-ops-console"
        );
        assert!(
            !combined.contains("kind: Role") && !combined.contains("kind: ClusterRole"),
            "{dir}: must inherit RBAC from parent overlay without duplicating RBAC manifests"
        );

        if is_airgap {
            assert!(
                !combined.contains("0.0.0.0/0")
                    && !combined.contains("::/0")
                    && !combined.contains("ipBlock")
                    && !combined.contains("port: 53")
                    && !combined.contains("api.typesafe.ai")
                    && !combined.contains("web-egress-mediator"),
                "{dir}: Airgap demo overlay must preserve zero Internet egress and CLD-011 zero L4 port 53"
            );
            assert!(
                routing.contains("ovtp.io/stack: airgap"),
                "{dir}: Airgap demo routing must carry ovtp.io/stack: airgap label"
            );
        } else {
            assert!(
                kust.contains("replacements:")
                    && kust.contains("initContainers.[name=interconnect-prepare].image"),
                "{dir}: Cloud demo overlay must copy gateway's pinned @sha256: image into interconnect-prepare via Kustomize replacements"
            );
            assert!(
                gw.contains("subPath: ca.crt") && gw.contains("mountPath: /run/ovtp-ca/ca.crt"),
                "{dir}: Cloud demo gateway must mount ovtp-demo-identity-config ca.crt via regular subPath (zero ELOOP)"
            );
            let del_pvc = strip_comments(&read_manifest(&format!("{dir}/delete-gateway-pvc.yaml")));
            assert!(
                del_pvc.contains("name: gateway-data") && del_pvc.contains("$patch: delete"),
                "{dir}: Cloud demo overlay must delete unbound gateway-data PVC to match live QA emptyDir"
            );
        }
    }

    // Existing LAN QA routes MUST remain untouched and strictly off `demo-websecure`.
    let qa_lan_ingress = read_manifest("deploy/kubernetes/homelab/overlays/qa/ingress-patch.yaml");
    let airgap_lan_ingress =
        read_manifest("deploy/kubernetes/homelab/overlays/homelab-qa-airgap/ingress-patch.yaml");
    let airgap_ui_proxy =
        read_manifest("deploy/kubernetes/homelab/overlays/homelab-qa-airgap/ui-proxy.yaml");
    for (name, content) in [
        ("qa/ingress-patch.yaml", qa_lan_ingress),
        ("homelab-qa-airgap/ingress-patch.yaml", airgap_lan_ingress),
        ("homelab-qa-airgap/ui-proxy.yaml", airgap_ui_proxy),
    ] {
        assert!(
            !content.contains("demo-websecure"),
            "{name}: internal *.qa.k8s.home.arpa routes must NEVER attach to demo-websecure"
        );
    }
}

/// M299-B1..B5 structural guard on ALL `deploy/kubernetes/homelab/**` manifests:
/// - B1: no client/BFF workload (`dashboard`, `ingress`, `ai-guard-web-egress`, `warm-pool-controller`)
///   mounts a server TLS Secret (`ai-guard-mtls-server-tls`, `ai-guard-mysql-tls`, `ai-guard-dashboard-tls`,
///   `ai-guard-ui-proxy-tls`, `ai-guard-ws-ui-tls`).
/// - B2: zero `/bin/sh` / `/bin/bash` invocations across all homelab YAML manifests (distroless-ready).
/// - B3: zero wildcard `podSelector: {}` in NetworkPolicies; Cloud has Cilium L7 `toFQDNs` (`api.typesafe.ai`)
///   + `egressDeny: [world]` on facades; Airgap has `egressDeny: [world]` and zero L4 port 53 (`CLD-011`).
/// - B4: stateless exposed workloads (`ingress`, `dashboard`, `ai-guard-web-egress`, `warm-pool-controller`)
///   declare `runtimeClassName: gvisor`.
/// - B5: every workload manifest declares `enableServiceLinks: false`, `readOnlyRootFilesystem: true`,
///   and `ephemeral-storage:` limits (0 warnings under `ValidatingAdmissionPolicy/ovpt-pod-runtime-hardening`).
#[test]
fn m299_b1_to_b5_homelab_hardening_invariants() {
    fn strip_comments(raw: &str) -> String {
        raw.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn collect_yaml(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                collect_yaml(&p, out);
            } else if p.extension().is_some_and(|e| e == "yaml" || e == "yml") {
                out.push(p);
            }
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/kubernetes/homelab");
    let mut files = Vec::new();
    collect_yaml(&root, &mut files);
    assert!(!files.is_empty());

    // B2 + B3 global scan across every YAML file under deploy/kubernetes/homelab.
    for file in &files {
        let body = strip_comments(&fs::read_to_string(file).unwrap());
        for forbidden_shell in ["/bin/sh", "/bin/bash", "sh -c"] {
            assert!(
                !body.contains(forbidden_shell),
                "M299-B2: {} must not invoke shell `{forbidden_shell}` (distroless control image)",
                file.display()
            );
        }
        assert!(
            !body.contains("podSelector: {}"),
            "M299-B3: {} must not declare wildcard `podSelector: {{}}`",
            file.display()
        );
    }

    // B1: client/BFF manifests never reference any server TLS Secret.
    let server_tls_secrets = [
        "ai-guard-mtls-server-tls",
        "ai-guard-mysql-tls",
        "ai-guard-dashboard-tls",
        "ai-guard-ui-proxy-tls",
        "ai-guard-ws-ui-tls",
        "ai-guard-demo-dashboard-tls",
    ];
    for client_manifest in [
        "base/dashboard.yaml",
        "base/ingress-proxy.yaml",
        "components/web-egress-mediator/deployment.yaml",
        "components/warm-pool-controller/deployment.yaml",
    ] {
        let body = strip_comments(&read_manifest(&format!(
            "deploy/kubernetes/homelab/{client_manifest}"
        )));
        for secret in server_tls_secrets {
            assert!(
                !body.contains(secret),
                "M299-B1: client/BFF {client_manifest} must never mount server TLS Secret `{secret}`"
            );
        }
    }

    // B3: Cloud L7 Cilium policies + Airgap zero-internet policy.
    let cloud_cilium = strip_comments(&read_manifest(
        "deploy/kubernetes/homelab/components/cloud-cilium-egress/cilium-egress-policies.yaml",
    ));
    for required in [
        "apiVersion: cilium.io/v2",
        "kind: CiliumNetworkPolicy",
        "matchPattern: \"*\"",
        "toFQDNs:",
        "matchName: \"api.typesafe.ai\"",
        "egressDeny:",
        "- world",
    ] {
        assert!(
            cloud_cilium.contains(required),
            "M299-B3: cloud CiliumNetworkPolicy missing `{required}`"
        );
    }
    assert!(!cloud_cilium.contains("0.0.0.0/0"));

    let airgap_deny = strip_comments(&read_manifest(
        "deploy/kubernetes/homelab/components/airgap-local-llm/cilium-zero-internet.yaml",
    ));
    assert!(
        airgap_deny.contains("egressDeny:")
            && airgap_deny.contains("- world")
            && !airgap_deny.contains("port: \"53\"")
            && !airgap_deny.contains("port: 53"),
        "M299-B3/CLD-011: Airgap Cilium zero-internet policy must deny world without opening L4 DNS 53"
    );

    // B4: stateless exposed workloads declare `runtimeClassName: gvisor`.
    for gvisor_manifest in [
        "base/dashboard.yaml",
        "base/ingress-proxy.yaml",
        "components/web-egress-mediator/deployment.yaml",
        "components/warm-pool-controller/deployment.yaml",
    ] {
        let body = strip_comments(&read_manifest(&format!(
            "deploy/kubernetes/homelab/{gvisor_manifest}"
        )));
        assert!(
            body.contains("runtimeClassName: gvisor"),
            "M299-B4: {gvisor_manifest} must set runtimeClassName: gvisor"
        );
    }

    // B5: every workload manifest satisfies VAP `ovpt-pod-runtime-hardening`.
    for workload in [
        "base/dashboard.yaml",
        "base/ingress-proxy.yaml",
        "base/gateway.yaml",
        "components/web-egress-mediator/deployment.yaml",
        "components/warm-pool-controller/deployment.yaml",
        "components/audit-anchor-cronjob/audit-anchor-cronjob.yaml",
        "components/durable-mysql-storage/mysql-statefulset.yaml",
    ] {
        let body = strip_comments(&read_manifest(&format!(
            "deploy/kubernetes/homelab/{workload}"
        )));
        assert!(
            body.contains("enableServiceLinks: false"),
            "M299-B5: {workload} missing enableServiceLinks: false"
        );
        assert!(
            body.contains("readOnlyRootFilesystem: true")
                && !body.contains("readOnlyRootFilesystem: false"),
            "M299-B5: {workload} must enforce readOnlyRootFilesystem: true"
        );
        assert!(
            body.contains("ephemeral-storage:"),
            "M299-B5: {workload} missing resources.limits.ephemeral-storage"
        );
    }
}
