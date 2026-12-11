//! AUD-GUARD-002 & AUD-X-002: Structural guard on Homelab Kubernetes manifests
//! and the dedicated mTLS interconnect router (`--interconnect-listen`).
//!
//! Ensures:
//! 1. No Gateway Service exposes a `targetPort` without a matching `containerPort`
//!    and CLI `--*listen` flag on `gateway`.
//! 2. Default DEV and QA overlays do NOT expose an inert/unserved port 8443.
//! 3. `base/gateway-networkpolicy.yaml` explicitly permits internal `ingress` and
//!    `dashboard` traffic to `gateway:8787` and `gateway:8788`.
//! 4. The optional `components/interconnect-aifm-guardport` component wires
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

    // 3. Default DEV & QA overlays (Option A) MUST NOT include an inert unserved interconnect component.
    for (env_name, kust) in [("dev", &dev_kustomization), ("qa", &qa_kustomization)] {
        let active_lines: Vec<&str> = kust
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        assert!(
            !active_lines
                .iter()
                .any(|l| l.contains("interconnect-aifm-guardport")),
            "overlays/{env_name}/kustomization.yaml must not activate inert interconnect-aifm-guardport by default"
        );
    }

    // 4. Optional interconnect component (Option B) MUST be completely self-consistent.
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
        "--interconnect-tls-key",
        "--interconnect-mtls-ca-cert",
        "containerPort: 8443",
        "secretName: ai-guard-mtls-server-tls",
        "readOnly: true",
    ] {
        assert!(
            ic_patch.contains(required),
            "gateway-mtls-patch.yaml missing required interconnect setting: {required}"
        );
    }
    // AUD-GUARD-002: mtls-networkpolicy MUST NOT break internal dashboard/ingress -> 8787/8788 traffic.
    for required in [
        "app: ingress",
        "app: dashboard",
        "port: 8787",
        "port: 8788",
        "port: 8443",
        "ovpt-aifm",
        "unleash",
    ] {
        assert!(
            ic_netpol.contains(required),
            "mtls-networkpolicy.yaml missing required rule token: {required}"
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
