//! OPUS-033 — Isolation d'origine de `/ui-proxy/workspaces/*`.
//! Natif, en mémoire : SQLite privés en tempdir, OIDC hors ligne (aucun IdP contacté),
//! aucun conteneur ni cluster. Les jetons AIFM sont des littéraux de test.
#![cfg(unix)]
mod support;

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmMachineCredentialConfig, AifmMachineRole,
        AifmService, AifmServiceRuntimeOptions,
    },
    api::{
        GatewayState, OidcClaimsMappingV1, OidcGateway, OidcGatewayConfigV1, TenantGateway,
        gateway_router,
    },
    audit::{Store, authentication::*},
    identity::HumanCapabilityV1,
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, KubernetesJobError,
        MissionResourceProfileV1, MissionRuntimeBackend, ObservedJob, ObservedJobPod,
        RuntimeClassObservation,
    },
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::json;
use std::{collections::BTreeSet, fs, os::unix::fs::PermissionsExt, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;

const WEB_ORIGIN: &str = "https://guard.example.test";
const POLICY_JSON: &str = r#"{
  "allowed_argv": [["/usr/local/bin/unleash-worker"]],
  "denied_executables": ["sh","bash","curl","wget","rm","dd","mkfs","mount","umount","sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"]
}"#;
const IMAGE_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct FixedClock;
impl AifmClock for FixedClock {
    fn now_unix(&self) -> i64 {
        1_893_500_000
    }
}

struct NoopMissionBackend;
impl MissionRuntimeBackend for NoopMissionBackend {
    fn cluster_id(&self) -> &str {
        "opus-033"
    }
    fn namespace(&self) -> &str {
        "ai-guard"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async { Ok(None) })
    }
    fn create_job<'a>(&'a self, _: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        Box::pin(async { Err(KubernetesJobError::AlreadyExists) })
    }
    fn get_job<'a>(&'a self, _: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        Box::pin(async { Ok(None) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        Box::pin(async { Ok(DeleteJobOutcome::AlreadyAbsent) })
    }
}

/// AIFM Mode 2 minimal, sans backend persistant ; `ui_proxy_origin` optionnel.
fn aifm(dir: &std::path::Path, ui_proxy_origin: Option<&str>) -> (Arc<AifmService>, Redactor) {
    let state_dir = dir.join("aifm");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let token = dir.join("op.token");
    fs::write(&token, "opus-033-aifm-operator-token-00000000001").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let (tenant_id, installation_id) = (Uuid::new_v4(), Uuid::new_v4());
    let options = AifmServiceRuntimeOptions {
        tenant_id,
        installation_id,
        max_active_missions: 4,
        policy_freshness_window_seconds: 30,
        watched_policy_file: None,
        worker_service_account: "ai-guard-unleash-workspace-worker".into(),
        workload_issuer: "https://issuer.local.invalid".into(),
        projected_token_audience: "aifm-c12".into(),
        projected_token_expiration_seconds: 600,
        gvisor_runtime_class_name: Some("gvisor".into()),
        gvisor_runtime_class_handler: Some("runsc".into()),
        worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
        allowed_images: vec![AifmAllowedImageV1 {
            image_digest: IMAGE_DIGEST.into(),
            image_ref: format!("docker.io/dolicorp/unleash-worker@{IMAGE_DIGEST}"),
        }],
    };
    let credentials = vec![AifmMachineCredentialConfig {
        credential_id: "opus-033-op".into(),
        principal_id: Uuid::new_v4(),
        tenant_id,
        installation_id,
        role: AifmMachineRole::MissionOperator,
        token_file: token,
        mtls_allowed_identities: Vec::new(),
    }];
    let (service, _policy, redactor) = AifmService::new(
        &state_dir,
        options,
        &credentials,
        serde_json::from_str::<Policy>(POLICY_JSON).unwrap(),
        POLICY_JSON.as_bytes(),
        Arc::new(NoopMissionBackend),
        Arc::new(FixedClock),
        &Redactor::new(Vec::new()),
    )
    .unwrap();
    if let Some(origin) = ui_proxy_origin {
        service.attach_ui_proxy_origin(origin).unwrap();
    }
    (service, redactor)
}

/// Gateway mono-tenant avec OIDC hors ligne (`web_origin` = origine admin du dashboard).
fn gateway_with_oidc(dir: &std::path::Path) -> GatewayState {
    let issuer = "https://identity.example.test/realms/product";
    let audit = AuthenticationAudit::init_new(
        &dir.join("authentication.sqlite"),
        Uuid::new_v4(),
        AuthenticationAuditPolicyV1 {
            max_records: 1000,
            max_serialized_bytes: 1_048_576,
            approved_clients: ["web-public", "cli-public"]
                .map(|client_id| ApprovedAuthenticationClientV1 {
                    issuer: issuer.into(),
                    client_id: client_id.into(),
                })
                .to_vec(),
        },
        Redactor::new(vec![]),
    )
    .unwrap();
    let store = Store::open_for_tenant(
        &dir.join("tenant-a.sqlite"),
        "tenant-a",
        Redactor::new(vec![]),
        1000,
    )
    .unwrap();
    let state = GatewayState::for_tenants(
        vec![TenantGateway {
            tenant_id: "tenant-a".into(),
            store: Arc::new(store),
            runner_token: format!("runner-{}", "r".repeat(48)),
            viewer_token: format!("viewer-{}", "v".repeat(48)),
        }],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap();
    let provider = serde_json::from_value(json!({
        "version": 1,
        "issuer": issuer,
        "web_client_id": "web-public",
        "cli_client_id": "cli-public",
        "api_audience": "ai-guard",
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "web_redirect_uri": format!("{WEB_ORIGIN}/auth/oidc/callback"),
        "cli_callback_path": "/callback",
        "transport": {"kind": "https_only"}
    }))
    .unwrap();
    let oidc = OidcGateway::new(
        OidcGatewayConfigV1 {
            version: 1,
            provider,
            provider_label: "Synthetic offline OPUS-033 fixture".into(),
            web_origin: WEB_ORIGIN.into(),
            mapping: OidcClaimsMappingV1 {
                revision: "opus-033".into(),
                default_capabilities: BTreeSet::from([HumanCapabilityV1::ReadMetadata]),
                rules: vec![],
                ..Default::default()
            },
        },
        Arc::new(audit),
        None,
    )
    .unwrap();
    state.with_oidc(oidc).unwrap()
}

fn exchange(workspace_id: Uuid, origin: &str) -> Request<Body> {
    Request::post(format!(
        "/ui-proxy/workspaces/{workspace_id}/_auth/exchange"
    ))
    .header("origin", origin)
    .header("sec-fetch-site", "same-origin")
    .header("sec-fetch-mode", "cors")
    .header("content-type", "application/json")
    .body(Body::from(json!({ "ticket": "0".repeat(64) }).to_string()))
    .unwrap()
}

// RC1 — C1 : un backend persistant sans origine dédiée doit être refusé à la validation.
#[test]
fn opus_033_persistent_workspaces_require_a_dedicated_ui_proxy_origin() {
    let raw = include_str!("../docs/examples/aifm-config.example.json");
    let mut value: serde_json::Value = serde_json::from_str(raw).unwrap();
    value.as_object_mut().unwrap().remove("ui_proxy_origin");
    value["persistent_workspaces"] = json!({
        "kind": "docker",
        "internal_network": "aig-ws-internal",
        "runtime": "runsc"
    });
    let without: AifmConfigV1 = serde_json::from_value(value.clone()).unwrap();
    assert!(
        without.validate().is_err(),
        "persistent_workspaces sans ui_proxy_origin doit échouer fermé"
    );
    value["ui_proxy_origin"] = json!("https://ws.ai-guard.example.test");
    let with: AifmConfigV1 = serde_json::from_value(value).unwrap();
    with.validate()
        .expect("persistent_workspaces + ui_proxy_origin dédiée reste valide");
}

// RC1 — C2a : sans origine dédiée, /ui-proxy ne doit jamais être servi sous l'origine admin.
#[tokio::test]
async fn opus_033_ui_proxy_without_dedicated_origin_is_not_served_on_the_admin_origin() {
    let dir = support::private_tempdir();
    let (service, redactor) = aifm(dir.path(), None);
    let state = gateway_with_oidc(dir.path())
        .with_aifm(service, redactor)
        .unwrap();
    let router = gateway_router(state);
    let ws = Uuid::new_v4();
    for origin in [WEB_ORIGIN, "http://127.0.0.1:18100"] {
        let response = router.clone().oneshot(exchange(ws, origin)).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "Origin {origin} : /ui-proxy sans ui_proxy_origin doit être un 404 opaque"
        );
    }
}

// RC1 — C2b : une origine « dédiée » égale à l'origine admin (même hôte) doit être refusée au boot.
#[tokio::test]
async fn opus_033_ui_proxy_origin_must_not_share_the_admin_oidc_host() {
    for (candidate, accepted) in [
        (WEB_ORIGIN, false),
        ("https://guard.example.test:8443", false),
        ("https://ws.guard.example.test", true),
    ] {
        let dir = support::private_tempdir();
        let (service, redactor) = aifm(dir.path(), Some(candidate));
        let attached = gateway_with_oidc(dir.path()).with_aifm(service, redactor);
        assert_eq!(
            attached.is_ok(),
            accepted,
            "ui_proxy_origin {candidate} vs web_origin {WEB_ORIGIN}"
        );
    }
}

// RC3/RC4 — C6 : en mode gabarit, un hôte de workspace ne peut jamais atteindre les routes admin/OIDC.
#[tokio::test]
async fn opus_033_admin_routes_are_refused_on_a_workspace_host() {
    let dir = support::private_tempdir();
    let (service, redactor) = aifm(
        dir.path(),
        Some("https://{workspace}.ws.guard-ui.example.test"),
    );
    let router = gateway_router(
        gateway_with_oidc(dir.path())
            .with_aifm(service, redactor)
            .unwrap(),
    );
    let host = format!("w-{}.ws.guard-ui.example.test", Uuid::new_v4().simple());
    for path in ["/auth/oidc/status", "/api/v1/human/persistent-workspaces"] {
        let req = Request::get(path)
            .header("host", &host)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "{path} must be refused on workspace host {host}"
        );
    }
}
