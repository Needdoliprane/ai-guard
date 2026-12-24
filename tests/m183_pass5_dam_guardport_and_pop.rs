//! M183 Pass 5 Stage 1 integration proofs for:
//! - Lot 1: GuardPort v1.1 alignment for `ovpt-dam` (`INT-016`, `INT-T12`, `INT-T22`),
//!   closed JSON Schema Draft 2020-12 parity (`subject.data_workspace_id`,
//!   `subject.data_workspace_slug`, `revocation.subject_kind`), per-peer mTLS & Bearer
//!   isolation (`peer_credentials`), fail-closed anti-downgrade (`required_contract_version`),
//!   Viewer role refusal, and 2-phase local human approval + data_workspace revocation.
//! - Lot 1bis: Dynamic on-the-fly pop `AI-Guard + Unleash`:
//!   - `AifmConfigV1::human_tenant_aliases` validation & fail-closed slug->UUID binding,
//!   - Concurrent burst pop of 10 ephemeral sandboxes + live visibility + surgical kill of 1
//!     instance without impacting its 9 siblings + cross-tenant isolation + GuardPort revocation
//!     propagation through slug aliases,
//!   - Persistent (`ephemeral=false`) workspace lifecycle: create -> start -> Task #1 state ->
//!     pod restart (pause -> resume) preserving PVC state -> explicit admin kill (`remove_volume=true`).

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmMachineCredentialConfig,
        AifmMachineIdentity, AifmMachineRole, AifmServerEgressPolicyV1, AifmService,
        AifmServiceRuntimeOptions, MISSION_OPERATION_REQUEST_V1, MissionAssignmentV1,
        MissionOperationRequestV1, PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceRecordV1, PersistentWorkspaceStateV1,
        persistent_workspaces::{
            CreatePersistentWorkspaceRequestV1, PersistentWorkspaceActionRequestV1,
            PersistentWorkspaceC14RelayConfigV1, PersistentWorkspaceResourcesV1,
            PersistentWorkspaceRuntimeKindV1,
        },
    },
    api::{GatewayState, TenantGateway, gateway_router},
    audit::Store,
    guard_v1::{
        CONTRACT_V1, CONTRACT_V1_1, ContractVersion, DOMAIN_EVALUATE_RESPONSE_V1_1,
        DOMAIN_REVOCATION_RESPONSE_V1, jcs,
        kill_switch::KillSwitchCoordinator,
        policy::{
            GuardProfileMode, GuardV1Config, GuardV1PeerCredentialConfig, GuardV1PeerRole,
            GuardV1PolicyRules, GuardV1TenantConfig,
        },
        wire::GuardEvaluateRequestV1_1,
    },
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, MissionResourceProfileV1,
        MissionRuntimeBackend, ObservedJob, ObservedJobPod, RuntimeClassObservation,
    },
    tls::PeerClientCert,
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const UNLEASH_RUNNER_TOKEN: &str = "m183-unleash-runner-token-0000000000000001";
const UNLEASH_VIEWER_TOKEN: &str = "m183-unleash-viewer-token-0000000000000002";
const DAM_RUNNER_TOKEN: &str = "m183-dam-guardport-runner-token-0000000003";
const DAM_VIEWER_TOKEN: &str = "m183-dam-guardport-viewer-token-0000000004";
const HMAC_KEY_A: &[u8] = b"m183-pass5-guardport-v1-1-hmac-key-0123456789";

const AIFM_OP_A_TOKEN: &str = "m183-aifm-operator-a-token-000000000000001";
const AIFM_OP_B_TOKEN: &str = "m183-aifm-operator-b-token-000000000000002";
const IMAGE_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const IMAGE_REF: &str = "registry.internal.example.invalid/aifm/unleash-worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WORKFLOW_SHA: &str =
    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SOURCE_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const POLICY_JSON: &str = r#"{
  "allowed_argv": [["/usr/local/bin/unleash-worker"]],
  "denied_executables": [
    "sh","bash","curl","wget","rm","dd","mkfs","mount","umount",
    "sudo","su","docker","podman","nsenter","unshare","reboot","shutdown"
  ]
}"#;
const BASE_NOW: i64 = 1_893_500_000;
const EXAMPLE_AIFM_CONFIG_JSON: &str = include_str!("../docs/examples/aifm-config.example.json");

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn write_private(dir: &Path, name: &str, value: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, value).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn dam_peer_cert() -> PeerClientCert {
    PeerClientCert {
        common_names: vec!["dam-guardport-dev".into()],
        san_dns: vec![],
        san_uris: vec!["spiffe://dev.k8s.home.arpa/ovpt-dam/dam-guardport-client".into()],
        sha256_prefixed: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
    }
}

fn unleash_peer_cert() -> PeerClientCert {
    PeerClientCert {
        common_names: vec!["unleash-client-dev".into()],
        san_dns: vec!["unleash.dev.k8s.home.arpa".into()],
        san_uris: vec!["spiffe://dev.k8s.home.arpa/unleash/guardport-client".into()],
        sha256_prefixed: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .into(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_guard_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    contract: Option<&str>,
    mapping_profile: Option<&str>,
    peer_cert: Option<PeerClientCert>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(c) = contract {
        builder = builder.header("x-unleash-guard-contract", c);
    }
    if let Some(mp) = mapping_profile {
        builder = builder.header("x-unleash-guard-mapping-profile", mp);
    }
    let req_body = if let Some(v) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&v).unwrap())
    } else {
        Body::empty()
    };
    let mut req = builder.body(req_body).unwrap();
    if let Some(cert) = peer_cert {
        req.extensions_mut().insert(cert);
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, headers, json_val)
}

#[allow(clippy::too_many_arguments)]
fn dam_eval_payload(
    action_kind: &str,
    verb: &str,
    target_scope: &str,
    resources: &[&str],
    principal_id: &str,
    dws_id: Option<Uuid>,
    dws_slug: Option<&str>,
    deadline_ms: i64,
) -> Value {
    let mut subject = json!({
        "kind": "control_plane",
        "canonical_key": format!("principal:{principal_id}"),
        "principal_id": principal_id,
        "cause_ref": "dam:dataset-export:req-1",
    });
    if let Some(id) = dws_id {
        subject["data_workspace_id"] = json!(id.to_string());
    }
    if let Some(slug) = dws_slug {
        subject["data_workspace_slug"] = json!(slug);
    }
    json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": format!("dam-req-{}", Uuid::new_v4()),
        "authorization_evaluation_id": format!("dam:eval:{}", Uuid::new_v4()),
        "action_id": format!("dam-act-{}", Uuid::new_v4()),
        "action_kind": action_kind,
        "verb": verb,
        "subject": subject,
        "target_scope": target_scope,
        "resources": resources,
        "resource_count": resources.len(),
        "policy_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "intent_digest": format!("sha256:{}", "a".repeat(64)),
        "action_deadline_ms": deadline_ms,
        "isolation_requirements": {
            "mode": "strict",
            "require_process_confinement": true,
            "required_capabilities": [
                "filesystem_write_scoping",
                "forbidden_paths_read_deny"
            ]
        },
        "approval_resolution": null,
        "attributes": {
            "dam_operation": "dataset_ingest"
        }
    })
}

fn build_dam_guard_router(
    dir: &Path,
    rules: GuardV1PolicyRules,
    require_local_human_approval: bool,
) -> (Arc<Store>, axum::Router, Arc<KillSwitchCoordinator>) {
    let store_a = Arc::new(
        Store::open_for_tenant(
            &dir.join("entreprise-a.sqlite"),
            "entreprise-a",
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let store_b = Arc::new(
        Store::open_for_tenant(
            &dir.join("entreprise-b.sqlite"),
            "entreprise-b",
            Redactor::new(vec![]),
            10_000,
        )
        .unwrap(),
    );
    let mut cfg = GuardV1Config::default();
    cfg.tenants.insert(
        "entreprise-a".into(),
        GuardV1TenantConfig {
            hmac_key: Some(HMAC_KEY_A.to_vec()),
            hmac_key_id: Some("k1-m183-dam".into()),
            hmac_previous_keys: Vec::new(),
            allow_unsigned_responses: false,
            require_local_human_approval,
            runner_token: Some(UNLEASH_RUNNER_TOKEN.into()),
            viewer_token: Some(UNLEASH_VIEWER_TOKEN.into()),
            mtls_allowed_identities: vec!["unleash-client-dev".into()],
            peer_credentials: vec![
                GuardV1PeerCredentialConfig {
                    peer_id: "ovpt-dam".into(),
                    role: GuardV1PeerRole::Runner,
                    token: DAM_RUNNER_TOKEN.into(),
                    mtls_allowed_identities: vec![
                        "dam-guardport-dev".into(),
                        "spiffe://dev.k8s.home.arpa/ovpt-dam/dam-guardport-client".into(),
                    ],
                    required_contract_version: Some(ContractVersion::V1_1),
                },
                GuardV1PeerCredentialConfig {
                    peer_id: "ovpt-dam-viewer".into(),
                    role: GuardV1PeerRole::Viewer,
                    token: DAM_VIEWER_TOKEN.into(),
                    mtls_allowed_identities: vec!["dam-guardport-dev".into()],
                    required_contract_version: Some(ContractVersion::V1_1),
                },
            ],
            rules,
        },
    );
    let state = GatewayState::for_tenants_with_backend(
        vec![
            TenantGateway {
                tenant_id: "entreprise-a".into(),
                store: Arc::clone(&store_a),
                runner_token: "m183-legacy-unused-runner-a-0000000001".into(),
                viewer_token: "m183-legacy-unused-viewer-a-0000000002".into(),
            },
            TenantGateway {
                tenant_id: "entreprise-b".into(),
                store: store_b,
                runner_token: "m183-legacy-unused-runner-b-0000000003".into(),
                viewer_token: "m183-legacy-unused-viewer-b-0000000004".into(),
            },
        ],
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )
    .unwrap()
    .with_guard_v1(cfg)
    .expect("with_guard_v1 must succeed for multi-tenant DAM + Unleash config");
    let ks = Arc::clone(state.kill_switch());
    (store_a, gateway_router(state), ks)
}

// =========================================================================
// 1. Draft 2020-12 Schema + Wire Closed-Object Conformance (INT-016 / DAM)
// =========================================================================
#[test]
fn int_016_guardport_v1_1_schema_and_wire_subject_data_workspace_closed_parity() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let eval_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            manifest_dir.join("schemas/guard-v1-evaluate-v1_1-request.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let rev_schema: Value = serde_json::from_str(
        &fs::read_to_string(manifest_dir.join("schemas/guard-v1-revocation.schema.json")).unwrap(),
    )
    .unwrap();

    // Verify closed schema on subject is strictly preserved.
    let subject_schema = &eval_schema["properties"]["subject"];
    assert_eq!(subject_schema["additionalProperties"], json!(false));
    let subject_props = subject_schema["properties"].as_object().unwrap();
    assert!(subject_props.contains_key("data_workspace_id"));
    assert!(subject_props.contains_key("data_workspace_slug"));

    let uuid_pat = regex::Regex::new(
        subject_props["data_workspace_id"]["oneOf"][1]["pattern"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let slug_pat = regex::Regex::new(
        subject_props["data_workspace_slug"]["oneOf"][1]["pattern"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let ws_id = Uuid::new_v4();
    let ws_id_str = ws_id.to_string();
    assert!(uuid_pat.is_match(&ws_id_str));
    assert!(!uuid_pat.is_match(&format!(" {ws_id_str} ")));
    assert!(!uuid_pat.is_match(&ws_id_str.to_uppercase()));
    assert!(slug_pat.is_match("ws-rh-2026"));
    assert!(!slug_pat.is_match(" ws-rh "));
    assert!(!slug_pat.is_match("WS_UPPER"));

    // Valid DAM payload deserializes cleanly into closed GuardEvaluateRequestV1_1 and normalizes.
    let valid_payload = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-alpha",
        &["path:/workspace/catalog.parquet"],
        "dam-operator-1",
        Some(ws_id),
        Some("ws-rh-2026"),
        now_ms() + 60_000,
    );
    let parsed: GuardEvaluateRequestV1_1 =
        serde_json::from_value(valid_payload.clone()).expect("valid DAM v1.1 payload must parse");
    assert_eq!(
        parsed.subject.data_workspace_id.as_deref(),
        Some(ws_id_str.as_str())
    );
    assert_eq!(
        parsed.subject.data_workspace_slug.as_deref(),
        Some("ws-rh-2026")
    );
    let normalized = agentsandbox::guard_v1::policy::NormalizedEvaluateInput::from_v1_1(
        &parsed,
        &Redactor::new(vec![]),
    )
    .expect("valid DAM v1.1 payload must normalize");
    assert_eq!(normalized.data_workspace_id, Some(ws_id));
    assert_eq!(
        normalized.data_workspace_slug.as_deref(),
        Some("ws-rh-2026")
    );

    // Unknown field inside subject MUST be rejected by serde deny_unknown_fields (closed schema).
    let mut extra_subject = valid_payload.clone();
    extra_subject["subject"]["rogue_dam_field"] = json!("injected");
    assert!(
        serde_json::from_value::<GuardEvaluateRequestV1_1>(extra_subject).is_err(),
        "unknown field inside subject MUST fail closed"
    );

    // Leading/trailing whitespace in data_workspace_id or data_workspace_slug MUST fail closed
    // (exact parity with JSON Schema regex).
    let mut untrimmed_id = parsed.clone();
    untrimmed_id.subject.data_workspace_id = Some(format!(" {ws_id_str}"));
    assert!(
        agentsandbox::guard_v1::policy::NormalizedEvaluateInput::from_v1_1(
            &untrimmed_id,
            &Redactor::new(vec![]),
        )
        .is_err(),
        "untrimmed data_workspace_id MUST fail closed"
    );

    let mut untrimmed_slug = parsed;
    untrimmed_slug.subject.data_workspace_slug = Some("ws-rh-2026 ".into());
    assert!(
        agentsandbox::guard_v1::policy::NormalizedEvaluateInput::from_v1_1(
            &untrimmed_slug,
            &Redactor::new(vec![]),
        )
        .is_err(),
        "untrimmed data_workspace_slug MUST fail closed"
    );

    // Revocation schema MUST include mission, data_workspace, tenant in both request & response.
    for def_key in ["revocation_request", "revocation_response"] {
        let kinds: Vec<&str> = rev_schema["$defs"][def_key]["properties"]["subject_kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for required_kind in ["mission", "data_workspace", "tenant", "principal"] {
            assert!(
                kinds.contains(&required_kind),
                "schemas/guard-v1-revocation.schema.json $defs.{def_key} missing subject_kind={required_kind}"
            );
        }
    }
}

// =========================================================================
// 2. GuardV1Config::load_from_file peer_credentials + redaction coverage
// =========================================================================
#[test]
fn int_016_guard_v1_config_file_loads_dam_peer_credentials_and_redacts_secrets() {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let synthetic_hmac = "test-hmac-fixture-".repeat(2);
    let hmac_path = write_private(dir.path(), "hmac.key", &synthetic_hmac);
    let runner_path = write_private(dir.path(), "runner.token", UNLEASH_RUNNER_TOKEN);
    let viewer_path = write_private(dir.path(), "viewer.token", UNLEASH_VIEWER_TOKEN);
    let dam_path = write_private(dir.path(), "dam.token", DAM_RUNNER_TOKEN);

    let cfg_json = json!({
        "tenants": {
            "entreprise-a": {
                "hmac_key_file": hmac_path,
                "hmac_key_id": "k1-dam-file-test",
                "require_local_human_approval": true,
                "runner_token_file": runner_path,
                "viewer_token_file": viewer_path,
                "mtls_allowed_identities": ["unleash-client-dev"],
                "peer_credentials": [
                    {
                        "peer_id": "ovpt-dam",
                        "role": "runner",
                        "token_file": dam_path,
                        "mtls_allowed_identities": [
                            "dam-guardport-dev",
                            "spiffe://dev.k8s.home.arpa/ovpt-dam/dam-guardport-client"
                        ],
                        "required_contract_version": "unleash.guard.v1.1"
                    }
                ]
            }
        }
    });
    let cfg_path = write_private(
        dir.path(),
        "guard-v1-config.json",
        &serde_json::to_string_pretty(&cfg_json).unwrap(),
    );
    let loaded = GuardV1Config::load_from_file(&cfg_path).expect("valid peer_credentials config");
    let secrets = loaded.redaction_secrets();
    assert!(
        secrets.iter().any(|s| s == DAM_RUNNER_TOKEN),
        "DAM peer token MUST be registered in GuardV1Config::redaction_secrets()"
    );
    assert_eq!(
        loaded.tenants["entreprise-a"].peer_credentials[0].required_contract_version,
        Some(ContractVersion::V1_1)
    );

    // Unknown required_contract_version MUST fail closed.
    let mut bad_ver = cfg_json.clone();
    bad_ver["tenants"]["entreprise-a"]["peer_credentials"][0]["required_contract_version"] =
        json!("unleash.guard.v9");
    let bad_ver_path = write_private(
        dir.path(),
        "guard-v1-bad-ver.json",
        &serde_json::to_string(&bad_ver).unwrap(),
    );
    assert!(GuardV1Config::load_from_file(&bad_ver_path).is_err());

    // Duplicate token between runner_token and DAM peer_credentials MUST fail closed.
    let mut dup_tok = cfg_json;
    dup_tok["tenants"]["entreprise-a"]["peer_credentials"][0]["token_file"] = json!(runner_path);
    let dup_tok_path = write_private(
        dir.path(),
        "guard-v1-dup-tok.json",
        &serde_json::to_string(&dup_tok).unwrap(),
    );
    assert!(GuardV1Config::load_from_file(&dup_tok_path).is_err());
}

// =========================================================================
// 3. INT-T12 & INT-T22 — Complete DAM GuardPort v1.1 Negotiation,
//    Fail-Closed Anti-Downgrade, Cross-Peer mTLS Isolation, 2-Phase Local
//    Human Approval, and DataWorkspace Revocation
// =========================================================================
#[tokio::test]
async fn int_t12_and_int_t22_dam_guardport_v1_1_end_to_end_contract() {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let rules = GuardV1PolicyRules {
        profile: GuardProfileMode::Strict,
        allowed_egress_hosts: vec!["allowed.internal.example".into()],
        ..GuardV1PolicyRules::default()
    };
    let (_store, app, _ks) = build_dam_guard_router(dir.path(), rules.clone(), true);

    let ws_alpha = Uuid::new_v4();
    let ws_beta = Uuid::new_v4();

    // 1. Capabilities negotiation (with explicit v1.1 header AND without header for discovery)
    let (st, hdrs, caps) = send_guard_req(
        &app,
        Method::GET,
        "/v1/capabilities",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "capabilities failed: {caps}");
    assert_eq!(
        hdrs.get("x-unleash-guard-key-id")
            .and_then(|v| v.to_str().ok()),
        Some("k1-m183-dam")
    );
    assert!(
        caps["contract_versions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == CONTRACT_V1_1)
    );
    assert_eq!(caps["supports_revocation"], json!(true));
    assert_eq!(caps["supports_remote_approval"], json!(true));

    // Discovery without contract header succeeds on GET /v1/capabilities...
    let (st_disc, _, _) = send_guard_req(
        &app,
        Method::GET,
        "/v1/capabilities",
        Some(DAM_RUNNER_TOKEN),
        None,
        None,
        Some(dam_peer_cert()),
        None,
    )
    .await;
    assert_eq!(st_disc, StatusCode::OK);

    // ...but explicit downgrade to v1 on /v1/capabilities MUST be rejected fail-closed!
    let (st_down_cap, _, body_down_cap) = send_guard_req(
        &app,
        Method::GET,
        "/v1/capabilities",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1),
        None,
        Some(dam_peer_cert()),
        None,
    )
    .await;
    assert_eq!(st_down_cap, StatusCode::BAD_REQUEST);
    assert_eq!(
        body_down_cap["error"]["code"],
        "UNSUPPORTED_CONTRACT_VERSION"
    );

    // INT-T12: Explicit downgrade to v1 OR missing version header on POST /v1/evaluate MUST fail closed!
    let eval_allow_payload = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-alpha",
        &["path:/workspace/alpha/report.parquet"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() + 60_000,
    );
    for bad_contract in [Some(CONTRACT_V1), None] {
        let (st_bad, _, err_bad) = send_guard_req(
            &app,
            Method::POST,
            "/v1/evaluate",
            Some(DAM_RUNNER_TOKEN),
            bad_contract,
            None,
            Some(dam_peer_cert()),
            Some(eval_allow_payload.clone()),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);
        assert_eq!(err_bad["error"]["code"], "UNSUPPORTED_CONTRACT_VERSION");
    }

    // INT-T12: Cross-peer mTLS anti-replay: DAM token presented with Unleash client cert MUST fail 403!
    let (st_mtls, _, err_mtls) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(unleash_peer_cert()),
        Some(eval_allow_payload.clone()),
    )
    .await;
    assert_eq!(st_mtls, StatusCode::FORBIDDEN);
    assert_eq!(err_mtls["error"]["code"], "MTLS_IDENTITY_MISMATCH");

    // INT-T12: Viewer role peer token MUST be refused 403 FORBIDDEN_ROLE on evaluate & revocations!
    let (st_viewer, _, err_viewer) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_VIEWER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(eval_allow_payload.clone()),
    )
    .await;
    assert_eq!(st_viewer, StatusCode::FORBIDDEN);
    assert_eq!(err_viewer["error"]["code"], "FORBIDDEN_ROLE");

    // INT-T12: Expired action_deadline_ms MUST fail closed!
    let expired_payload = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-alpha",
        &["path:/workspace/alpha/report.parquet"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() - 5_000,
    );
    let (st_exp, _, err_exp) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(expired_payload),
    )
    .await;
    assert_eq!(st_exp, StatusCode::OK);
    assert_eq!(err_exp["decision"], "deny");
    assert_eq!(err_exp["reason_code"], "DEADLINE_EXPIRED");

    // INT-T22: Nominal ALLOW evaluation + HMAC JCS signature verification + audit_ref conservation!
    let (st_allow, hdrs_allow, allow_resp) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(eval_allow_payload.clone()),
    )
    .await;
    assert_eq!(st_allow, StatusCode::OK, "allow failed: {allow_resp}");
    assert_eq!(allow_resp["decision"], "allow");
    assert_eq!(
        allow_resp["evaluation_id"],
        eval_allow_payload["authorization_evaluation_id"]
    );
    assert_eq!(
        hdrs_allow
            .get("x-unleash-guard-contract")
            .and_then(|v| v.to_str().ok()),
        Some(CONTRACT_V1_1)
    );
    let audit_ref = allow_resp["audit_ref"].as_str().unwrap().to_owned();
    assert!(audit_ref.starts_with("audit:entreprise-a:seq:"));
    // Verify HMAC-SHA256 signature over JCS canonical payload without signature_sha256.
    let sig_hex = allow_resp["signature_sha256"].as_str().unwrap().to_owned();
    let mut unsigned_allow = allow_resp.clone();
    unsigned_allow
        .as_object_mut()
        .unwrap()
        .remove("signature_sha256");
    let canonical_allow = jcs::value_to_jcs_vec(&unsigned_allow).unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_EVALUATE_RESPONSE_V1_1,
        &canonical_allow,
        &sig_hex,
    ));

    // Verify GET /v1/audit/{audit_ref} resolves exact evaluation_id.
    let (st_aud, _, aud_resp) = send_guard_req(
        &app,
        Method::GET,
        &format!("/v1/audit/{audit_ref}"),
        Some(DAM_VIEWER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        None,
    )
    .await;
    assert_eq!(st_aud, StatusCode::OK, "audit lookup failed: {aud_resp}");
    assert_eq!(
        aud_resp["evaluation_id"],
        eval_allow_payload["authorization_evaluation_id"]
    );

    // INT-T12: Divergent payload reuse of same request_id MUST return 409 IDEMPOTENCY_CONFLICT!
    let mut conflict_payload = eval_allow_payload.clone();
    conflict_payload["intent_digest"] = json!(format!("sha256:{}", "f".repeat(64)));
    let (st_conf, _, err_conf) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(conflict_payload),
    )
    .await;
    assert_eq!(st_conf, StatusCode::CONFLICT);
    assert_eq!(err_conf["error"]["code"], "IDEMPOTENCY_CONFLICT");

    // INT-T12 / INT-T22: DENY verdict on forbidden path (/.ssh/id_rsa)
    let deny_payload = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-alpha",
        &["path:/.ssh/id_rsa"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() + 60_000,
    );
    let (st_deny, _, deny_resp) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(deny_payload),
    )
    .await;
    assert_eq!(st_deny, StatusCode::OK);
    assert_eq!(deny_resp["decision"], "deny");

    // INT-T22: REQUIRE_APPROVAL -> fail-closed Phase 2 without local human approval ->
    // local human approval -> Phase 2 ALLOW (and cross-workspace replay rejected!).
    let review_payload = dam_eval_payload(
        "connector_write",
        "dam.export.external",
        "project:dam-alpha",
        &["connector:s3-partner-bucket"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() + 120_000,
    );
    let phase1_eval_id = review_payload["authorization_evaluation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_p1, _, p1_resp) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        Some("unleash.guard_mapping.approval_v1"),
        Some(dam_peer_cert()),
        Some(review_payload.clone()),
    )
    .await;
    assert_eq!(st_p1, StatusCode::OK, "phase1 failed: {p1_resp}");
    assert_eq!(p1_resp["decision"], "require_approval");
    let constraint = &p1_resp["constraints"][0]["parameters"];
    let approval_id = constraint["approval_request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let approval_digest = constraint["approval_digest"].as_str().unwrap().to_owned();
    assert_eq!(constraint["data_workspace_id"], json!(ws_alpha.to_string()));

    // Phase 2 WITHOUT local human approval MUST fail closed (APPROVAL_PENDING_LOCAL_HUMAN)!
    let mut phase2_pending = review_payload.clone();
    phase2_pending["request_id"] = json!(format!("dam-req-p2-pending-{}", Uuid::new_v4()));
    phase2_pending["authorization_evaluation_id"] =
        json!(format!("dam:eval:p2-pending:{}", Uuid::new_v4()));
    phase2_pending["approval_resolution"] = json!({
        "approval_id": approval_id,
        "previous_evaluation_id": phase1_eval_id,
        "decision": "approved",
        "actor_id": "dam-remote-actor",
        "decided_at_ms": now_ms(),
        "note": "forged remote approval without local human decision",
        "approval_digest": approval_digest,
    });
    let (st_p2_unapproved, _, p2_unapproved) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        Some("unleash.guard_mapping.approval_v1"),
        Some(dam_peer_cert()),
        Some(phase2_pending),
    )
    .await;
    assert_eq!(st_p2_unapproved, StatusCode::OK);
    assert_eq!(p2_unapproved["decision"], "deny");
    assert_eq!(p2_unapproved["reason_code"], "APPROVAL_PENDING_LOCAL_HUMAN");

    // Verify Phase 2 delegated-opt-in (`require_local_human_approval: false`) ALSO enforces
    // strict cross-workspace anti-replay while allowing exact matching ws_alpha Phase 2!
    let dir_delegated = TempDir::new().unwrap();
    fs::set_permissions(dir_delegated.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let (_store_del, app_del, _ks_del) = build_dam_guard_router(dir_delegated.path(), rules, false);
    let mut del_payload = dam_eval_payload(
        "connector_write",
        "dam.export.external",
        "project:dam-alpha",
        &["connector:s3-partner-bucket"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() + 120_000,
    );
    let del_p1_eval_id = del_payload["authorization_evaluation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st_del_p1, _, del_p1_resp) = send_guard_req(
        &app_del,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        Some("unleash.guard_mapping.approval_v1"),
        Some(dam_peer_cert()),
        Some(del_payload.clone()),
    )
    .await;
    assert_eq!(st_del_p1, StatusCode::OK);
    assert_eq!(del_p1_resp["decision"], "require_approval");
    let del_constraint = &del_p1_resp["constraints"][0]["parameters"];
    let del_approval_id = del_constraint["approval_request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let del_approval_digest = del_constraint["approval_digest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Cross-workspace replay (ws_beta trying to consume ws_alpha's approval) MUST fail closed!
    let mut phase2_wrong_ws = del_payload.clone();
    phase2_wrong_ws["request_id"] = json!(format!("dam-req-p2-wrongws-{}", Uuid::new_v4()));
    phase2_wrong_ws["authorization_evaluation_id"] =
        json!(format!("dam:eval:p2-wrongws:{}", Uuid::new_v4()));
    phase2_wrong_ws["subject"]["data_workspace_id"] = json!(ws_beta.to_string());
    phase2_wrong_ws["subject"]["data_workspace_slug"] = json!("ws-beta");
    phase2_wrong_ws["approval_resolution"] = json!({
        "approval_id": del_approval_id,
        "previous_evaluation_id": del_p1_eval_id,
        "decision": "approved",
        "actor_id": "human_oidc:admin-entreprise-a",
        "decided_at_ms": now_ms(),
        "note": "cross-workspace replay attempt",
        "approval_digest": del_approval_digest,
    });
    let (st_wrong_ws, _, wrong_ws_resp) = send_guard_req(
        &app_del,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        Some("unleash.guard_mapping.approval_v1"),
        Some(dam_peer_cert()),
        Some(phase2_wrong_ws),
    )
    .await;
    assert_eq!(st_wrong_ws, StatusCode::OK);
    assert_eq!(wrong_ws_resp["decision"], "deny");

    // Legitimate Phase 2 in ws_alpha succeeds ALLOW!
    del_payload["request_id"] = json!(format!("dam-req-p2-ok-{}", Uuid::new_v4()));
    del_payload["authorization_evaluation_id"] =
        json!(format!("dam:eval:p2-ok:{}", Uuid::new_v4()));
    del_payload["approval_resolution"] = json!({
        "approval_id": del_approval_id,
        "previous_evaluation_id": del_p1_eval_id,
        "decision": "approved",
        "actor_id": "human_oidc:admin-entreprise-a",
        "decided_at_ms": now_ms(),
        "note": "Approved DAM export",
        "approval_digest": del_approval_digest,
    });
    let (st_p2_ok, _, p2_ok) = send_guard_req(
        &app_del,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        Some("unleash.guard_mapping.approval_v1"),
        Some(dam_peer_cert()),
        Some(del_payload),
    )
    .await;
    assert_eq!(st_p2_ok, StatusCode::OK, "phase2 ok failed: {p2_ok}");
    assert_eq!(p2_ok["decision"], "allow");

    // INT-T22: POST /v1/revocations for data_workspace:<ws_alpha> blocks ws_alpha while ws_beta stays ALLOW!
    let rev_payload = json!({
        "schema_version": CONTRACT_V1_1,
        "request_id": format!("dam-rev-req-{}", Uuid::new_v4()),
        "revocation_id": format!("dam-rev-{}", Uuid::new_v4()),
        "subject_kind": "data_workspace",
        "subject_key": format!("data_workspace:{ws_alpha}"),
        "scope": "global",
        "project_id": null,
        "reason": "DAM incident containment for ws-alpha",
        "revision": 1,
        "actor_id": "dam-security-admin"
    });
    let (st_rev, _, rev_resp) = send_guard_req(
        &app,
        Method::POST,
        "/v1/revocations",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(rev_payload),
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK, "revocation failed: {rev_resp}");
    assert_eq!(rev_resp["status"], "revoked");
    assert_eq!(rev_resp["subject_kind"], "data_workspace");
    // Verify HMAC signature on revocation response.
    let rev_sig = rev_resp["signature_sha256"].as_str().unwrap().to_owned();
    let mut unsigned_rev = rev_resp.clone();
    unsigned_rev
        .as_object_mut()
        .unwrap()
        .remove("signature_sha256");
    let canonical_rev = jcs::value_to_jcs_vec(&unsigned_rev).unwrap();
    assert!(jcs::verify_hmac_sha256_hex_with_domain(
        HMAC_KEY_A,
        DOMAIN_REVOCATION_RESPONSE_V1,
        &canonical_rev,
        &rev_sig,
    ));

    // Subsequent evaluate on ws_alpha MUST be denied with SUBJECT_REVOKED...
    let post_rev_alpha = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-alpha",
        &["path:/workspace/alpha/next.parquet"],
        "dam-operator-1",
        Some(ws_alpha),
        Some("ws-alpha"),
        now_ms() + 60_000,
    );
    let (st_post_a, _, post_a) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(post_rev_alpha),
    )
    .await;
    assert_eq!(st_post_a, StatusCode::OK);
    assert_eq!(post_a["decision"], "deny");
    assert_eq!(post_a["reason_code"], "SUBJECT_REVOKED");

    // ...while ws_beta remains completely unaffected (ALLOW)!
    let post_rev_beta = dam_eval_payload(
        "local_read",
        "dam.dataset.read",
        "project:dam-beta",
        &["path:/workspace/beta/next.parquet"],
        "dam-operator-1",
        Some(ws_beta),
        Some("ws-beta"),
        now_ms() + 60_000,
    );
    let (st_post_b, _, post_b) = send_guard_req(
        &app,
        Method::POST,
        "/v1/evaluate",
        Some(DAM_RUNNER_TOKEN),
        Some(CONTRACT_V1_1),
        None,
        Some(dam_peer_cert()),
        Some(post_rev_beta),
    )
    .await;
    assert_eq!(st_post_b, StatusCode::OK);
    assert_eq!(post_b["decision"], "allow");
}

// =========================================================================
// 4. Lot 1bis — `human_tenant_aliases`, 10-Instance Concurrent Ephemeral
//    Burst + Surgical Kill-Switch, and Persistent "Agent Assistant" Restart
// =========================================================================

struct FixedClock(AtomicI64);
impl AifmClock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct BurstMockMissionBackend {
    jobs: Mutex<HashMap<String, (ObservedJob, String)>>,
    deleted: Mutex<Vec<String>>,
}

impl MissionRuntimeBackend for BurstMockMissionBackend {
    fn cluster_id(&self) -> &str {
        "m183-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard-m183"
    }
    fn check_sandbox_qualified<'a>(
        &'a self,
        _: MissionResourceProfileV1,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BackendFuture<'a, Option<RuntimeClassObservation>> {
        Box::pin(async {
            Ok(Some(RuntimeClassObservation {
                name: "gvisor".into(),
                handler: "runsc".into(),
            }))
        })
    }
    fn create_job<'a>(&'a self, spec: &'a JobLaunchSpec) -> BackendFuture<'a, ObservedJob> {
        let mut jobs = self.jobs.lock().unwrap();
        let obs = ObservedJob {
            cluster_id: "m183-cluster".into(),
            namespace: "ai-guard-m183".into(),
            job_name: spec.job_name.clone(),
            job_uid: Uuid::new_v4().to_string(),
            resource_version: "1".into(),
            active: 1,
            succeeded: 0,
            failed: 0,
            terminal_reason: None,
        };
        jobs.insert(
            spec.job_name.clone(),
            (obs.clone(), Uuid::new_v4().to_string()),
        );
        Box::pin(async move { Ok(obs) })
    }
    fn get_job<'a>(&'a self, job_name: &'a str) -> BackendFuture<'a, Option<ObservedJob>> {
        let obs = self
            .jobs
            .lock()
            .unwrap()
            .get(job_name)
            .map(|(j, _)| j.clone());
        Box::pin(async move { Ok(obs) })
    }
    fn observe_job_pods<'a>(
        &'a self,
        job_name: &'a str,
        _job_uid: &'a str,
    ) -> BackendFuture<'a, Vec<ObservedJobPod>> {
        let pod_uid = self
            .jobs
            .lock()
            .unwrap()
            .get(job_name)
            .map(|(_, uid)| uid.clone());
        let pods = if let Some(uid) = pod_uid {
            vec![ObservedJobPod {
                pod_name: format!("{job_name}-pod0"),
                pod_uid: uid,
                service_account: "unleash-worker".into(),
                image: IMAGE_REF.into(),
                phase: "Running".into(),
                oom_killed: false,
                evicted: false,
                exit_code: None,
                started_at: Some("2026-12-24T00:00:00Z".into()),
            }]
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(pods) })
    }
    fn delete_job_with_uid<'a>(
        &'a self,
        job_name: &'a str,
        _job_uid: &'a str,
    ) -> BackendFuture<'a, DeleteJobOutcome> {
        self.jobs.lock().unwrap().remove(job_name);
        self.deleted.lock().unwrap().push(job_name.to_owned());
        Box::pin(async { Ok(DeleteJobOutcome::Deleted) })
    }
}

/// Stateful mock PersistentWorkspaceBackend simulating real PVC filesystem persistence across
/// Pod pause/crash/restart and full erasure on explicit `kill(remove_volume=true)`.
#[derive(Default)]
struct StatefulMockPwBackend {
    running_pods: Mutex<HashMap<Uuid, u64>>,
    pvc_volumes: Mutex<HashMap<String, BTreeMap<String, String>>>,
}

impl StatefulMockPwBackend {
    fn write_pvc_file(&self, volume_name: &str, path: &str, content: &str) {
        self.pvc_volumes
            .lock()
            .unwrap()
            .entry(volume_name.to_owned())
            .or_default()
            .insert(path.to_owned(), content.to_owned());
    }

    fn read_pvc_file(&self, volume_name: &str, path: &str) -> Option<String> {
        self.pvc_volumes
            .lock()
            .unwrap()
            .get(volume_name)
            .and_then(|files| files.get(path).cloned())
    }
}

impl PersistentWorkspaceBackend for StatefulMockPwBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        _hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        self.pvc_volumes
            .lock()
            .unwrap()
            .entry(record.volume_name.clone())
            .or_default();
        self.running_pods
            .lock()
            .unwrap()
            .insert(record.workspace_id, record.generation);
        Ok(format!(
            "http://127.0.0.1:23000/{}/gen-{}",
            record.workspace_id, record.generation
        ))
    }
    fn pause_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        // Pod stops; PVC stays intact!
        self.running_pods
            .lock()
            .unwrap()
            .remove(&record.workspace_id);
        Ok(())
    }
    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        out_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        fs::write(out_path, b"assistant-memory-snapshot").unwrap();
        Ok((
            format!(
                "sha256:{}",
                hex::encode(Sha256::digest(b"assistant-memory-snapshot"))
            ),
            25,
        ))
    }
    fn kill_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        self.running_pods
            .lock()
            .unwrap()
            .remove(&record.workspace_id);
        if remove_volume {
            self.pvc_volumes.lock().unwrap().remove(&record.volume_name);
            return Ok(true);
        }
        Ok(false)
    }
}

#[test]
fn lot1bis_human_tenant_aliases_config_validation_fail_closed() {
    let mut cfg: AifmConfigV1 = serde_json::from_str(EXAMPLE_AIFM_CONFIG_JSON).unwrap();
    let extra_b = Uuid::new_v4();
    let foreign_c = Uuid::new_v4();
    cfg.allowed_tenant_ids = vec![cfg.tenant_id, extra_b];
    cfg.human_tenant_aliases
        .insert("entreprise-a".into(), cfg.tenant_id);
    cfg.human_tenant_aliases
        .insert("entreprise-b".into(), extra_b);
    cfg.validate()
        .expect("valid aliases pointing to served tenants must validate");

    // Alias pointing to an unserved tenant UUID MUST fail closed!
    cfg.human_tenant_aliases
        .insert("entreprise-c".into(), foreign_c);
    assert!(
        cfg.validate().is_err(),
        "alias targeting unserved tenant UUID MUST fail closed"
    );

    // Invalid slug key MUST fail closed!
    cfg.human_tenant_aliases.remove("entreprise-c");
    cfg.human_tenant_aliases
        .insert("../escape".into(), cfg.tenant_id);
    assert!(
        cfg.validate().is_err(),
        "invalid tenant slug key MUST fail closed"
    );
}

#[tokio::test]
async fn lot1bis_burst_10_ephemeral_surgical_kill_and_persistent_assistant_restart() {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let installation_id = Uuid::new_v4();

    let tok_a = write_private(dir.path(), "op-a.token", AIFM_OP_A_TOKEN);
    let tok_b = write_private(dir.path(), "op-b.token", AIFM_OP_B_TOKEN);
    let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
    let policy_sha = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(POLICY_JSON.as_bytes()))
    );

    let mission_backend = Arc::new(BurstMockMissionBackend::default());
    let pw_backend = Arc::new(StatefulMockPwBackend::default());
    let clock = Arc::new(FixedClock(AtomicI64::new(BASE_NOW)));

    let (aifm, _policy_handle, _redactor) = AifmService::new_with_allowed_tenants(
        &dir.path().join("aifm-state"),
        AifmServiceRuntimeOptions {
            tenant_id: tenant_a,
            installation_id,
            max_active_missions: 16,
            policy_freshness_window_seconds: 60,
            watched_policy_file: None,
            worker_service_account: "unleash-worker".into(),
            workload_issuer: "https://issuer.local.invalid".into(),
            projected_token_audience: "aifm-c12".into(),
            projected_token_expiration_seconds: 600,
            gvisor_runtime_class_name: Some("gvisor".into()),
            gvisor_runtime_class_handler: Some("runsc".into()),
            worker_mtls_secret_name: Some("unleash-worker-mtls".into()),
            allowed_images: vec![AifmAllowedImageV1 {
                image_digest: IMAGE_DIGEST.into(),
                image_ref: IMAGE_REF.into(),
            }],
        },
        &[tenant_a, tenant_b],
        &[
            AifmMachineCredentialConfig {
                credential_id: "op-a".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_a,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: tok_a,
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "op-b".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_b,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: tok_b,
                mtls_allowed_identities: Vec::new(),
            },
        ],
        policy,
        POLICY_JSON.as_bytes(),
        mission_backend.clone(),
        clock,
        &Redactor::new(vec![]),
    )
    .unwrap();

    aifm.attach_human_tenant_aliases(BTreeMap::from([
        ("entreprise-a".to_owned(), tenant_a),
        ("entreprise-b".to_owned(), tenant_b),
    ]))
    .unwrap();
    aifm.attach_ui_proxy_origin("https://ws-ai-guard.dev.k8s.home.arpa")
        .unwrap();
    aifm.attach_persistent_workspace_backend(pw_backend.clone())
        .unwrap();
    let example_val: Value = serde_json::from_str(EXAMPLE_AIFM_CONFIG_JSON).unwrap();
    let egress_pol: AifmServerEgressPolicyV1 =
        serde_json::from_value(example_val["egress_policy"].clone()).unwrap();
    aifm.attach_egress_policy(egress_pol).unwrap();

    // Verify alias resolution & fail-closed behavior for unmapped tenant slugs.
    assert_eq!(
        aifm.resolve_human_tenant_uuid("entreprise-a"),
        Some(tenant_a)
    );
    assert_eq!(
        aifm.resolve_human_tenant_uuid("entreprise-b"),
        Some(tenant_b)
    );
    assert_eq!(aifm.resolve_human_tenant_uuid("unknown-tenant"), None);
    assert_eq!(
        aifm.human_tenant_ids_for_uuid(tenant_a),
        vec!["entreprise-a".to_owned()]
    );

    // -----------------------------------------------------------------
    // PART A: Simultaneous burst pop of 10 ephemeral instances!
    // -----------------------------------------------------------------
    let op_identity = AifmMachineIdentity {
        credential_id: "op-a".into(),
        principal_id: Uuid::new_v4(),
        tenant_id: tenant_a,
        installation_id,
        role: AifmMachineRole::MissionOperator,
        mtls_allowed_identities: Vec::new(),
    };
    let mut set = tokio::task::JoinSet::new();
    let mut expected_ops = Vec::new();
    for idx in 0..10u32 {
        let op_id = Uuid::new_v4();
        let mission_id = Uuid::new_v4();
        expected_ops.push((op_id, mission_id));
        let svc = Arc::clone(&aifm);
        let ident = op_identity.clone();
        let p_sha = policy_sha.clone();
        set.spawn(async move {
            let req = MissionOperationRequestV1 {
                schema_version: MISSION_OPERATION_REQUEST_V1.into(),
                operation_id: op_id,
                mission: MissionAssignmentV1 {
                    mission_id,
                    tenant_id: tenant_a,
                    project_id: Uuid::new_v4(),
                    run_id: Uuid::new_v4(),
                    attempt_id: Uuid::new_v4(),
                    generation: 1,
                    workflow: format!("burst-ephemeral-{idx:02}"),
                    revision: 1,
                    installation_id,
                    policy_digest: p_sha,
                    image_digest: IMAGE_DIGEST.into(),
                    expires_at: BASE_NOW + 600,
                    data_workspace_id: None,
                    data_workspace_slug: None,
                },
                workflow_digest: WORKFLOW_SHA.into(),
                expected_policy_generation: 1,
                profile: "worker-v2".into(),
                source_commit: SOURCE_COMMIT.into(),
            };
            svc.submit_mission_operation(&ident, installation_id, req)
                .await
        });
    }
    while let Some(joined) = set.join_next().await {
        let (status, _obs) = joined.unwrap().expect("concurrent burst pop must succeed");
        assert!(
            status == StatusCode::ACCEPTED || status == StatusCode::CREATED,
            "unexpected burst pop status: {status}"
        );
    }

    // Human dashboard list for `entreprise-a` sees ALL 10 live active ephemeral instances!
    let resolved_a = aifm.resolve_human_tenant_uuid("entreprise-a").unwrap();
    let list_a = aifm
        .list_ephemeral_sandboxes_for_human_scoped(resolved_a, None)
        .await
        .unwrap();
    assert!(list_a.enabled);
    assert_eq!(list_a.active_count, 10);
    assert_eq!(list_a.items.len(), 10);

    // Cross-tenant isolation: `entreprise-b` sees ZERO of `entreprise-a`'s instances!
    let resolved_b = aifm.resolve_human_tenant_uuid("entreprise-b").unwrap();
    let list_b = aifm
        .list_ephemeral_sandboxes_for_human_scoped(resolved_b, None)
        .await
        .unwrap();
    assert!(list_b.enabled);
    assert_eq!(list_b.active_count, 0);
    assert!(list_b.items.is_empty());

    // Surgical Kill-Switch on instance #4 ONLY: destroys #4 (0 residual pods), leaves 9 siblings active!
    let ks = Arc::new(KillSwitchCoordinator::default());
    let (target_op_id, _target_mission_id) = expected_ops[4];
    let killed_view = aifm
        .kill_ephemeral_sandbox_for_human(
            resolved_a,
            target_op_id,
            "human_oidc:admin-entreprise-a",
            "surgical_kill_burst_instance_4",
            &ks,
            &|_, _| true,
        )
        .await
        .expect("surgical kill of instance #4 must succeed");
    assert_eq!(killed_view.display_status, "DESTROYED");
    assert_eq!(killed_view.residual_pods, 0);
    assert!(killed_view.cleanup_confirmed);

    let after_kill = aifm
        .list_ephemeral_sandboxes_for_human_scoped(resolved_a, None)
        .await
        .unwrap();
    assert_eq!(
        after_kill.active_count, 9,
        "other 9 siblings MUST remain active!"
    );
    assert_eq!(after_kill.destroyed_count, 1);

    // Teardown remaining 9 instances and verify 0 active + 0 residual pods!
    for &(op_id, _) in &expected_ops {
        if op_id == target_op_id {
            continue;
        }
        let v = aifm
            .kill_ephemeral_sandbox_for_human(
                resolved_a,
                op_id,
                "human_oidc:admin-entreprise-a",
                "burst_teardown",
                &ks,
                &|_, _| true,
            )
            .await
            .unwrap();
        assert_eq!(v.display_status, "DESTROYED");
        assert_eq!(v.residual_pods, 0);
    }
    let final_burst = aifm
        .list_ephemeral_sandboxes_for_human_scoped(resolved_a, None)
        .await
        .unwrap();
    assert_eq!(final_burst.active_count, 0);
    assert_eq!(final_burst.residual_pods_total, 0);
    assert!(mission_backend.jobs.lock().unwrap().is_empty());

    // -----------------------------------------------------------------
    // PART B: Persistent ("ephemeral=false") Agent Assistant Workspace
    // -----------------------------------------------------------------
    let ws_id = Uuid::new_v4();
    let owner_principal = "oidc:deadbeef0123456789abcdef01234567:0123456789abcdefdeadbeef01234567";
    let create_req = CreatePersistentWorkspaceRequestV1 {
        schema_version: PERSISTENT_WORKSPACE_SCHEMA_V1.into(),
        workspace_id: Some(ws_id),
        tenant_id: Some(tenant_a),
        owner_principal_id: owner_principal.into(),
        owner_display_name: Some("Agent Assistant Operator".into()),
        label: "Agent Assistant Persistant M183".into(),
        image_digest: IMAGE_DIGEST.into(),
        resources: PersistentWorkspaceResourcesV1::default(),
        idle_sleep_secs: 1800,
        ttl_secs: 86_400,
        runtime_kind: PersistentWorkspaceRuntimeKindV1::Kubernetes,
        c14_relay_config: PersistentWorkspaceC14RelayConfigV1 {
            relay_url: "https://c14-gateway.ovpt-aifm.svc.cluster.local:8443".into(),
            model_profile_id: "default-local".into(),
            mtls_secret_name: Some("unleash-worker-mtls".into()),
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443".into(),
            return_url: Some("https://ai-guard.dev.k8s.home.arpa".into()),
            internal_ui_port: 3000,
        },
        data_workspace_id: None,
        data_workspace_slug: None,
    };
    let created = aifm
        .create_persistent_workspace(&op_identity, installation_id, create_req)
        .expect("create persistent workspace");
    assert_eq!(created.state, PersistentWorkspaceStateV1::Provisioning);

    let started = aifm
        .start_persistent_workspace(
            &op_identity,
            installation_id,
            ws_id,
            PersistentWorkspaceActionRequestV1::default(),
        )
        .expect("start persistent workspace");
    assert_eq!(started.state, PersistentWorkspaceStateV1::Running);
    let gen1 = started.generation;

    // Task #1 writes persistent agent memory to PVC volume.
    pw_backend.write_pvc_file(
        &started.volume_name,
        "/workspace/agent-assistant/memory.json",
        r#"{"task1":"done","memo":"persist-across-pod-restart-m183"}"#,
    );

    // Simulate Pod restart (pause destroys Pod while keeping PVC intact, then start recreates Pod).
    let paused = aifm
        .pause_persistent_workspace_for_human(
            resolved_a,
            ws_id,
            "human_oidc:admin-entreprise-a",
            None,
            "pod_restart_resilience_check",
            &|_, _| true,
        )
        .expect("pause persistent workspace");
    assert_eq!(paused.state, PersistentWorkspaceStateV1::Paused);
    assert!(
        !pw_backend.running_pods.lock().unwrap().contains_key(&ws_id),
        "Pod must be stopped while paused"
    );

    let resumed = aifm
        .start_persistent_workspace(
            &op_identity,
            installation_id,
            ws_id,
            PersistentWorkspaceActionRequestV1::default(),
        )
        .expect("resume persistent workspace after pod restart");
    assert_eq!(resumed.state, PersistentWorkspaceStateV1::Running);
    assert!(
        resumed.generation > gen1,
        "generation MUST advance on resume"
    );
    assert_eq!(resumed.volume_name, started.volume_name);

    // Task #2 reads the exact preserved state from PVC!
    assert_eq!(
        pw_backend
            .read_pvc_file(
                &resumed.volume_name,
                "/workspace/agent-assistant/memory.json"
            )
            .as_deref(),
        Some(r#"{"task1":"done","memo":"persist-across-pod-restart-m183"}"#)
    );

    // Human dashboard list for `entreprise-a` sees the persistent workspace; `entreprise-b` sees 0!
    let pw_list_a = aifm
        .list_persistent_workspaces_for_human_scoped(resolved_a, None, None)
        .unwrap();
    assert_eq!(pw_list_a.items.len(), 1);
    assert_eq!(pw_list_a.items[0].workspace_id, ws_id);
    let pw_list_b = aifm
        .list_persistent_workspaces_for_human_scoped(resolved_b, None, None)
        .unwrap();
    assert!(pw_list_b.items.is_empty());

    // Admin explicit destroy (`remove_volume=true`): 0 running pods, 0 lingering PVC volume!
    let destroyed = aifm
        .kill_persistent_workspace_for_human(
            resolved_a,
            ws_id,
            "human_oidc:admin-entreprise-a",
            None,
            "admin_explicit_destroy",
            true,
            &ks,
            &|_, _| true,
        )
        .expect("explicit destroy must succeed");
    assert_eq!(destroyed.state, PersistentWorkspaceStateV1::Killed);
    assert!(destroyed.volume_removed);
    assert!(!pw_backend.running_pods.lock().unwrap().contains_key(&ws_id));
    assert!(
        !pw_backend
            .pvc_volumes
            .lock()
            .unwrap()
            .contains_key(&resumed.volume_name),
        "PVC volume must be completely erased on remove_volume=true"
    );
}
